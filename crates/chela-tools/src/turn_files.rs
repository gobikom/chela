//! In-memory file history for the interactive work folder. Native tool writes and
//! replay serialize under the same lock; shell commands and other processes do not.

use std::collections::BTreeMap;
use std::fs::File;
use std::io::{self, Read, Seek};
use std::path::{Path, PathBuf};
use std::sync::{Mutex, OnceLock};

use chela_context::ContentWitness;
use sha2::{Digest, Sha256};

use crate::file_ops::ConfinementContext;

const FILE_LIMIT: usize = 8 * 1024 * 1024;
const TOTAL_LIMIT: usize = 64 * 1024 * 1024;
const COVERAGE: &str = "Only write_file and edit_file in the work folder are covered. Commands (bash, monitors, MCP), subprocess agents, trusted paths outside it, oversized files, and network effects are not covered. History is not saved on resume.";

static SESSION: OnceLock<(ConfinementContext, Mutex<History>)> = OnceLock::new();

/// Enable recording for this process's interactive work folder.
pub fn install(mut ctx: ConfinementContext) {
    ctx.trusted_paths.clear();
    let _ = SESSION.set((ctx, Mutex::default()));
}

/// Use the displayed turn number, not a child runtime's counter.
pub fn start_turn(turn: u32) {
    if let Some((_, history)) = SESSION.get() {
        if let Ok(mut history) = history.lock() {
            history.active = Some(turn);
        }
    }
}

pub fn end_turn() {
    if let Some((_, history)) = SESSION.get() {
        if let Ok(mut history) = history.lock() {
            history.active = None;
        }
    }
}

#[derive(Default)]
struct History {
    active: Option<u32>,
    turns: BTreeMap<u32, Turn>,
    held: usize,
    reread: BTreeMap<PathBuf, ContentWitness>,
}

#[derive(Default)]
struct Turn {
    evicted: bool,
    files: BTreeMap<PathBuf, Change>,
}

struct Change {
    created: bool,
    snapshot: Option<Snapshot>,
    unavailable: &'static str,
    undone: bool,
}

struct Snapshot {
    before: Option<Image>,
    after: Stamp,
    redo: Option<Image>,
}

pub(crate) struct Image {
    pub bytes: Box<[u8]>,
    pub mode: u32,
}

#[derive(PartialEq, Eq)]
struct Stamp {
    len: usize,
    mode: u32,
    hash: [u8; 32],
}

impl Stamp {
    fn new(bytes: &[u8], mode: u32) -> Self {
        Self {
            len: bytes.len(),
            mode,
            hash: Sha256::digest(bytes).into(),
        }
    }
}

pub(crate) fn mode(meta: &std::fs::Metadata) -> u32 {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        meta.permissions().mode() & 0o7777
    }
    #[cfg(not(unix))]
    u32::from(meta.permissions().readonly())
}

impl Image {
    fn stamp(&self) -> Stamp {
        Stamp::new(&self.bytes, self.mode)
    }

    pub(crate) fn read(file: &mut File) -> io::Result<Option<Self>> {
        let meta = file.metadata()?;
        if meta.len() > FILE_LIMIT as u64 {
            return Ok(None);
        }
        file.rewind()?;
        let mut bytes = Vec::new();
        file.take(FILE_LIMIT as u64 + 1).read_to_end(&mut bytes)?;
        Ok((bytes.len() <= FILE_LIMIT).then(|| Self {
            bytes: bytes.into_boxed_slice(),
            mode: mode(&meta),
        }))
    }
}

impl Change {
    fn release(&mut self, reason: &'static str) -> usize {
        self.unavailable = reason;
        self.snapshot.take().map_or(0, |s| {
            s.before.map_or(0, |b| b.bytes.len()) + s.redo.map_or(0, |r| r.bytes.len())
        })
    }

    fn status(&self) -> &'static str {
        if self.snapshot.is_none() {
            self.unavailable
        } else if self.undone {
            "undone"
        } else if self.created {
            "created"
        } else {
            "edited"
        }
    }
}

impl History {
    fn trim(&mut self) {
        for turn in self.turns.values_mut().filter(|t| !t.evicted) {
            if self.held <= TOTAL_LIMIT {
                break;
            }
            turn.evicted = true;
            for file in turn.files.values_mut() {
                self.held -= file.release("no longer undoable (memory limit)");
            }
        }
    }
}

pub(crate) struct Recording(Option<(&'static Path, std::sync::MutexGuard<'static, History>)>);

pub(crate) fn begin_write() -> Recording {
    Recording(
        SESSION
            .get()
            .and_then(|(ctx, lock)| Some((ctx.root.as_path(), lock.lock().ok()?))),
    )
}

impl Recording {
    pub(crate) fn note_read(mut self, path: &Path, witness: ContentWitness) {
        if let Some(entry) = self
            .0
            .as_mut()
            .and_then(|(root, history)| history.reread.get_mut(path.strip_prefix(root).ok()?))
        {
            *entry = witness;
        }
    }

    pub(crate) fn require_read(&self, path: &Path, witness: ContentWitness) -> io::Result<()> {
        let previous = self
            .0
            .as_ref()
            .and_then(|(root, history)| history.reread.get(path.strip_prefix(root).ok()?));
        if previous.is_some_and(|old| *old != witness || witness == ContentWitness::Unavailable) {
            return Err(io::Error::other(
                "file was replayed; use read_file before editing it",
            ));
        }
        Ok(())
    }

    /// Run the mutation even when recording is unavailable. The closure reports
    /// whether truncation succeeded, even if the subsequent write failed.
    pub(crate) fn record(
        self,
        path: &Path,
        file: &mut File,
        original: Option<&[u8]>,
        content: &[u8],
        write: impl FnOnce(&mut File) -> (bool, io::Result<()>),
    ) -> io::Result<()> {
        let Some((root, mut history)) = self.0 else {
            return write(file).1;
        };
        let Ok(path) = path.strip_prefix(root) else {
            return write(file).1;
        };
        history.record(path, file, original, content, write)
    }
}

impl History {
    fn record(
        &mut self,
        path: &Path,
        file: &mut File,
        original: Option<&[u8]>,
        content: &[u8],
        write: impl FnOnce(&mut File) -> (bool, io::Result<()>),
    ) -> io::Result<()> {
        let created = original.is_none();
        let old_mode = file
            .metadata()
            .ok()
            .filter(std::fs::Metadata::is_file)
            .map(|m| mode(&m));
        let existing = self.active.and_then(|n| self.turns.get(&n));
        let before = match (original, old_mode) {
            (Some(bytes), Some(mode))
                if self.active.is_some()
                    && bytes.len() <= FILE_LIMIT
                    && !existing.is_some_and(|t| t.evicted || t.files.contains_key(path)) =>
            {
                Some(Image {
                    bytes: bytes.into(),
                    mode,
                })
            }
            _ => None,
        };
        let (changed, result) = write(file);
        if !changed && !created {
            return result;
        }
        for turn in self.turns.values_mut() {
            if let Some(change) = turn
                .files
                .get_mut(path)
                .filter(|c| c.undone && c.snapshot.is_some())
            {
                self.held -= change.release("redo ended by a later tool write");
            }
        }
        let Some(number) = self.active else {
            return result;
        };
        let (after, unavailable) = if result.is_ok() {
            let mode = file.metadata().ok().map(|m| mode(&m));
            if content.len() > FILE_LIMIT {
                (None, "too large to undo")
            } else {
                (
                    mode.map(|mode| Stamp::new(content, mode)),
                    "could not record file",
                )
            }
        } else {
            match Image::read(file) {
                Ok(Some(image)) => (Some(image.stamp()), "could not record file"),
                Ok(None) => (None, "too large to undo"),
                Err(_) => (None, "could not record file"),
            }
        };
        let same = original.zip(after.as_ref()).is_some_and(|(old, stamp)| {
            old.len() == stamp.len && old_mode.is_some_and(|m| Stamp::new(old, m) == *stamp)
        });
        if same {
            return result;
        }
        let turn = self.turns.entry(number).or_default();
        let change = turn.files.entry(path.to_path_buf()).or_insert_with(|| {
            let too_large = original.is_some_and(|b| b.len() > FILE_LIMIT);
            let snapshot = if !turn.evicted && old_mode.is_some() && (created || before.is_some()) {
                if let Some(image) = &before {
                    self.held += image.bytes.len();
                }
                Some(before)
            } else {
                None
            };
            Change {
                created,
                snapshot: snapshot.map(|before| Snapshot {
                    before,
                    after: Stamp::new(&[], 0),
                    redo: None,
                }),
                unavailable: if turn.evicted {
                    "no longer undoable (memory limit)"
                } else if too_large {
                    "too large to undo"
                } else {
                    "could not record file"
                },
                undone: false,
            }
        });
        if let Some(stamp) = after {
            if let Some(snapshot) = &mut change.snapshot {
                snapshot.after = stamp;
            }
        } else if change.snapshot.is_some() {
            self.held -= change.release(unavailable);
        }
        if unavailable == "too large to undo" && !turn.evicted {
            change.unavailable = unavailable;
        }
        self.trim();
        result
    }
}

/// A replay outcome carries paths and reasons, never file contents.
pub struct Replay {
    pub turn: u32,
    pub files: Vec<(String, String)>,
}

pub fn changes() -> String {
    let mut lines = Vec::new();
    if let Some((_, lock)) = SESSION.get() {
        if let Ok(history) = lock.lock() {
            for (n, turn) in history.turns.iter().rev() {
                let suffix = if turn.evicted {
                    " — no longer undoable"
                } else {
                    ""
                };
                lines.push(format!("Turn {n}{suffix}"));
                for (path, change) in &turn.files {
                    lines.push(format!("  {:?}: {}", path, change.status()));
                }
            }
        }
    }
    if lines.is_empty() {
        lines.push("No recorded file changes.".into());
    }
    lines.push(COVERAGE.into());
    lines.join("\n")
}

/// Replay all or selected recorded paths. Validate the entire selection first.
pub fn replay(redo: bool, number: Option<u32>, paths: &[String]) -> Result<Replay, String> {
    let Some((ctx, lock)) = SESSION.get() else {
        return Err("File history is unavailable".into());
    };
    let mut history = lock.lock().map_err(|_| "File history is unavailable")?;
    history.replay(ctx, redo, number, paths)
}

impl History {
    fn replay(
        &mut self,
        ctx: &ConfinementContext,
        redo: bool,
        number: Option<u32>,
        paths: &[String],
    ) -> Result<Replay, String> {
        let number = number
            .or_else(|| {
                self.turns.iter().rev().find_map(|(n, t)| {
                    t.files
                        .values()
                        .any(|c| c.undone == redo && c.snapshot.is_some())
                        .then_some(*n)
                })
            })
            .ok_or(if redo {
                "No undone changes to redo"
            } else {
                "No applied changes to undo"
            })?;
        let turn = self
            .turns
            .get(&number)
            .ok_or_else(|| format!("Unknown turn {number}"))?;
        let paths = if paths.is_empty() {
            turn.files.keys().cloned().collect()
        } else {
            let mut selected = Vec::new();
            for path in paths {
                let key = Path::new(path);
                let Some((known, _)) = turn.files.get_key_value(key) else {
                    return Err(format!("Unknown path {path:?} in turn {number}"));
                };
                if !selected.contains(known) {
                    selected.push(known.clone());
                }
            }
            selected
        };
        let files = paths
            .into_iter()
            .map(|path| {
                let later = self
                    .turns
                    .range((
                        std::ops::Bound::Excluded(number),
                        std::ops::Bound::Unbounded,
                    ))
                    .rev()
                    .find_map(|(n, t)| t.files.get(&path).is_some_and(|c| !c.undone).then_some(*n));
                let change = self
                    .turns
                    .get_mut(&number)
                    .unwrap()
                    .files
                    .get_mut(&path)
                    .unwrap();
                let result = match &mut change.snapshot {
                    None => format!("not covered: {}", change.unavailable),
                    Some(_) if change.undone != redo => {
                        if redo { "not undone" } else { "already undone" }.into()
                    }
                    Some(_) if later.is_some() => format!(
                        "conflict: changed again in turn {}; undo that turn first",
                        later.unwrap()
                    ),
                    Some(snapshot) => match apply(ctx, &path, snapshot, redo) {
                        Ok(bytes) => {
                            if redo {
                                self.held -= bytes;
                            } else {
                                self.held += bytes;
                            }
                            change.undone = !redo;
                            self.reread
                                .insert(path.clone(), ContentWitness::Unavailable);
                            if redo { "redone" } else { "undone" }.into()
                        }
                        Err(reason) => format!("conflict: {reason}"),
                    },
                };
                // Bound retained redo bytes even when a single command names many files.
                self.trim();
                (path.to_string_lossy().into_owned(), result)
            })
            .collect();
        Ok(Replay {
            turn: number,
            files,
        })
    }
}

fn apply(
    ctx: &ConfinementContext,
    path: &Path,
    snapshot: &mut Snapshot,
    redo: bool,
) -> Result<usize, &'static str> {
    let before = snapshot.before.as_ref();
    let expected = if redo { before.map(Image::stamp) } else { None };
    let expected = if redo {
        expected.as_ref()
    } else {
        Some(&snapshot.after)
    };
    let replacement = if redo { snapshot.redo.as_ref() } else { before };
    let current =
        crate::file_ops::replay_file(ctx, path, replacement, |image| match (expected, image) {
            (None, None) => Ok(()),
            (Some(stamp), Some(image)) if *stamp == image.stamp() => Ok(()),
            (Some(_), None) => Err("missing"),
            _ if redo => Err("no longer matches the before state"),
            _ => Err("changed after the turn"),
        })?;
    if redo {
        Ok(snapshot.redo.take().map_or(0, |r| r.bytes.len()))
    } else {
        snapshot.redo = current;
        Ok(snapshot.redo.as_ref().map_or(0, |r| r.bytes.len()))
    }
}

#[cfg(test)]
#[cfg(unix)]
mod tests {
    use super::*;
    use crate::file_ops::{
        edit_file_with_ctx, read_file_fingerprinted_with_ctx, write_file_with_ctx,
    };
    use std::fs;
    use std::io::Write as _;
    use std::os::unix::fs::{symlink, PermissionsExt};

    #[test]
    fn native_turn_files_replay() {
        let dir = tempfile::tempdir().unwrap();
        let outside = tempfile::tempdir().unwrap();
        let ctx = ConfinementContext {
            root: dir.path().canonicalize().unwrap(),
            trusted_paths: vec![outside.path().canonicalize().unwrap()],
            paid_budget_dir: None,
            mailbox_root: None,
            mailbox_off: None,
        };
        install(ctx.clone());
        let path = |name| ctx.root.join(name);
        let write = |name: &str, content: &str| {
            write_file_with_ctx(name, content, &ctx).unwrap();
        };
        let edit = |name, old, new| edit_file_with_ctx(name, old, new, false, &ctx);
        let bytes = |name| fs::read(path(name)).unwrap();
        let named = |redo, turn, name: &str| {
            replay(redo, Some(turn), &[name.to_owned()]).unwrap().files[0]
                .1
                .clone()
        };
        let fresh = |name| {
            read_file_fingerprinted_with_ctx(name, None, None, &ctx).unwrap();
        };
        let binary = path("binary");
        fs::write(&binary, [0, 255, 129]).unwrap();
        // exec-ok: never run; the test checks that undo restores the mode.
        fs::set_permissions(&binary, fs::Permissions::from_mode(0o755)).unwrap();
        fs::write(path("editable"), "one").unwrap();

        start_turn(1);
        write("binary", "new");
        write("nested/has spaces", "created");
        edit("editable", "one", "two").unwrap();
        edit("editable", "two", "three").unwrap();
        write(outside.path().join("outside").to_str().unwrap(), "trusted");
        let mut worker = crate::ChelaToolExecutor::new().with_confinement(ctx.clone());
        std::thread::spawn(move || {
            use chela_kernel::ToolExecutor as _;
            worker
                .execute("write_file", r#"{"path":"worker","content":"same turn"}"#)
                .unwrap();
        })
        .join()
        .unwrap();
        end_turn();
        assert!(changes().contains("nested/has spaces\": created"));
        assert!(changes().contains("worker\": created"));
        assert!(!changes().contains("\"outside\""));
        assert!(replay(false, Some(1), &["binary".into(), "unknown".into()])
            .err()
            .unwrap()
            .contains("unknown"));
        assert_eq!(bytes("binary"), b"new");

        start_turn(2);
        edit("editable", "three", "four").unwrap();
        end_turn();
        assert!(named(false, 1, "editable").contains("turn 2"));
        assert_eq!(replay(false, None, &[]).unwrap().turn, 2);
        assert_eq!(bytes("editable"), b"three");
        assert!(edit("editable", "three", "bad")
            .unwrap_err()
            .to_string()
            .contains("use read_file"));
        assert_eq!(named(false, 1, "editable"), "undone");
        assert_eq!(bytes("editable"), b"one");
        assert_eq!(named(true, 1, "editable"), "redone");
        assert_eq!(named(true, 2, "editable"), "redone");
        assert_eq!(bytes("editable"), b"four");

        assert_eq!(named(false, 1, "binary"), "undone");
        assert_eq!(bytes("binary"), [0, 255, 129]);
        assert_eq!(mode(&fs::metadata(&binary).unwrap()), 0o755);
        assert_eq!(named(true, 1, "binary"), "redone");
        assert_eq!(bytes("binary"), b"new");
        assert_eq!(mode(&fs::metadata(&binary).unwrap()), 0o755);
        assert_eq!(named(false, 1, "nested/has spaces"), "undone");
        assert!(path("nested").is_dir());
        assert!(!path("nested/has spaces").exists());
        assert_eq!(named(true, 1, "nested/has spaces"), "redone");
        assert_eq!(bytes("nested/has spaces"), b"created");
        assert_eq!(named(false, 1, "worker"), "undone");

        start_turn(3);
        for name in ["a", "b", "c", "gone", "link"] {
            write(name, "native");
        }
        end_turn();
        fs::write(path("a"), "person").unwrap();
        fs::remove_file(path("gone")).unwrap();
        fs::remove_file(path("link")).unwrap();
        let target = outside.path().join("target");
        fs::write(&target, "native").unwrap();
        symlink(&target, path("link")).unwrap();
        let files = replay(false, Some(3), &["a".into(), "b".into(), "c".into()])
            .unwrap()
            .files;
        assert_eq!(
            files.iter().map(|f| f.1.as_str()).collect::<Vec<_>>(),
            ["conflict: changed after the turn", "undone", "undone"]
        );
        assert_eq!(bytes("a"), b"person");
        assert!(!path("b").exists() && !path("c").exists());
        assert!(named(false, 3, "gone").contains("missing"));
        assert!(named(false, 3, "link").contains("link"));
        assert!(fs::symlink_metadata(path("link")).unwrap().is_symlink());
        assert_eq!(fs::read(&target).unwrap(), b"native");
        fs::write(path("b"), "person").unwrap();
        assert!(named(true, 3, "b").contains("before state"));
        assert_eq!(bytes("b"), b"person");
        start_turn(4);
        write("c", "later tool");
        fresh("editable");
        edit("editable", "four", "five").unwrap();
        end_turn();
        assert!(named(true, 3, "c").contains("later tool write"));
        assert_eq!(bytes("c"), b"later tool");

        start_turn(5);
        write("large", &"x".repeat(FILE_LIMIT + 1));
        end_turn();
        assert!(named(false, 5, "large").contains("too large"));
        assert_eq!(
            fs::metadata(path("large")).unwrap().len(),
            FILE_LIMIT as u64 + 1
        );
        for turn in 6..15 {
            start_turn(turn);
            let name = format!("large-{turn}");
            let file = File::create(ctx.root.join(&name)).unwrap();
            file.set_len(FILE_LIMIT as u64).unwrap();
            write(&name, "short");
            end_turn();
        }
        assert!(changes().contains("Turn 6 — no longer undoable"));
        assert!(named(false, 6, "large-6").contains("memory limit"));
        assert_eq!(named(false, 14, "large-14"), "undone");
    }

    #[test]
    fn failed_native_write_only_records_a_real_mutation() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().canonicalize().unwrap();
        let ctx = ConfinementContext {
            root: root.clone(),
            trusted_paths: vec![],
            paid_budget_dir: None,
            mailbox_root: None,
            mailbox_off: None,
        };
        let name = Path::new("partial");
        fs::write(root.join(name), b"before").unwrap();
        let mut file = fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(root.join(name))
            .unwrap();
        let mut history = History {
            active: Some(1),
            ..History::default()
        };
        let fail = || Err(io::Error::other("simulated failure"));
        assert!(history
            .record(name, &mut file, Some(b"before"), b"desired", |_| (
                false,
                fail()
            ))
            .is_err());
        assert!(history.turns.is_empty());
        assert!(history
            .record(name, &mut file, Some(b"before"), b"desired", |file| {
                file.set_len(0).unwrap();
                file.write_all(b"part").unwrap();
                (true, fail())
            })
            .is_err());
        assert_eq!(
            history.replay(&ctx, false, None, &[]).unwrap().files[0].1,
            "undone"
        );
        assert_eq!(fs::read(root.join(name)).unwrap(), b"before");
        assert_eq!(
            history.replay(&ctx, true, None, &[]).unwrap().files[0].1,
            "redone"
        );
        assert_eq!(fs::read(root.join(name)).unwrap(), b"part");
    }
}
