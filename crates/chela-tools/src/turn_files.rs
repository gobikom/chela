//! In-memory file history for the interactive work folder. Replay excludes native
//! tool writes, but not shell commands or other processes.

use std::collections::{BTreeMap, BTreeSet};
use std::fs::File;
use std::io::{self, Read, Seek};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Condvar, Mutex, OnceLock, PoisonError, RwLock, RwLockReadGuard};

use chela_context::{redactor::SecretRedactor, ContentWitness};
use chela_transport::text::is_bidi_or_invisible;
use sha2::{Digest, Sha256};

use crate::file_ops::{replay_file, ConfinementContext, ReplayAction};

mod diff;

const FILE_LIMIT: usize = 8 * 1024 * 1024;
const TOTAL_LIMIT: usize = 64 * 1024 * 1024;
const COVERAGE: &str = "Only write_file and edit_file in the work folder are covered. Files written by agents (the agent tool) are not covered. Commands (bash, monitors, MCP), trusted paths outside the work folder, oversized files, and network effects are not covered. History is not saved on resume.";

static SESSION: OnceLock<Session> = OnceLock::new();

struct Session {
    ctx: ConfinementContext,
    // Lock order: exclusion → path reservation → history. The path table mutex
    // is only held to acquire/release a reservation, never while taking history.
    exclusion: RwLock<()>,
    paths: Mutex<BTreeSet<PathBuf>>,
    path_free: Condvar,
    history: Mutex<History>,
}

/// Enable recording for this process's interactive work folder.
pub fn install(ctx: ConfinementContext) {
    let _ = SESSION.set(Session::new(ctx));
}

impl Session {
    fn new(mut ctx: ConfinementContext) -> Self {
        ctx.trusted_paths.clear();
        Self {
            ctx,
            exclusion: RwLock::default(),
            paths: Mutex::default(),
            path_free: Condvar::new(),
            history: Mutex::default(),
        }
    }
}

/// Use the displayed turn number, not a child runtime's counter.
pub fn start_turn(turn: u32) {
    if let Some(mut history) = SESSION.get().and_then(|s| s.history.lock().ok()) {
        history.active = Some(turn);
    }
}

pub fn end_turn() {
    if let Some(mut history) = SESSION.get().and_then(|s| s.history.lock().ok()) {
        history.active = None;
    }
}

#[derive(Default)]
struct History {
    active: Option<u32>,
    turns: BTreeMap<u32, Turn>,
    held: usize,
    undo_order: u64,
    reread: BTreeMap<PathBuf, ContentWitness>,
}

#[derive(Default)]
struct Turn {
    evicted: bool,
    files: BTreeMap<PathBuf, Change>,
}

struct Change {
    created: bool,
    after: Option<Stamp>,
    snapshot: Option<Snapshot>,
    unavailable: &'static str,
    undone_at: Option<u64>,
}

#[derive(Clone)]
struct Snapshot {
    before: Option<Arc<Image>>,
    redo: Option<Arc<Image>>,
}

pub(crate) struct Image {
    pub bytes: Box<[u8]>,
    pub mode: u32,
}

#[derive(Clone, PartialEq, Eq)]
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
    fn undone(&self) -> bool {
        self.undone_at.is_some()
    }

    fn release(&mut self, reason: &'static str) -> usize {
        self.unavailable = reason;
        self.snapshot.take().map_or(0, |s| {
            s.before.map_or(0, |b| b.bytes.len()) + s.redo.map_or(0, |r| r.bytes.len())
        })
    }

    fn status(&self) -> &'static str {
        if self.snapshot.is_none() {
            self.unavailable
        } else if self.undone() {
            "undone"
        } else if self.created {
            "created"
        } else {
            "edited"
        }
    }
}

impl History {
    // An undo adds only its redo bytes. Releasing that change would free at
    // least those bytes, so trimming after an undo never reaches applied turns.
    fn trim(&mut self, limit: usize) -> usize {
        let mut redo_lost = 0;
        if self.held <= limit {
            return redo_lost;
        }
        let mut undone: Vec<_> = self
            .turns
            .values_mut()
            .flat_map(|turn| turn.files.values_mut())
            .filter_map(|file| Some((file.undone_at.filter(|_| file.snapshot.is_some())?, file)))
            .collect();
        undone.sort_unstable_by_key(|(order, _)| *order);
        for (_, file) in undone {
            self.held -= file.release("undone, can no longer be redone (memory limit)");
            redo_lost += 1;
            if self.held <= limit {
                return redo_lost;
            }
        }
        for turn in self.turns.values_mut() {
            if self.held <= limit {
                break;
            }
            if turn.evicted || !turn.files.values().any(|c| c.snapshot.is_some()) {
                continue;
            }
            turn.evicted = true;
            for file in turn.files.values_mut().filter(|c| !c.undone()) {
                self.held -= file.release("no longer undoable (memory limit)");
            }
        }
        redo_lost
    }
}

pub(crate) struct Recording<'a> {
    session: Option<&'a Session>,
    _exclusion: Option<RwLockReadGuard<'a, ()>>,
}

pub(crate) fn begin_write() -> Recording<'static> {
    Recording::new(SESSION.get())
}

pub(crate) fn note_read(path: &Path, witness: ContentWitness) {
    if let Some(session) = SESSION.get() {
        session.note_read(path, witness);
    }
}

impl Session {
    fn note_read(&self, path: &Path, witness: ContentWitness) {
        // Same rule as `Recording::new`: keep even a poisoned guard, so a read stays
        // excluded from replay. The history lock keeps its own rule: a poisoned history
        // is skipped, as `Recording` skips it.
        let _exclusion = self
            .exclusion
            .read()
            .unwrap_or_else(PoisonError::into_inner);
        if let (Ok(path), Ok(mut history)) =
            (path.strip_prefix(&self.ctx.root), self.history.lock())
        {
            if let Some(entry) = history.reread.get_mut(path) {
                *entry = witness;
            }
        }
    }
}

pub(crate) struct PathLock<'a>(Option<(&'a Session, PathBuf)>);

impl Drop for PathLock<'_> {
    fn drop(&mut self) {
        if let Some((session, path)) = &self.0 {
            session
                .paths
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .remove(path);
            session.path_free.notify_all();
        }
    }
}

impl Recording<'_> {
    fn new(session: Option<&Session>) -> Recording<'_> {
        let exclusion = session.map(|s| s.exclusion.read());
        Recording {
            session: session.filter(|_| exclusion.as_ref().is_some_and(Result::is_ok)),
            // Keep even a poisoned guard: the native write must still exclude replay.
            _exclusion: exclusion.map(|guard| guard.unwrap_or_else(PoisonError::into_inner)),
        }
    }

    pub(crate) fn lock_path(&self, path: &Path) -> PathLock<'_> {
        PathLock(self.session.and_then(|session| {
            let path = path.strip_prefix(&session.ctx.root).ok()?;
            let paths = session.paths.lock().ok()?;
            let mut paths = session
                .path_free
                .wait_while(paths, |paths| paths.contains(path))
                .ok()?;
            paths.insert(path.to_path_buf());
            Some((session, path.to_path_buf()))
        }))
    }
}

impl PathLock<'_> {
    pub(crate) fn require_read(&self, witness: ContentWitness) -> io::Result<()> {
        let previous = self
            .0
            .as_ref()
            .and_then(|(session, path)| session.history.lock().ok()?.reread.get(path).copied());
        if previous.is_some_and(|old| old != witness || witness == ContentWitness::Unavailable) {
            return Err(io::Error::other(
                "file was replayed; use read_file before editing it",
            ));
        }
        Ok(())
    }

    /// The write closure reports whether truncation succeeded, even if writing failed.
    pub(crate) fn record(
        &self,
        file: &mut File,
        original: Option<&[u8]>,
        content: &[u8],
        write: impl FnOnce(&mut File) -> (bool, io::Result<()>),
    ) -> io::Result<()> {
        let Some((session, path)) = &self.0 else {
            return write(file).1;
        };
        let Some(history) = session.history.lock().ok() else {
            return write(file).1;
        };
        let active = history.active;
        let turn = active.and_then(|n| history.turns.get(&n));
        let evicted = turn.is_some_and(|t| t.evicted);
        let existing = turn
            .and_then(|t| t.files.get(path))
            .map(|c| (c.undone(), c.after.clone()));
        drop(history);

        let created = original.is_none();
        let too_large = original.is_some_and(|b| b.len() > FILE_LIMIT);
        let old_mode = active
            .and_then(|_| file.metadata().ok())
            .filter(std::fs::Metadata::is_file)
            .map(|m| mode(&m));
        let found = original
            .filter(|_| !too_large)
            .zip(old_mode)
            .map(|(bytes, mode)| Stamp::new(bytes, mode));
        // Only consecutive native writes share a baseline. An unknown state is not a match.
        let continuous = existing
            .as_ref()
            .is_some_and(|(undone, after)| !undone && found.is_some() && found == *after);
        let before = match (original, old_mode) {
            (Some(bytes), Some(mode)) if !continuous && !evicted && !too_large => Some(Image {
                bytes: bytes.into(),
                mode,
            }),
            _ => None,
        };
        let (changed, result) = write(file);
        if !changed && !created {
            return result;
        }
        let (after, unavailable) = if active.is_none() {
            (None, "could not record file")
        } else if result.is_ok() {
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
        let same = found.is_some() && found == after;
        if let Ok(mut history) = session.history.lock() {
            if result.is_ok() {
                history.reread.remove(path);
            }
            history.end_redo(path);
            if let Some(number) = active.filter(|_| !same || (!continuous && existing.is_some())) {
                history.store(
                    number,
                    path,
                    continuous,
                    created,
                    before,
                    too_large,
                    after,
                    unavailable,
                );
            }
        }
        result
    }
}

impl History {
    fn end_redo(&mut self, path: &Path) {
        for turn in self.turns.values_mut() {
            if let Some(change) = turn
                .files
                .get_mut(path)
                .filter(|c| c.undone() && c.snapshot.is_some())
            {
                self.held -= change.release("redo ended by a later tool write");
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn store(
        &mut self,
        number: u32,
        path: &Path,
        continuous: bool,
        created: bool,
        before: Option<Image>,
        too_large: bool,
        after: Option<Stamp>,
        unavailable: &'static str,
    ) {
        let turn = self.turns.entry(number).or_default();
        if continuous {
            let change = turn.files.get_mut(path).unwrap();
            if after.is_none() && change.snapshot.is_some() {
                self.held -= change.release(unavailable);
            }
            change.after = after;
        } else {
            if let Some(mut old) = turn.files.remove(path) {
                self.held -= old.release(unavailable);
            }
            let snapshot = if !turn.evicted && (created || before.is_some()) && after.is_some() {
                self.held += before.as_ref().map_or(0, |image| image.bytes.len());
                Some(Snapshot {
                    before: before.map(Arc::new),
                    redo: None,
                })
            } else {
                None
            };
            turn.files.insert(
                path.to_path_buf(),
                Change {
                    created,
                    after,
                    snapshot,
                    unavailable: if turn.evicted {
                        "no longer undoable (memory limit)"
                    } else if too_large {
                        "too large to undo"
                    } else {
                        unavailable
                    },
                    undone_at: None,
                },
            );
        }
        self.trim(TOTAL_LIMIT);
    }
}

/// A replay outcome carries paths and reasons, never file contents.
pub struct Replay {
    pub turn: u32,
    pub files: Vec<(String, String)>,
    pub redo_lost: usize,
}

/// Quote a path for a terminal reply without escaping printable Unicode.
pub fn quote_path(path: &str) -> String {
    let mut quoted = String::with_capacity(path.len() + 2);
    quoted.push('"');
    for ch in path.chars() {
        match ch {
            '"' | '\\' => {
                quoted.push('\\');
                quoted.push(ch);
            }
            ch if escaped_control(ch) => quoted.extend(ch.escape_debug()),
            _ => quoted.push(ch),
        }
    }
    quoted.push('"');
    quoted
}

fn escaped_control(ch: char) -> bool {
    ch.is_control() || is_bidi_or_invisible(ch) || matches!(ch, '\u{2028}' | '\u{2029}')
}

pub fn changes() -> String {
    let mut lines = Vec::new();
    if let Some(history) = SESSION.get().and_then(|s| s.history.lock().ok()) {
        for (n, turn) in history.turns.iter().rev() {
            let suffix = if turn.evicted {
                " — no longer undoable"
            } else {
                ""
            };
            lines.push(format!("Turn {n}{suffix}"));
            for (path, change) in &turn.files {
                let path = quote_path(&path.to_string_lossy());
                lines.push(format!("  {path}: {}", change.status()));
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
    SESSION
        .get()
        .ok_or("File history is unavailable")?
        .replay(redo, number, paths, TOTAL_LIMIT)
}

/// Inspect a turn without updating replay, read-gate or model state.
pub fn diff(
    number: Option<u32>,
    paths: &[String],
    redactor: &SecretRedactor,
) -> Result<(&'static str, String), String> {
    SESSION
        .get()
        .ok_or("File history is unavailable")?
        .diff(number, paths, redactor)
}

impl Session {
    fn diff(
        &self,
        number: Option<u32>,
        paths: &[String],
        redactor: &SecretRedactor,
    ) -> Result<(&'static str, String), String> {
        let _exclusive = self
            .exclusion
            .write()
            .map_err(|_| "File history is unavailable")?;
        let history = || {
            self.history
                .lock()
                .map_err(|_| "File history is unavailable")
        };
        let (number, paths) = {
            let h = history()?;
            let number = number
                .or_else(|| {
                    h.turns
                        .iter()
                        .rev()
                        .find_map(|(n, t)| (!t.files.is_empty()).then_some(*n))
                })
                .ok_or("No recorded file changes.")?;
            (number, h.selected_paths(number, paths)?)
        };
        let mut reply = diff::Reply::new(number);
        for path in paths {
            let snapshot = {
                let h = history()?;
                if h.turns[&number].files[&path].undone() {
                    Err("undone".into())
                } else {
                    h.snapshot(number, &path, false)
                }
            };
            let images = snapshot.and_then(|(snapshot, after)| {
                replay_file(&self.ctx, &path, ReplayAction::Inspect, |image| {
                    check_stamp(Some(&after), image, false)
                })
                .map(|image| (snapshot.before, image.unwrap()))
                .map_err(|reason| format!("conflict: {reason}"))
            });
            let label = quote_path(&redactor.redact_for_display_json(&path.to_string_lossy()));
            reply.file(&label, images, redactor);
        }
        Ok(reply.finish())
    }

    fn replay(
        &self,
        redo: bool,
        number: Option<u32>,
        paths: &[String],
        limit: usize,
    ) -> Result<Replay, String> {
        let _exclusive = self
            .exclusion
            .write()
            .map_err(|_| "File history is unavailable")?;
        let mut history = self
            .history
            .lock()
            .map_err(|_| "File history is unavailable")?;
        let (number, paths) = history.selection(redo, number, paths)?;
        let mut files = Vec::new();
        let mut redo_lost = 0;
        for path in paths {
            let result = match history.snapshot(number, &path, redo) {
                Err(reason) => reason,
                Ok((mut snapshot, after)) => {
                    drop(history);
                    let applied = apply(&self.ctx, &path, &mut snapshot, &after, redo);
                    history = self
                        .history
                        .lock()
                        .map_err(|_| "File history is unavailable")?;
                    match applied {
                        Ok(bytes) => {
                            let undone_at = if redo {
                                history.held -= bytes;
                                None
                            } else {
                                history.held += bytes;
                                history.undo_order += 1;
                                Some(history.undo_order)
                            };
                            let change = history
                                .turns
                                .get_mut(&number)
                                .unwrap()
                                .files
                                .get_mut(&path)
                                .unwrap();
                            change.snapshot = Some(snapshot);
                            change.undone_at = undone_at;
                            history
                                .reread
                                .insert(path.clone(), ContentWitness::Unavailable);
                            redo_lost += history.trim(limit);
                            if redo { "redone" } else { "undone" }.into()
                        }
                        Err(reason) => format!("conflict: {reason}"),
                    }
                }
            };
            files.push((path.to_string_lossy().into_owned(), result));
        }
        Ok(Replay {
            turn: number,
            files,
            redo_lost,
        })
    }
}

impl History {
    fn selection(
        &self,
        redo: bool,
        number: Option<u32>,
        paths: &[String],
    ) -> Result<(u32, Vec<PathBuf>), String> {
        let number = number
            .or_else(|| {
                if redo {
                    self.turns
                        .iter()
                        .flat_map(|(n, t)| t.files.values().map(move |c| (n, c)))
                        .filter_map(|(n, c)| {
                            Some((c.undone_at.filter(|_| c.snapshot.is_some())?, *n))
                        })
                        .max()
                        .map(|(_, n)| n)
                } else {
                    self.turns.iter().rev().find_map(|(n, t)| {
                        t.files
                            .values()
                            .any(|c| !c.undone() && c.snapshot.is_some())
                            .then_some(*n)
                    })
                }
            })
            .ok_or(if redo {
                "No undone changes to redo"
            } else {
                "No applied changes to undo"
            })?;
        Ok((number, self.selected_paths(number, paths)?))
    }

    fn selected_paths(&self, number: u32, paths: &[String]) -> Result<Vec<PathBuf>, String> {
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
                    return Err(format!(
                        "Unknown path {} in turn {number}",
                        quote_path(path)
                    ));
                };
                if !selected.contains(known) {
                    selected.push(known.clone());
                }
            }
            selected
        };
        Ok(paths)
    }

    fn snapshot(&self, number: u32, path: &Path, redo: bool) -> Result<(Snapshot, Stamp), String> {
        let change = &self.turns[&number].files[path];
        let snapshot = change
            .snapshot
            .as_ref()
            .ok_or_else(|| format!("not covered: {}", change.unavailable))?;
        if change.undone() != redo {
            return Err(if redo { "not undone" } else { "already undone" }.into());
        }
        let later = self
            .turns
            .range((
                std::ops::Bound::Excluded(number),
                std::ops::Bound::Unbounded,
            ))
            .rev()
            .find_map(|(n, t)| Some((n, t.files.get(path).filter(|c| !c.undone())?)));
        if let Some((n, later)) = later {
            let advice = if later.snapshot.is_some() {
                "; undo that turn first"
            } else {
                ", which cannot be undone"
            };
            return Err(format!("conflict: changed again in turn {n}{advice}"));
        }
        Ok((snapshot.clone(), change.after.clone().unwrap()))
    }
}

fn apply(
    ctx: &ConfinementContext,
    path: &Path,
    snapshot: &mut Snapshot,
    after: &Stamp,
    redo: bool,
) -> Result<usize, String> {
    let before = snapshot.before.as_deref();
    let expected = if redo { before.map(Image::stamp) } else { None };
    let expected = if redo { expected.as_ref() } else { Some(after) };
    let replacement = if redo {
        snapshot.redo.as_deref()
    } else {
        before
    };
    let action = replacement.map_or(ReplayAction::Delete, ReplayAction::Restore);
    let current = replay_file(ctx, path, action, |image| {
        check_stamp(expected, image, redo)
    })?;
    if redo {
        Ok(snapshot.redo.take().map_or(0, |r| r.bytes.len()))
    } else {
        snapshot.redo = current.map(Arc::new);
        Ok(snapshot.redo.as_ref().map_or(0, |r| r.bytes.len()))
    }
}

fn check_stamp(
    expected: Option<&Stamp>,
    image: Option<&Image>,
    redo: bool,
) -> Result<(), &'static str> {
    match (expected, image) {
        (None, None) => Ok(()),
        (Some(stamp), Some(image)) if *stamp == image.stamp() => Ok(()),
        (Some(_), None) => Err("missing"),
        _ if redo => Err("no longer matches the before state"),
        _ => Err("changed after the turn"),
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

    const WAIT: std::time::Duration = std::time::Duration::from_secs(10);

    fn test_context(dir: &tempfile::TempDir) -> ConfinementContext {
        ConfinementContext {
            root: dir.path().canonicalize().unwrap(),
            trusted_paths: vec![],
            paid_budget_dir: None,
            mailbox_root: None,
            mailbox_off: None,
        }
    }

    // Use the real read/write tools against the one installed session. The slow
    // writer uses their recording closure to pause exactly before mutation.
    fn concurrent_native_calls(ctx: &ConfinementContext) {
        use std::sync::mpsc;
        let session = SESSION.get().unwrap();
        fs::write(ctx.root.join("same"), "first").unwrap();
        fs::write(ctx.root.join("readable"), "read me").unwrap();
        start_turn(15);
        std::thread::scope(|scope| {
            let (held, ready) = mpsc::channel();
            let (release, wait) = mpsc::channel();
            let first = scope.spawn(move || {
                let recording = begin_write();
                let path = ctx.root.join("same");
                let mut file = fs::OpenOptions::new()
                    .read(true)
                    .write(true)
                    .open(&path)
                    .unwrap();
                let lock = recording.lock_path(&path);
                let mut original = Vec::new();
                file.read_to_end(&mut original).unwrap();
                file.rewind().unwrap();
                lock.record(&mut file, Some(&original), b"middle", |file| {
                    held.send(()).unwrap();
                    wait.recv_timeout(WAIT * 2).unwrap();
                    file.set_len(0).unwrap();
                    (true, file.write_all(b"middle"))
                })
                .unwrap();
            });
            ready.recv_timeout(WAIT).unwrap();

            let (read, read_done) = mpsc::channel();
            scope.spawn(move || {
                let (out, _) =
                    read_file_fingerprinted_with_ctx("readable", None, None, ctx).unwrap();
                read.send(out.file.content).unwrap();
            });
            let (written, write_done) = mpsc::channel();
            scope.spawn(move || {
                write_file_with_ctx("different", "concurrent", ctx).unwrap();
                written.send(()).unwrap();
            });
            assert_eq!(
                read_done
                    .recv_timeout(WAIT)
                    .expect("read stalled by unrelated write"),
                "read me"
            );
            write_done
                .recv_timeout(WAIT)
                .expect("write stalled by unrelated write");
            assert!(matches!(
                session.exclusion.try_write(),
                Err(std::sync::TryLockError::WouldBlock)
            ));

            let (started, attempting) = mpsc::channel();
            let (observed, same_done) = mpsc::channel();
            scope.spawn(move || {
                started.send(()).unwrap();
                let out = write_file_with_ctx("same", "last", ctx).unwrap();
                observed.send(out.original_file).unwrap();
            });
            attempting.recv_timeout(WAIT).unwrap();
            let (started, attempting) = mpsc::channel();
            let (replayed, replay_done) = mpsc::channel();
            scope.spawn(move || {
                started.send(()).unwrap();
                let out = replay(false, Some(15), &["different".into()]).unwrap();
                replayed.send(out.files).unwrap();
            });
            attempting.recv_timeout(WAIT).unwrap();
            let blocked = std::time::Duration::from_millis(200);
            assert_eq!(
                same_done.recv_timeout(blocked),
                Err(mpsc::RecvTimeoutError::Timeout)
            );
            assert_eq!(
                replay_done.recv_timeout(blocked),
                Err(mpsc::RecvTimeoutError::Timeout)
            );
            release.send(()).unwrap();
            first.join().unwrap();
            assert_eq!(
                same_done.recv_timeout(WAIT).unwrap().as_deref(),
                Some("middle")
            );
            assert_eq!(replay_done.recv_timeout(WAIT).unwrap()[0].1, "undone");
        });
        end_turn();
        assert!(session.paths.lock().unwrap().is_empty());
        assert_eq!(
            replay(false, Some(15), &["same".into()]).unwrap().files[0].1,
            "undone"
        );
        assert_eq!(fs::read(ctx.root.join("same")).unwrap(), b"first");
    }

    fn recorded_write(session: &Session, turn: u32, name: &str, before: &[u8], after: &[u8]) {
        let path = session.ctx.root.join(name);
        fs::write(&path, after).unwrap();
        let mode = mode(&fs::metadata(path).unwrap());
        session.history.lock().unwrap().store(
            turn,
            Path::new(name),
            false,
            false,
            Some(Image {
                bytes: before.into(),
                mode,
            }),
            false,
            Some(Stamp::new(after, mode)),
            "could not record file",
        );
    }

    fn assert_held(session: &Session, expected: usize) {
        let history = session.history.lock().unwrap();
        let bytes: usize = history
            .turns
            .values()
            .flat_map(|turn| turn.files.values())
            .filter_map(|change| change.snapshot.as_ref())
            .flat_map(|snapshot| [&snapshot.before, &snapshot.redo])
            .filter_map(Option::as_ref)
            .map(|image| image.bytes.len())
            .sum();
        assert_eq!(history.held, bytes);
        assert_eq!(bytes, expected);
    }

    fn assert_files(report: &Replay, paths: &[String], result: &str) {
        assert_eq!(
            report.files,
            paths
                .iter()
                .map(|p| (p.clone(), result.into()))
                .collect::<Vec<_>>()
        );
    }

    #[test]
    fn undo_under_pressure_keeps_the_remaining_originals() {
        // Scale the reported 4 MiB files and 64 MiB budget down to bytes.
        const LIMIT: usize = 64;
        const LOST: &str = "undone, can no longer be redone (memory limit)";
        let paths: Vec<_> = (0..10).map(|i| i.to_string()).collect();
        for conflict in [false, true] {
            let dir = tempfile::tempdir().unwrap();
            let session = Session::new(test_context(&dir));
            let original = |i| [0, 255, i, 128];
            for (i, path) in paths.iter().enumerate() {
                recorded_write(&session, 1, path, &original(i as u8), b"edit");
                assert_held(&session, (i + 1) * 4);
            }
            if conflict {
                let path = session.ctx.root.join("0");
                fs::write(&path, b"user").unwrap();
                let report = session.replay(false, None, &[], LIMIT).unwrap();
                assert_eq!(
                    report.files[0],
                    ("0".into(), "conflict: changed after the turn".into())
                );
                assert_eq!(
                    report.files[1..]
                        .iter()
                        .map(|(_, r)| r.as_str())
                        .collect::<Vec<_>>(),
                    ["undone"; 9]
                );
                assert_eq!(report.redo_lost, 2);
                assert_held(&session, 60);
                assert_eq!(fs::read(&path).unwrap(), b"user");
                fs::write(&path, b"edit").unwrap();
                let retry = session.replay(false, None, &paths[..1], LIMIT).unwrap();
                assert_files(&retry, &paths[..1], "undone");
                assert_eq!(retry.redo_lost, 0);
            } else {
                let first = session.replay(false, None, &paths[..7], LIMIT).unwrap();
                assert_files(&first, &paths[..7], "undone");
                assert_eq!(first.redo_lost, 1);
                assert_held(&session, 60);
                let rest = session.replay(false, None, &paths[7..], LIMIT).unwrap();
                assert_files(&rest, &paths[7..], "undone");
                assert_eq!(rest.redo_lost, 1);
            }
            assert_held(&session, 64);
            for (i, path) in paths.iter().enumerate() {
                assert_eq!(
                    fs::read(session.ctx.root.join(path)).unwrap(),
                    original(i as u8)
                );
            }
            let lost = &paths[1..2]; // Released in both scenarios.
            {
                let history = session.history.lock().unwrap();
                assert!(!history.turns[&1].evicted);
                assert_eq!(history.turns[&1].files[Path::new(&lost[0])].status(), LOST);
            }
            let redo = session.replay(true, Some(1), lost, LIMIT).unwrap();
            assert_files(&redo, lost, &format!("not covered: {LOST}"));
            assert_held(&session, 64);
        }
    }

    #[test]
    fn undo_of_newer_turn_releases_older_redo_but_not_older_originals() {
        const LIMIT: usize = 16;
        let dir = tempfile::tempdir().unwrap();
        let session = Session::new(test_context(&dir));
        for (i, (turn, name)) in [(1, "a"), (1, "b"), (2, "c")].into_iter().enumerate() {
            recorded_write(&session, turn, name, &[0, 255, i as u8, 128], b"edit");
            assert_held(&session, (i + 1) * 4);
        }
        for (turn, name, held, lost) in [(1, "b", 16, 0), (2, "c", 12, 1), (1, "a", 16, 0)] {
            let paths = [name.into()];
            let report = session.replay(false, Some(turn), &paths, LIMIT).unwrap();
            assert_files(&report, &paths, "undone");
            assert_eq!(report.redo_lost, lost);
            assert_held(&session, held);
        }
        for (i, name) in ["a", "b", "c"].into_iter().enumerate() {
            assert_eq!(
                fs::read(session.ctx.root.join(name)).unwrap(),
                [0, 255, i as u8, 128]
            );
        }
        let paths = ["c".into()];
        assert_files(
            &session.replay(true, Some(2), &paths, LIMIT).unwrap(),
            &paths,
            "redone",
        );
        assert_held(&session, 12);
    }

    #[test]
    fn redo_follows_undo_order_across_turns_and_partial_undos() {
        let dir = tempfile::tempdir().unwrap();
        let session = Session::new(test_context(&dir));
        recorded_write(&session, 1, "a", b"A", b"B");
        recorded_write(&session, 1, "b", b"C", b"D");
        assert_files(
            &session
                .replay(false, None, &["a".into()], TOTAL_LIMIT)
                .unwrap(),
            &["a".into()],
            "undone",
        );
        recorded_write(&session, 2, "c", b"E", b"F");
        assert_eq!(
            session.replay(false, None, &[], TOTAL_LIMIT).unwrap().turn,
            2
        );
        let redo = session.replay(true, None, &[], TOTAL_LIMIT).unwrap();
        assert_eq!(redo.turn, 2);
        assert_files(&redo, &["c".into()], "redone");
        assert_eq!(fs::read(session.ctx.root.join("a")).unwrap(), b"A");
        assert_eq!(fs::read(session.ctx.root.join("b")).unwrap(), b"D");
        assert_eq!(
            session.replay(true, None, &[], TOTAL_LIMIT).unwrap().turn,
            1
        );
        assert_eq!(fs::read(session.ctx.root.join("a")).unwrap(), b"B");
    }

    #[test]
    fn pressure_drops_the_redo_undone_first_not_the_lowest_turn() {
        let dir = tempfile::tempdir().unwrap();
        let session = Session::new(test_context(&dir));
        recorded_write(&session, 1, "file", b"A", b"B");
        recorded_write(&session, 2, "file", b"B", b"C");
        assert_eq!(session.replay(false, None, &[], 3).unwrap().turn, 2);
        assert_eq!(session.replay(false, None, &[], 3).unwrap().redo_lost, 1);
        assert_held(&session, 2);
        let redo = session.replay(true, None, &[], 3).unwrap();
        assert_eq!(redo.turn, 1);
        assert_files(&redo, &["file".into()], "redone");
        assert_eq!(fs::read(session.ctx.root.join("file")).unwrap(), b"B");
        assert!(session.replay(true, None, &[], 3).is_err());
    }

    #[test]
    fn two_undos_and_two_redos_restore_the_same_file() {
        let dir = tempfile::tempdir().unwrap();
        let session = Session::new(test_context(&dir));
        recorded_write(&session, 1, "file", b"A", b"B");
        assert_held(&session, 1);
        recorded_write(&session, 2, "file", b"B", b"C");
        assert_held(&session, 2);
        for (redo, turn, bytes, held) in [
            (false, 2, b"B", 3),
            (false, 1, b"A", 4),
            (true, 1, b"B", 3),
            (true, 2, b"C", 2),
        ] {
            let report = session.replay(redo, None, &[], TOTAL_LIMIT).unwrap();
            assert_eq!(report.turn, turn);
            assert_files(
                &report,
                &["file".into()],
                if redo { "redone" } else { "undone" },
            );
            assert_eq!(fs::read(session.ctx.root.join("file")).unwrap(), bytes);
            assert_held(&session, held);
        }
    }

    #[test]
    fn replay_conflict_keeps_the_session_read_record() {
        let dir = tempfile::tempdir().unwrap();
        let ctx = test_context(&dir);
        let path = ctx.root.join("native");
        write_file_with_ctx("native", "data", &ctx).unwrap();
        let written = crate::user_read_gate::written(&path).unwrap();
        let result = replay_file(&ctx, Path::new("native"), ReplayAction::Delete, |_| {
            fs::hard_link(&path, ctx.root.join("new-link")).unwrap();
            Ok(())
        });
        assert_eq!(
            result.err().as_deref(),
            Some("path was replaced or is linked")
        );
        assert_eq!(crate::user_read_gate::written(&path), Some(written));
    }

    #[test]
    fn diff_skips_conflicts_without_changing_history_or_read_gates() {
        let dir = tempfile::tempdir().unwrap();
        let ctx = test_context(&dir);
        let session = Session::new(ctx.clone());
        let r = SecretRedactor::new(&Default::default());
        let path = |name| ctx.root.join(name);
        for name in [
            "ok", "changed", "missing", "link", "undone", "later", "mode",
        ] {
            write_file_with_ctx(name, "after", &ctx).unwrap();
            recorded_write(&session, 1, name, b"before", b"after");
        }
        // Record the exact on-disk image in the user's read gate.
        write_file_with_ctx("ok", "after", &ctx).unwrap();
        let written = crate::user_read_gate::written(&path("ok")).unwrap();
        session
            .replay(false, Some(1), &["undone".into()], TOTAL_LIMIT)
            .unwrap();
        fs::write(path("changed"), "personal content").unwrap();
        fs::remove_file(path("missing")).unwrap();
        fs::remove_file(path("link")).unwrap();
        fs::write(path("target"), "symlink target").unwrap();
        symlink(path("target"), path("link")).unwrap();
        let mode_path = path("mode");
        let changed_mode = mode(&fs::metadata(&mode_path).unwrap()) ^ 0o100;
        fs::set_permissions(mode_path, fs::Permissions::from_mode(changed_mode)).unwrap();
        recorded_write(&session, 2, "later", b"after", b"latest\n");
        let latest = session.diff(None, &[], &r).unwrap();
        assert_eq!(latest.0, "ok");
        assert!(latest.1.starts_with("Turn 2\n") && latest.1.contains("+latest\n"));
        let (held, reread) = {
            let h = session.history.lock().unwrap();
            (h.held, h.reread.clone())
        };
        let (code, text) = session.diff(Some(1), &[], &r).unwrap();
        assert_eq!(code, "partial");
        for expected in [
            "\"changed\": conflict: changed after the turn",
            "\"missing\": conflict: missing",
            "\"link\": conflict: path is a link",
            "\"undone\": undone",
            "\"later\": conflict: changed again in turn 2",
            "\"mode\": conflict: changed after the turn",
            "\"ok\": edited +1 -1",
        ] {
            assert!(text.contains(expected), "{expected:?} not in {text}");
        }
        assert_eq!(text.matches("@@ -1,1 +1,1 @@").count(), 1);
        assert!(!text.contains("personal content") && !text.contains("symlink target"));
        assert!(text.ends_with(COVERAGE));
        assert_eq!(
            session.diff(Some(1), &["undone".into()], &r).unwrap().0,
            "refused"
        );
        assert_eq!(
            session.diff(Some(9), &[], &r).unwrap_err(),
            "Unknown turn 9"
        );
        let unknown = ["unknown".into()];
        assert_eq!(
            session.diff(Some(1), &unknown, &r).unwrap_err(),
            session
                .replay(false, Some(1), &unknown, TOTAL_LIMIT)
                .err()
                .unwrap()
        );
        assert_eq!(fs::read(path("ok")).unwrap(), b"after");
        assert_eq!(crate::user_read_gate::written(&path("ok")), Some(written));
        assert_eq!(session.history.lock().unwrap().reread, reread);
        assert_held(&session, held);
        assert_eq!(session.diff(Some(1), &[], &r).unwrap().1, text);
    }

    #[test]
    fn quotes_paths_without_escaping_thai_marks() {
        assert_eq!(quote_path("บันทึก\"\\\n\u{1b}"), r#""บันทึก\"\\\n\u{1b}""#);
    }

    #[test]
    fn note_read_survives_a_poisoned_exclusion_lock() {
        let dir = tempfile::tempdir().unwrap();
        let session = Session::new(test_context(&dir));
        let path = session.ctx.root.join("seen");
        session.history.lock().unwrap().reread.insert(
            Path::new("seen").to_path_buf(),
            ContentWitness::NotFileScoped,
        );
        std::thread::scope(|scope| {
            let poison = scope.spawn(|| {
                let _guard = session.exclusion.write().unwrap();
                panic!("expected: poisons the exclusion lock");
            });
            assert!(poison.join().is_err());
        });
        assert!(session.exclusion.is_poisoned());
        session.note_read(&path, ContentWitness::Unavailable);
        assert_eq!(
            session.history.lock().unwrap().reread[Path::new("seen")],
            ContentWitness::Unavailable
        );
    }

    #[test]
    fn note_read_takes_the_exclusion_lock() {
        let dir = tempfile::tempdir().unwrap();
        let session = Session::new(test_context(&dir));
        let path = session.ctx.root.join("seen");
        session.history.lock().unwrap().reread.insert(
            Path::new("seen").to_path_buf(),
            ContentWitness::NotFileScoped,
        );
        let guard = session.exclusion.write().unwrap();
        let (done_tx, done_rx) = std::sync::mpsc::channel();
        std::thread::scope(|scope| {
            let session = &session;
            let path = &path;
            let done_tx = done_tx.clone();
            scope.spawn(move || {
                session.note_read(path, ContentWitness::Unavailable);
                let _ = done_tx.send(());
            });
            assert!(
                matches!(
                    done_rx.recv_timeout(std::time::Duration::from_millis(200)),
                    Err(std::sync::mpsc::RecvTimeoutError::Timeout)
                ),
                "note_read ran while the exclusion write lock was held"
            );
            drop(guard);
            done_rx
                .recv_timeout(WAIT)
                .expect("note_read ran after the lock was released");
        });
        assert_eq!(
            session.history.lock().unwrap().reread[Path::new("seen")],
            ContentWitness::Unavailable
        );
    }

    #[test]
    fn trim_counts_the_lost_redo_of_an_empty_file() {
        let dir = tempfile::tempdir().unwrap();
        let session = Session::new(test_context(&dir));
        recorded_write(&session, 1, "empty", b"", b"");
        recorded_write(&session, 1, "data", b"ABCD", b"edit");
        session
            .replay(
                false,
                Some(1),
                &["empty".into(), "data".into()],
                TOTAL_LIMIT,
            )
            .unwrap();
        let lost = session.history.lock().unwrap().trim(4);
        assert_eq!(lost, 2, "an empty file loses its redo too");
    }

    #[test]
    fn diff_redacts_a_secret_in_a_file_name() {
        let dir = tempfile::tempdir().unwrap();
        let session = Session::new(test_context(&dir));
        let secret = "madeup-secret-value";
        let redactor = SecretRedactor::new(&std::collections::HashMap::from([(
            "TEST".to_string(),
            secret.to_string(),
        )]));
        recorded_write(
            &session,
            1,
            "note-madeup-secret-value.txt",
            b"before",
            b"after",
        );
        let (code, text) = session.diff(None, &[], &redactor).unwrap();
        assert_eq!(code, "ok");
        assert!(text.contains("[REDACTED:TEST]"), "{text}");
        assert!(
            !text.contains(secret),
            "a secret filename was shown: {text}"
        );
    }

    fn interrupted_writes(ctx: &ConfinementContext) {
        let path = |name| ctx.root.join(name);
        let write = |name, content| write_file_with_ctx(name, content, ctx).unwrap();
        let replay_path = |redo, turn, name: &str| {
            replay(redo, Some(turn), &[name.into()])
                .unwrap()
                .files
                .remove(0)
                .1
        };
        let held = || SESSION.get().unwrap().history.lock().unwrap().held;

        for name in ["retry", "same-turn", "deleted", "undone", "oversized"] {
            fs::write(path(name), "A").unwrap();
        }
        let initial = held();
        start_turn(1);
        write("retry", "B");
        end_turn();
        fs::write(path("retry"), "human C").unwrap();
        start_turn(1);
        write("retry", "D");
        end_turn();
        assert_eq!(held(), initial + b"human C".len());
        assert_eq!(replay_path(false, 1, "retry"), "undone");
        assert_eq!(fs::read(path("retry")).unwrap(), b"human C");
        assert_eq!(replay_path(true, 1, "retry"), "redone");
        assert_eq!(fs::read(path("retry")).unwrap(), b"D");

        let initial = held();
        start_turn(1);
        write("same-turn", "B");
        let old_mode = mode(&fs::metadata(path("same-turn")).unwrap());
        let other_mode = old_mode ^ 0o100;
        fs::set_permissions(path("same-turn"), fs::Permissions::from_mode(other_mode)).unwrap();
        write("same-turn", "D");
        write("deleted", "B");
        fs::remove_file(path("deleted")).unwrap();
        write("deleted", "D");
        write("oversized", "B");
        File::options()
            .write(true)
            .open(path("oversized"))
            .unwrap()
            .set_len(FILE_LIMIT as u64 + 1)
            .unwrap();
        write("oversized", "D");
        write("undone", "first attempt");
        end_turn();
        assert_eq!(held(), initial + 2);
        assert_eq!(replay_path(false, 1, "same-turn"), "undone");
        assert_eq!(fs::read(path("same-turn")).unwrap(), b"B");
        assert_eq!(mode(&fs::metadata(path("same-turn")).unwrap()), other_mode);
        assert_eq!(replay_path(false, 1, "deleted"), "undone");
        assert!(!path("deleted").exists());
        assert_eq!(replay_path(true, 1, "deleted"), "redone");
        assert_eq!(fs::read(path("deleted")).unwrap(), b"D");
        assert_eq!(
            replay_path(false, 1, "oversized"),
            "not covered: too large to undo"
        );
        assert_eq!(fs::read(path("oversized")).unwrap(), b"D");

        assert_eq!(replay_path(false, 1, "undone"), "undone");
        let before_redo = held();
        start_turn(1);
        write("undone", "second attempt");
        end_turn();
        assert_eq!(held(), before_redo - b"first attempt".len());
        assert_eq!(replay_path(false, 1, "undone"), "undone");
        assert_eq!(fs::read(path("undone")).unwrap(), b"A");
    }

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
        let redactor = SecretRedactor::new(&Default::default());
        let (code, patch) = diff(None, &[], &redactor).unwrap();
        assert_eq!(code, "ok");
        assert!(patch.contains("\"editable\": edited +1 -1\n@@ -1,1 +1,1 @@\n-one\n"));
        assert!(patch.contains("+three\n") && !patch.lines().any(|l| matches!(l, "-two" | "+two")));
        assert!(patch.contains("\"nested/has spaces\": created +1 -0\n@@ -0,0 +1,1 @@\n+created\n"));
        assert!(patch.contains("binary file, 3 -> 3 bytes"));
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
        write("worker", "recreated");
        edit("worker", "recreated", "edited").unwrap();
        assert_eq!(named(false, 2, "editable"), "undone");
        fresh("editable");
        assert!(edit("editable", "missing", "ignored").is_err());
        edit("editable", "three", "first").unwrap();
        edit("editable", "first", "second").unwrap();
        // Keep the later scenarios on the same input as before.
        write("editable", "four");

        interrupted_writes(&ctx);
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
        write("covered-earlier", "small");
        end_turn();
        assert!(named(true, 3, "c").contains("later tool write"));
        assert_eq!(bytes("c"), b"later tool");

        start_turn(5);
        let oversized = "x".repeat(FILE_LIMIT + 1);
        write("large", &oversized);
        write("covered-earlier", &oversized);
        end_turn();
        assert_eq!(
            named(false, 4, "covered-earlier"),
            "conflict: changed again in turn 5, which cannot be undone"
        );
        assert!(named(false, 5, "large").contains("too large"));
        let (code, patch) = diff(None, &["large".into()], &redactor).unwrap();
        assert_eq!(code, "refused");
        assert!(patch.contains("too large to undo") && !patch.contains("@@"));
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
        concurrent_native_calls(&ctx);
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
        let session = Session::new(ctx);
        session.history.lock().unwrap().active = Some(1);
        let recording = Recording::new(Some(&session));
        let path_lock = recording.lock_path(&root.join(name));
        session
            .history
            .lock()
            .unwrap()
            .reread
            .insert(name.into(), ContentWitness::Unavailable);
        let fail = || Err(io::Error::other("simulated failure"));
        assert!(path_lock
            .record(&mut file, Some(b"before"), b"desired", |_| (false, fail()))
            .is_err());
        assert!(session.history.lock().unwrap().turns.is_empty());
        assert!(path_lock
            .record(&mut file, Some(b"before"), b"desired", |file| {
                file.set_len(0).unwrap();
                file.write_all(b"part").unwrap();
                (true, fail())
            })
            .is_err());
        assert!(path_lock.require_read(ContentWitness::Unavailable).is_err());
        drop(path_lock);
        drop(recording);
        assert_eq!(
            session.replay(false, None, &[], TOTAL_LIMIT).unwrap().files[0].1,
            "undone"
        );
        assert_eq!(fs::read(root.join(name)).unwrap(), b"before");
        assert_eq!(
            session.replay(true, None, &[], TOTAL_LIMIT).unwrap().files[0].1,
            "redone"
        );
        assert_eq!(fs::read(root.join(name)).unwrap(), b"part");
    }
}
