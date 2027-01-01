//! `chela skills import <dir|file.md> [--name NAME] [--replace] [--json]` (chela#45 PR2): copies
//! one skill into the current folder's project as `.claude/skills/NAME/` (the package form).
//! Nothing is executed or followed: a symlink anywhere refuses, written files are 0644 and
//! directories 0755. The copy is built in a sibling directory and renamed into place, so a skill
//! is never half written. No path is ever printed.
use super::{redactor, Failure};
use chela_kernel::skills::{valid_skill_name, SkillRegistry, SkillSource};
use chela_kernel::BUILTIN_NAMES;
use serde_json::json;
use std::collections::HashMap;
use std::fs;
use std::io::{self, Read, Write};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};

const MAX_COMPONENTS: usize = 4;
const MAX_ENTRIES: usize = 64;
const MAX_BYTES: u64 = 1 << 20;

struct Args<'a> {
    source: &'a str,
    name: Option<&'a str>,
    replace: bool,
    json: bool,
}

fn parse<'a>(args: &[&'a str]) -> Result<Args<'a>, Failure> {
    let mut parsed = Args {
        source: "",
        name: None,
        replace: false,
        json: false,
    };
    let (mut source, mut rest) = (None, args.iter());
    while let Some(&arg) = rest.next() {
        match arg {
            "--json" if !parsed.json => parsed.json = true,
            "--replace" if !parsed.replace => parsed.replace = true,
            "--name" if parsed.name.is_none() => match rest.next() {
                Some(&name) if !name.starts_with('-') => parsed.name = Some(name),
                _ => return Err((2, "usage")),
            },
            _ if arg.starts_with('-') || source.is_some() => return Err((2, "usage")),
            _ => source = Some(arg),
        }
    }
    parsed.source = source.ok_or((2, "usage"))?;
    Ok(parsed)
}

fn io_error(_: io::Error) -> Failure {
    (3, "io_error")
}

/// A name or directory entry made of printable UTF-8 only.
fn plain(name: &std::ffi::OsStr) -> bool {
    name.to_str()
        .is_some_and(|s| !s.is_empty() && !s.chars().any(char::is_control))
}

/// (device, inode): what `inspect` saw, compared again when the file is opened.
type Id = (u64, u64);

fn id(meta: &fs::Metadata) -> Id {
    (meta.dev(), meta.ino())
}

struct Source {
    root: PathBuf,
    /// Directories below the root (relative paths, parents first).
    dirs: Vec<PathBuf>,
    /// The root (as "") and every directory in `dirs`, as `inspect` saw them.
    ids: HashMap<PathBuf, Id>,
    /// (path relative to the skill directory, absolute path, identity).
    files: Vec<(PathBuf, PathBuf, Id)>,
}

impl Source {
    /// Every directory from the root down to `rel`'s parent is still the one `inspect` saw: not
    /// a symlink, not swapped. Checked before a file is opened and again after.
    fn chain_intact(&self, rel: &Path) -> Result<(), Failure> {
        for ancestor in rel.ancestors().skip(1) {
            let Some(seen) = self.ids.get(ancestor) else {
                continue;
            };
            let meta = fs::symlink_metadata(self.root.join(ancestor)).map_err(io_error)?;
            if meta.file_type().is_symlink() || !meta.is_dir() || id(&meta) != *seen {
                return Err((1, "symlink"));
            }
        }
        Ok(())
    }
}

/// A regular file with one name only: a second hard link could be a file planted from elsewhere.
fn refuse_linked(meta: &fs::Metadata) -> Result<(), Failure> {
    if meta.nlink() > 1 {
        return Err((1, "hardlink"));
    }
    Ok(())
}

/// Lists a source without following anything; every refusal is a code. The one thing skipped is
/// a `.DS_Store` file (macOS Finder metadata): not listed, so not copied, counted or limited.
fn inspect(source: &Path) -> Result<Source, Failure> {
    let meta = fs::symlink_metadata(source).map_err(|e| match e.kind() {
        io::ErrorKind::NotFound => (1, "not_found"),
        _ => (3, "io_error"),
    })?;
    let kind = meta.file_type();
    if kind.is_symlink() {
        return Err((1, "symlink"));
    }
    let mut found = Source {
        root: source.to_path_buf(),
        dirs: Vec::new(),
        ids: HashMap::new(),
        files: Vec::new(),
    };
    if kind.is_file() {
        let md = source
            .extension()
            .and_then(|e| e.to_str())
            .is_some_and(|e| e.eq_ignore_ascii_case("md"));
        if !md {
            return Err((1, "invalid_skill"));
        }
        refuse_linked(&meta)?;
        found
            .files
            .push(("SKILL.md".into(), source.to_path_buf(), id(&meta)));
        return limits(found, meta.len());
    }
    if !kind.is_dir() {
        return Err((1, "invalid_skill"));
    }
    found.ids.insert(PathBuf::new(), id(&meta));
    let (mut bytes, mut pending) = (0, vec![PathBuf::new()]);
    while let Some(relative) = pending.pop() {
        let mut entries = fs::read_dir(source.join(&relative))
            .and_then(|read| read.collect::<io::Result<Vec<_>>>())
            .map_err(io_error)?;
        // The listing came from the directory seen before, not from a link swapped in since.
        found.chain_intact(&relative.join("x"))?;
        entries.sort_by_key(fs::DirEntry::file_name);
        for entry in entries {
            let name = entry.file_name();
            let (rel, abs) = (relative.join(&name), entry.path());
            let meta = entry.metadata().map_err(io_error)?;
            let kind = meta.file_type();
            if kind.is_symlink() {
                return Err((1, "symlink"));
            }
            // A hard-linked one falls through to `refuse_linked`, a directory is walked.
            if kind.is_file() && name == ".DS_Store" && refuse_linked(&meta).is_ok() {
                continue;
            }
            if !plain(&name) || !(kind.is_dir() || kind.is_file()) {
                return Err((1, "invalid_skill"));
            }
            if rel.components().count() > MAX_COMPONENTS {
                return Err((1, "too_large"));
            }
            if kind.is_dir() {
                found.dirs.push(rel.clone());
                found.ids.insert(rel.clone(), id(&meta));
                pending.push(rel);
            } else {
                refuse_linked(&meta)?;
                bytes += meta.len();
                found.files.push((rel, abs, id(&meta)));
            }
            if found.dirs.len() + found.files.len() > MAX_ENTRIES {
                return Err((1, "too_large"));
            }
        }
    }
    if !found
        .files
        .iter()
        .any(|(rel, _, _)| rel == Path::new("SKILL.md"))
    {
        return Err((1, "invalid_skill"));
    }
    limits(found, bytes)
}

fn limits(found: Source, bytes: u64) -> Result<Source, Failure> {
    if bytes > MAX_BYTES {
        return Err((1, "too_large"));
    }
    Ok(found)
}

/// Whether `path` is a directory; a symlink (never followed) or anything else is a refusal.
fn dir_exists(path: &Path) -> Result<bool, Failure> {
    match fs::symlink_metadata(path) {
        Ok(meta) if meta.file_type().is_symlink() => Err((1, "symlink")),
        Ok(meta) if meta.is_dir() => Ok(true),
        Ok(_) => Err((3, "io_error")),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(_) => Err((3, "io_error")),
    }
}

fn ensure_dir(path: &Path) -> Result<(), Failure> {
    if !dir_exists(path)? {
        fs::create_dir(path).map_err(io_error)?;
        // exec-ok: a directory made 0755 whatever the umask, never executed.
        fs::set_permissions(path, fs::Permissions::from_mode(0o755)).map_err(io_error)?;
    }
    Ok(())
}

/// Copies one regular file. It is opened without following a link and without blocking (a FIFO
/// swapped in cannot hang the import), then must be the same single-named regular file `inspect`
/// saw, under directories that are still the ones it saw. `budget` is what the skill may still take.
fn copy_file(
    source: &Source,
    (rel, from, seen): &(PathBuf, PathBuf, Id),
    to: &Path,
    budget: &mut u64,
) -> Result<(), Failure> {
    source.chain_intact(rel)?;
    let mut input = fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(from)
        .map_err(|e| match e.raw_os_error() {
            Some(libc::ELOOP) => (1, "symlink"),
            _ => (3, "io_error"),
        })?;
    let meta = input.metadata().map_err(io_error)?;
    if !meta.is_file() {
        return Err((1, "invalid_skill"));
    }
    if id(&meta) != *seen {
        return Err((1, "symlink"));
    }
    refuse_linked(&meta)?;
    source.chain_intact(rel)?;
    let mut bytes = Vec::new();
    (&mut input)
        .take(*budget + 1)
        .read_to_end(&mut bytes)
        .map_err(io_error)?;
    *budget = budget
        .checked_sub(bytes.len() as u64)
        .ok_or((1, "too_large"))?;
    if rel == "SKILL.md" && std::str::from_utf8(&bytes).is_err() {
        return Err((1, "invalid_skill"));
    }
    write_file(to, &bytes)
}

pub(super) fn write_file(to: &Path, bytes: &[u8]) -> Result<(), Failure> {
    let mut output = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o644)
        .open(to)
        .map_err(io_error)?;
    output.write_all(bytes).map_err(io_error)?;
    output
        .set_permissions(fs::Permissions::from_mode(0o644))
        .map_err(io_error)
}

/// The same loader discovery uses, run on a throwaway project holding only this SKILL.md.
fn lists_as_a_skill(name: &str, skill_md: &Path) -> Result<bool, Failure> {
    let probe = tempfile::tempdir().map_err(io_error)?;
    let dir = probe.path().join(".claude/skills").join(name);
    fs::create_dir_all(&dir).map_err(io_error)?;
    fs::copy(skill_md, dir.join("SKILL.md")).map_err(io_error)?;
    let found = SkillRegistry::discover_with(probe.path(), &mut |_| {});
    Ok(found.get(name).is_some())
}

/// Swaps two directories in one step where the OS can (Linux renameat2, macOS renamex_np).
fn exchange(a: &Path, b: &Path) -> io::Result<()> {
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;
    let c = |p: &Path| CString::new(p.as_os_str().as_bytes()).map_err(io::Error::other);
    let (a, b) = (c(a)?, c(b)?);
    #[cfg(target_os = "linux")]
    // SAFETY: two valid NUL-terminated paths that outlive the call.
    let r = unsafe {
        libc::syscall(
            libc::SYS_renameat2,
            libc::AT_FDCWD,
            a.as_ptr(),
            libc::AT_FDCWD,
            b.as_ptr(),
            libc::RENAME_EXCHANGE,
        )
    };
    #[cfg(target_os = "macos")]
    // SAFETY: two valid NUL-terminated paths that outlive the call.
    let r = unsafe { libc::renamex_np(a.as_ptr(), b.as_ptr(), libc::RENAME_SWAP) };
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    let r = {
        let _ = (a, b);
        return Err(io::ErrorKind::Unsupported.into());
    };
    if r == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

/// Puts `staging` at `target`. A replace swaps the two in one step, so a Ctrl-C leaves the old
/// skill or the new one and never neither; where the swap is unsupported it moves the old copy
/// aside first (see [`swap_by_rename`]).
fn install(staging: &Path, target: &Path, claude: &Path, replace: bool) -> Result<(), Failure> {
    if replace {
        match exchange(staging, target) {
            Ok(()) => return Ok(()),
            Err(e)
                if e.kind() == io::ErrorKind::Unsupported
                    || matches!(
                        e.raw_os_error(),
                        Some(libc::EINVAL | libc::ENOTSUP | libc::ENOSYS)
                    ) => {}
            Err(_) => return Err((3, "io_error")),
        }
        return swap_by_rename(staging, target, claude, || {});
    }
    rename_in(staging, target)
}

fn rename_in(staging: &Path, target: &Path) -> Result<(), Failure> {
    fs::rename(staging, target).map_err(|e| {
        if e.kind() == io::ErrorKind::AlreadyExists || e.raw_os_error() == Some(libc::ENOTEMPTY) {
            (1, "exists")
        } else {
            (3, "io_error")
        }
    })
}

/// The fallback replace: the old copy waits in `.claude/` (discovery never looks there), the new
/// one is renamed in, and only then is the old one removed. If the new one cannot go in and the old
/// one cannot be put back (a concurrent import took the name), the old copy is kept in
/// `.claude/.chela-import-old-*` and never deleted. A Ctrl-C between the two renames leaves it
/// there too.
fn swap_by_rename(
    staging: &Path,
    target: &Path,
    claude: &Path,
    after_aside: impl FnOnce(),
) -> Result<(), Failure> {
    let old = tempfile::Builder::new()
        .prefix(".chela-import-old-")
        .tempdir_in(claude)
        .map_err(io_error)?;
    let aside = old.path().join("skill");
    fs::rename(target, &aside).map_err(io_error)?;
    after_aside();
    let Err(failure) = rename_in(staging, target) else {
        return Ok(());
    };
    if fs::rename(&aside, target).is_err() {
        let _ = old.keep();
        return Err((3, "io_error"));
    }
    Err(failure)
}

pub(super) fn run(args: &[&str]) -> Result<(), Failure> {
    let args = parse(args)?;
    // Components drop a trailing slash, which would make the kernel follow a symlinked source.
    let source: PathBuf = Path::new(args.source).components().collect();
    let source = source.as_path();
    let derived = if source.is_dir() && !source.is_symlink() {
        source.file_name()
    } else {
        source.file_stem()
    };
    let name = match (args.name, derived.and_then(|n| n.to_str())) {
        (Some(name), _) | (None, Some(name)) => name,
        (None, None) => return Err((2, "invalid_name")),
    };
    validate_name(name)?;
    let home = chela_kernel::config::default_home().map_err(|_| (3, "home_unresolved"))?;
    let disabled = crate::mcp_cli::read_config(&home)
        .map_err(super::classify)?
        .disabled_skills()
        .contains(name);
    let cwd = std::env::current_dir().map_err(|_| (3, "cwd_unresolved"))?;
    let found = inspect(source)?;
    let replaced = Target::check(&cwd, name, args.replace)?.write(|dir| copy(&found, dir))?;
    let files = found.files.len();
    if args.json {
        println!(
            "{}",
            json!({"name": name, "location": "cwd", "files": files,
                   "replaced": replaced, "enabled": !disabled})
        );
    } else {
        println!("{} {name}", if replaced { "replaced" } else { "imported" });
        if disabled {
            println!("{name} is disabled; chela skills enable {name} turns it on");
        }
    }
    Ok(())
}

pub(super) fn validate_name(name: &str) -> Result<(), Failure> {
    if !valid_skill_name(name) || !crate::start_name(&redactor(), name) {
        return Err((2, "invalid_name"));
    }
    if BUILTIN_NAMES.contains(&name) {
        return Err((1, "reserved"));
    }
    Ok(())
}

pub(super) struct Target<'a> {
    name: &'a str,
    claude: PathBuf,
    skills: PathBuf,
    path: PathBuf,
    present: bool,
}

impl<'a> Target<'a> {
    pub(super) fn check(cwd: &Path, name: &'a str, replace: bool) -> Result<Self, Failure> {
        let (claude, skills) = (cwd.join(".claude"), cwd.join(".claude/skills"));
        let path = skills.join(name);
        let present = if !dir_exists(&claude)? || !dir_exists(&skills)? {
            false
        } else {
            match fs::symlink_metadata(&path) {
                Ok(meta) if meta.file_type().is_symlink() => return Err((1, "symlink")),
                Ok(meta) if replace && meta.is_dir() => true,
                Ok(_) => return Err((1, "exists")),
                Err(e) if e.kind() == io::ErrorKind::NotFound => false,
                Err(_) => return Err((3, "io_error")),
            }
        };
        // A command of the same name at this level is found first and would hide the package.
        if SkillRegistry::discover_with(cwd, &mut |_| {})
            .get(name)
            .is_some_and(|d| d.dir_depth == 0 && d.source == SkillSource::ProjectCommands)
        {
            return Err((1, "exists"));
        }
        Ok(Self {
            name,
            claude,
            skills,
            path,
            present,
        })
    }

    pub(super) fn write(
        self,
        build: impl FnOnce(&Path) -> Result<(), Failure>,
    ) -> Result<bool, Failure> {
        ensure_dir(&self.claude)?;
        ensure_dir(&self.skills)?;
        let staging = tempfile::Builder::new()
            .prefix(".chela-import-")
            .tempdir_in(&self.skills)
            .map_err(io_error)?;
        build(staging.path())?;
        if !lists_as_a_skill(self.name, &staging.path().join("SKILL.md"))? {
            return Err((1, "invalid_skill"));
        }
        // exec-ok: the finished skill directory made 0755, never executed.
        fs::set_permissions(staging.path(), fs::Permissions::from_mode(0o755)).map_err(io_error)?;
        install(staging.path(), &self.path, &self.claude, self.present)?;
        // After a swap the staging guard removes the replaced copy.
        Ok(self.present)
    }
}

fn copy(found: &Source, staging: &Path) -> Result<(), Failure> {
    let mut budget = MAX_BYTES;
    for dir in &found.dirs {
        ensure_dir(&staging.join(dir))?;
    }
    // SKILL.md goes last, so a half-built staging directory never lists as a skill.
    let (last, rest): (Vec<_>, Vec<_>) = found
        .files
        .iter()
        .partition(|(rel, _, _)| rel == "SKILL.md");
    for file in rest.into_iter().chain(last) {
        copy_file(found, file, &staging.join(&file.0), &mut budget)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn skill(dir: &Path, body: &str) {
        fs::create_dir_all(dir).unwrap();
        fs::write(dir.join("SKILL.md"), body).unwrap();
    }

    /// A concurrent import takes the name while the old copy is aside: the new skill cannot go in
    /// and the old one cannot be put back, so it is kept, never deleted.
    #[test]
    fn a_failed_restore_keeps_the_moved_aside_copy() {
        let root = tempfile::tempdir().unwrap();
        let claude = root.path().join(".claude");
        let (target, staging) = (
            claude.join("skills/x"),
            claude.join("skills/.chela-import-s"),
        );
        skill(&target, "old");
        skill(&staging, "new");
        let failure = swap_by_rename(&staging, &target, &claude, || {
            skill(&target, "other");
        })
        .unwrap_err();
        assert_eq!(failure, (3, "io_error"));
        assert_eq!(
            fs::read_to_string(target.join("SKILL.md")).unwrap(),
            "other"
        );
        let kept: Vec<_> = fs::read_dir(&claude)
            .unwrap()
            .flatten()
            .filter(|e| {
                e.file_name()
                    .to_string_lossy()
                    .starts_with(".chela-import-old-")
            })
            .collect();
        assert_eq!(kept.len(), 1);
        assert_eq!(
            fs::read_to_string(kept[0].path().join("skill/SKILL.md")).unwrap(),
            "old"
        );
    }

    /// A failure with a working restore puts the old skill back and leaves nothing behind.
    #[test]
    fn a_failed_swap_restores_the_old_copy() {
        let root = tempfile::tempdir().unwrap();
        let claude = root.path().join(".claude");
        let target = claude.join("skills/x");
        skill(&target, "old");
        let missing = claude.join("skills/.chela-import-gone");
        assert!(swap_by_rename(&missing, &target, &claude, || {}).is_err());
        assert_eq!(fs::read_to_string(target.join("SKILL.md")).unwrap(), "old");
        assert_eq!(fs::read_dir(&claude).unwrap().count(), 1);
    }

    #[test]
    fn exchange_swaps_two_directories_in_one_step() {
        let root = tempfile::tempdir().unwrap();
        let (a, b) = (root.path().join("a"), root.path().join("b"));
        skill(&a, "a");
        skill(&b, "b");
        if exchange(&a, &b).is_ok() {
            assert_eq!(fs::read_to_string(a.join("SKILL.md")).unwrap(), "b");
            assert_eq!(fs::read_to_string(b.join("SKILL.md")).unwrap(), "a");
        }
    }

    /// A listed source with `docs/a.txt`, then `after` runs (the swap), then `a.txt` is copied.
    fn copy_after(after: impl FnOnce(&Path)) -> Result<(), Failure> {
        let root = tempfile::tempdir().unwrap();
        let source = root.path().join("src");
        skill(&source, "s");
        fs::create_dir(source.join("docs")).unwrap();
        fs::write(source.join("docs/a.txt"), "a").unwrap();
        let listed = inspect(&source).unwrap();
        after(&source);
        let file = listed.files.iter().find(|f| f.0 == Path::new("docs/a.txt"));
        let out = root.path().join("out.txt");
        copy_file(&listed, file.unwrap(), &out, &mut MAX_BYTES.clone())
    }

    #[test]
    fn a_file_swapped_for_a_symlink_or_another_file_is_refused() {
        let swap = |make: fn(&Path, &Path)| {
            copy_after(|src| {
                let (file, other) = (src.join("docs/a.txt"), src.join("other.txt"));
                fs::write(&other, "x").unwrap();
                fs::remove_file(&file).unwrap();
                make(&other, &file);
            })
        };
        let link = |from: &Path, to: &Path| std::os::unix::fs::symlink(from, to).unwrap();
        let replace = |from: &Path, to: &Path| fs::rename(from, to).unwrap();
        assert_eq!(swap(link), Err((1, "symlink")));
        assert_eq!(swap(replace), Err((1, "symlink")));
    }

    /// A FIFO swapped in does not hang the import: it opens without blocking and is refused.
    #[test]
    fn a_file_swapped_for_a_fifo_is_refused_without_blocking() {
        let result = copy_after(|src| {
            let file = src.join("docs/a.txt");
            fs::remove_file(&file).unwrap();
            let path = std::ffi::CString::new(file.to_str().unwrap()).unwrap();
            // SAFETY: a valid NUL-terminated path.
            assert_eq!(unsafe { libc::mkfifo(path.as_ptr(), 0o600) }, 0);
        });
        assert_eq!(result, Err((1, "invalid_skill")));
    }

    /// A directory swapped for a symlink to another tree holding the same file name is refused.
    #[test]
    fn a_directory_swapped_for_a_symlink_is_refused() {
        let result = copy_after(|src| {
            let outside = src.parent().unwrap().join("outside");
            fs::create_dir(&outside).unwrap();
            fs::write(outside.join("a.txt"), "secret").unwrap();
            fs::rename(src.join("docs"), src.parent().unwrap().join("moved")).unwrap();
            std::os::unix::fs::symlink(&outside, src.join("docs")).unwrap();
        });
        assert_eq!(result, Err((1, "symlink")));
    }

    #[test]
    fn an_unswapped_file_copies() {
        assert_eq!(copy_after(|_| {}), Ok(()));
    }
}
