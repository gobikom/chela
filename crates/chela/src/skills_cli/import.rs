//! `chela skills import <dir|file.md> [--name NAME] [--replace] [--json]` (chela#45 PR2): copies
//! one skill into the current folder's project as `.claude/skills/NAME/` (the package form).
//! Nothing is executed or followed: a symlink anywhere refuses, written files are 0644 and
//! directories 0755. The copy is built in a sibling directory and renamed into place, so a skill
//! is never half written. No path is ever printed.
use super::{redactor, Failure};
use chela_kernel::skills::{valid_skill_name, SkillRegistry, SkillSource};
use chela_kernel::BUILTIN_NAMES;
use serde_json::json;
use std::fs;
use std::io::{self, Read, Write};
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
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

struct Source {
    /// (path relative to the skill directory, absolute path); directories first.
    dirs: Vec<PathBuf>,
    files: Vec<(PathBuf, PathBuf)>,
}

/// Lists a source without following anything; every refusal is a code, nothing is skipped.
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
        dirs: Vec::new(),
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
        found.files.push(("SKILL.md".into(), source.to_path_buf()));
        return limits(found, meta.len());
    }
    if !kind.is_dir() {
        return Err((1, "invalid_skill"));
    }
    let (mut bytes, mut pending) = (0, vec![PathBuf::new()]);
    while let Some(relative) = pending.pop() {
        let mut entries = fs::read_dir(source.join(&relative))
            .and_then(|read| read.collect::<io::Result<Vec<_>>>())
            .map_err(io_error)?;
        entries.sort_by_key(fs::DirEntry::file_name);
        for entry in entries {
            let name = entry.file_name();
            let (rel, abs) = (relative.join(&name), entry.path());
            let kind = entry.file_type().map_err(io_error)?;
            if kind.is_symlink() {
                return Err((1, "symlink"));
            }
            if !plain(&name) || !(kind.is_dir() || kind.is_file()) {
                return Err((1, "invalid_skill"));
            }
            if rel.components().count() > MAX_COMPONENTS {
                return Err((1, "too_large"));
            }
            if kind.is_dir() {
                found.dirs.push(rel.clone());
                pending.push(rel);
            } else {
                bytes += entry.metadata().map_err(io_error)?.len();
                found.files.push((rel, abs));
            }
            if found.dirs.len() + found.files.len() > MAX_ENTRIES {
                return Err((1, "too_large"));
            }
        }
    }
    if !found
        .files
        .iter()
        .any(|(rel, _)| rel == Path::new("SKILL.md"))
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

/// Copies one regular file, refusing a symlink swapped in since `inspect`, and never more than
/// the size cap: `budget` is what the whole skill may still take.
fn copy_file(from: &Path, to: &Path, budget: &mut u64, text: bool) -> Result<(), Failure> {
    let mut input = fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW)
        .open(from)
        .map_err(|e| match e.raw_os_error() {
            Some(libc::ELOOP) => (1, "symlink"),
            _ => (3, "io_error"),
        })?;
    if !input.metadata().map_err(io_error)?.is_file() {
        return Err((1, "invalid_skill"));
    }
    let mut bytes = Vec::new();
    (&mut input)
        .take(*budget + 1)
        .read_to_end(&mut bytes)
        .map_err(io_error)?;
    *budget = budget
        .checked_sub(bytes.len() as u64)
        .ok_or((1, "too_large"))?;
    if text && std::str::from_utf8(&bytes).is_err() {
        return Err((1, "invalid_skill"));
    }
    let mut output = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o644)
        .open(to)
        .map_err(io_error)?;
    output.write_all(&bytes).map_err(io_error)?;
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
    if !valid_skill_name(name) || !crate::start_name(&redactor(), name) {
        return Err((2, "invalid_name"));
    }
    if BUILTIN_NAMES.contains(&name) {
        return Err((1, "reserved"));
    }
    let home = chela_kernel::config::default_home().map_err(|_| (3, "home_unresolved"))?;
    let disabled = crate::mcp_cli::read_config(&home)
        .map_err(super::classify)?
        .disabled_skills()
        .contains(name);
    let cwd = std::env::current_dir().map_err(|_| (3, "cwd_unresolved"))?;
    let found = inspect(source)?;
    let (claude, skills) = (cwd.join(".claude"), cwd.join(".claude/skills"));
    let target = skills.join(name);
    let present = if !dir_exists(&claude)? || !dir_exists(&skills)? {
        None
    } else {
        match fs::symlink_metadata(&target) {
            Ok(meta) if meta.file_type().is_symlink() => return Err((1, "symlink")),
            Ok(meta) => Some(meta),
            Err(e) if e.kind() == io::ErrorKind::NotFound => None,
            Err(_) => return Err((3, "io_error")),
        }
    };
    // A command of the same name at this level is found first and would hide the package.
    let shadowed = SkillRegistry::discover_with(&cwd, &mut |_| {})
        .get(name)
        .is_some_and(|d| d.dir_depth == 0 && d.source == SkillSource::ProjectCommands);
    if shadowed
        || present
            .as_ref()
            .is_some_and(|m| !args.replace || !m.is_dir())
    {
        return Err((1, "exists"));
    }
    ensure_dir(&claude)?;
    ensure_dir(&skills)?;
    let staging = tempfile::Builder::new()
        .prefix(".chela-import-")
        .tempdir_in(&skills)
        .map_err(io_error)?;
    let mut budget = MAX_BYTES;
    for dir in &found.dirs {
        ensure_dir(&staging.path().join(dir))?;
    }
    // SKILL.md goes last, so a half-built staging directory never lists as a skill.
    let (last, rest): (Vec<_>, Vec<_>) = found.files.iter().partition(|(rel, _)| rel == "SKILL.md");
    for (rel, abs) in rest.into_iter().chain(last) {
        copy_file(
            abs,
            &staging.path().join(rel),
            &mut budget,
            rel == "SKILL.md",
        )?;
    }
    if !lists_as_a_skill(name, &staging.path().join("SKILL.md"))? {
        return Err((1, "invalid_skill"));
    }
    // exec-ok: the finished skill directory made 0755, never executed.
    fs::set_permissions(staging.path(), fs::Permissions::from_mode(0o755)).map_err(io_error)?;
    let replaced = present.is_some();
    // The replaced copy waits in `.claude/`, where discovery never looks, until it is dropped.
    let old = replaced
        .then(|| {
            tempfile::Builder::new()
                .prefix(".chela-import-old-")
                .tempdir_in(&claude)
        })
        .transpose()
        .map_err(io_error)?;
    if let Some(old) = &old {
        fs::rename(&target, old.path().join("skill")).map_err(io_error)?;
    }
    if let Err(e) = fs::rename(staging.path(), &target) {
        if let Some(old) = &old {
            let _ = fs::rename(old.path().join("skill"), &target);
        }
        return Err(
            if e.kind() == io::ErrorKind::AlreadyExists || e.raw_os_error() == Some(libc::ENOTEMPTY)
            {
                (1, "exists")
            } else {
                (3, "io_error")
            },
        );
    }
    // `staging` names nothing now (renamed away); dropping `old` removes the replaced copy.
    drop(old);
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
