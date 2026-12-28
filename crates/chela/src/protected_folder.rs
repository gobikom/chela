//! `--no-commands` and the work folder: a job writes files there, so it must not overlap a
//! settings folder whose files make the next chela or claude run a command.

use std::path::{Component, Path, PathBuf};

/// The stable code a client matches on, in the driver's message and a child's error event.
pub(crate) const CODE: &str = "protected_work_folder";
/// The driver's exit code for this refusal and nothing else.
pub(crate) const EXIT: u8 = 12;

/// Why the current work folder is refused: it is, holds or is inside `$CHELA_HOME`,
/// `~/.chela` (workers.toml is read there even with `CHELA_HOME` set),
/// `$CLAUDE_CONFIG_DIR` or `~/.claude`, or a link directly in one of them leads there (a
/// dotfiles repo). A current directory or settings folder that cannot be read is refused too.
pub(crate) fn refusal() -> Option<String> {
    let Ok(work) = std::env::current_dir() else {
        return Some("--no-commands cannot read the work folder".into());
    };
    let env = |key| std::env::var_os(key).filter(|v| !v.is_empty());
    let home = env("HOME").map(PathBuf::from);
    let settings = [
        chela_transport::home::explicit_chela_home().ok().flatten(),
        env("CLAUDE_CONFIG_DIR").map(PathBuf::from),
        home.as_ref().map(|h| h.join(".chela")),
        home.map(|h| h.join(".claude")),
    ];
    let work = resolve(&work, 0);
    let overlaps = |path: &Path| {
        let real = resolve(path, 0);
        within(&work, &real) || within(&real, &work)
    };
    settings.into_iter().flatten().find_map(|dir| {
        (overlaps(&dir) || links(&dir).map_or(true, |l| l.iter().any(|p| overlaps(p)))).then(|| {
            format!(
                "--no-commands refuses this work folder: it is, holds or is inside the \
                 settings folder {} or the target of a link in it; choose another folder",
                dir.display()
            )
        })
    })
}

/// The symlinks directly in `dir`; none when it does not exist.
fn links(dir: &Path) -> std::io::Result<Vec<PathBuf>> {
    let entries = match std::fs::read_dir(dir) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(vec![]),
        entries => entries?,
    };
    let mut found = vec![];
    for entry in entries {
        let entry = entry?;
        if entry.file_type()?.is_symlink() {
            found.push(entry.path());
        }
    }
    Ok(found)
}

/// `path` made absolute with every symlink followed, a missing tail kept: the path it has,
/// or would have once created.
fn resolve(path: &Path, depth: u8) -> PathBuf {
    let absolute = std::path::absolute(path).unwrap_or_else(|_| path.into());
    let mut out = PathBuf::new();
    for part in absolute.components() {
        match part {
            Component::ParentDir => {
                out.pop();
            }
            Component::CurDir => {}
            part => out.push(part),
        }
        // Bounded, so a symlink loop ends.
        if depth < 32 {
            if let Ok(target) = std::fs::read_link(&out) {
                out.pop();
                out = resolve(&out.join(target), depth + 1);
            }
        }
    }
    out
}

/// `inner` is `outer` or below it: by name, or by file identity, which covers another
/// letter case or spelling of the same folder. The work folder exists, so any overlap has a
/// side on disk to identify. Windows has no identity here and folds case instead.
fn within(inner: &Path, outer: &Path) -> bool {
    let fold = |path: &Path| -> PathBuf {
        if cfg!(windows) {
            path.to_string_lossy().to_lowercase().into()
        } else {
            path.into()
        }
    };
    fold(inner).starts_with(fold(outer))
        || identity(outer).is_some_and(|id| inner.ancestors().any(|a| identity(a) == Some(id)))
}

#[cfg(unix)]
fn identity(path: &Path) -> Option<(u64, u64)> {
    use std::os::unix::fs::MetadataExt as _;
    std::fs::metadata(path).ok().map(|m| (m.dev(), m.ino()))
}

#[cfg(not(unix))]
fn identity(_: &Path) -> Option<(u64, u64)> {
    None
}
