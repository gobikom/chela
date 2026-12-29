//! Advisory driver lock for `chela orchestrate --batch` (chela#256): one driver per
//! (canonical cwd, batch id). An OS `flock` on a file under `<home>/orchestrate-locks/`,
//! held for the life of the process, so a crashed driver never leaves a stale lock.
//! The std `File` opens close-on-exec, so a worker child never inherits it.
//! The file also holds the batch's sandbox level (chela#652), so a resume keeps it: one preset
//! name per line, appended before submission and removed on refusal only if both ledger reads
//! succeed and the rows are unchanged.
use std::fs::{File, OpenOptions};
use std::io::{self, Read, Seek, Write};
use std::path::{Path, PathBuf};

use chela_kernel::config::SandboxPreset;
use sha2::{Digest, Sha256};

#[derive(Debug)]
pub(crate) enum LockError {
    /// Another open file description holds the lock.
    Busy(PathBuf),
    Io(String),
}

/// `<home>/orchestrate-locks/<16 hex of sha256(cwd)>-<batch id>.lock`.
pub(crate) fn lock_path(home: &Path, cwd: &str, batch_id: &str) -> PathBuf {
    let digest = Sha256::digest(cwd.as_bytes());
    let hex: String = digest[..8].iter().map(|b| format!("{b:02x}")).collect();
    home.join("orchestrate-locks")
        .join(format!("{hex}-{batch_id}.lock"))
}

/// Most bytes a level record may hold: it only ever gets stricter, so three short lines.
const RECORD_MAX: u64 = 256;

/// chela#652: the stricter of two sandbox levels; `None` asks for nothing. The one place that
/// orders the presets, for the flag, the batch's record and the config alike.
pub(crate) fn strictest(
    a: Option<SandboxPreset>,
    b: Option<SandboxPreset>,
) -> Option<SandboxPreset> {
    let rank = |level: Option<SandboxPreset>| match level {
        None => 0,
        Some(SandboxPreset::DangerFullAccess) => 1,
        Some(SandboxPreset::WorkspaceWrite) => 2,
        Some(SandboxPreset::ReadOnly) => 3,
    };
    if rank(a) >= rank(b) {
        a
    } else {
        b
    }
}

/// The strictest level in a record of one preset per line; empty means none was recorded.
/// Anything else is an error, so a damaged record never reads as a looser level.
fn parse_record(bytes: &[u8]) -> Result<Option<SandboxPreset>, &'static str> {
    const BAD: &str = "the batch's sandbox record is not readable; use a new batch_id";
    if bytes.is_empty() {
        return Ok(None);
    }
    let text = std::str::from_utf8(bytes).map_err(|_| BAD)?;
    let lines = text.strip_suffix('\n').ok_or(BAD)?;
    lines.split('\n').try_fold(None, |level, line| {
        let next = line.parse::<SandboxPreset>().map_err(|_| BAD)?;
        Ok(strictest(level, Some(next)))
    })
}

/// The level recorded in an open lock file; leaves the position at the end of the record.
pub(crate) fn read_level(file: &mut File) -> Result<Option<SandboxPreset>, String> {
    let mut bytes = Vec::new();
    file.rewind()
        .map_err(|e| format!("seek the batch's sandbox record: {e}"))?;
    // One byte over the cap is enough to refuse.
    let read = file.take(RECORD_MAX + 1).read_to_end(&mut bytes);
    read.map_err(|e| format!("read the batch's sandbox record: {e}"))?;
    if bytes.len() as u64 > RECORD_MAX {
        return Err("the batch's sandbox record is too long; use a new batch_id".into());
    }
    parse_record(&bytes).map_err(Into::into)
}

/// [`read_level`] without the lock, for a driver that has not taken it yet.
pub(crate) fn peek_level(
    home: &Path,
    cwd: &str,
    batch_id: &str,
) -> Result<Option<SandboxPreset>, String> {
    match open(&lock_path(home, cwd, batch_id), false) {
        Ok(mut file) => read_level(&mut file),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(format!("open the batch's sandbox record: {e}")),
    }
}

/// Make `level` the least a later run of this batch gets. Return the old length if
/// a line was appended, so it can be removed without rewriting the older levels.
pub(crate) fn record_level(
    file: &mut File,
    level: Option<SandboxPreset>,
) -> Result<Option<u64>, String> {
    let recorded = read_level(file)?;
    if strictest(recorded, level) == recorded {
        return Ok(None);
    }
    let len = file
        .stream_position()
        .map_err(|e| format!("locate the batch's sandbox record: {e}"))?;
    let line = format!("{}\n", level.map_or("", SandboxPreset::as_str));
    file.write_all(line.as_bytes())
        .and_then(|()| file.sync_all())
        .map_err(|e| format!("write the batch's sandbox record: {e}"))?;
    Ok(Some(len))
}

pub(crate) fn restore_record(file: &File, len: u64) -> io::Result<()> {
    file.set_len(len).and_then(|()| file.sync_all())
}

fn open(path: &Path, create: bool) -> io::Result<File> {
    let mut options = OpenOptions::new();
    options
        .read(true)
        .write(create)
        .create(create)
        .truncate(false);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    options.open(path)
}

fn io_err(step: &str, e: &io::Error) -> LockError {
    LockError::Io(format!("{step}: {e}"))
}

/// Take the lock without waiting. The returned file must live as long as the driver.
pub(crate) fn acquire(
    home: &Path,
    cwd: &str,
    batch_id: &str,
) -> Result<(File, PathBuf), LockError> {
    let path = lock_path(home, cwd, batch_id);
    let dir = path.parent().unwrap_or(home);
    create_dir(dir).map_err(|e| io_err("create the lock directory", &e))?;
    let file = open(&path, true).map_err(|e| io_err("open the lock file", &e))?;
    let regular = file
        .metadata()
        .map_err(|e| io_err("stat the lock file", &e))?
        .is_file();
    if !regular {
        return Err(LockError::Io("the lock path is not a regular file".into()));
    }
    match file.try_lock() {
        Ok(()) => Ok((file, path)),
        Err(std::fs::TryLockError::WouldBlock) => Err(LockError::Busy(path)),
        Err(std::fs::TryLockError::Error(e)) => Err(io_err("lock the lock file", &e)),
    }
}

fn create_dir(dir: &Path) -> io::Result<()> {
    let mut builder = std::fs::DirBuilder::new();
    builder.recursive(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        builder.mode(0o700);
    }
    builder.create(dir)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn acquire_twice_is_busy_until_dropped() {
        let home = tempfile::tempdir().unwrap();
        let (first, path) = acquire(home.path(), "/w", "rel").unwrap();
        // flock is per open file description: a second open in this process conflicts too.
        assert!(matches!(acquire(home.path(), "/w", "rel"), Err(LockError::Busy(p)) if p == path));
        drop(first);
        assert!(acquire(home.path(), "/w", "rel").is_ok());
    }

    #[test]
    fn leftover_file_without_holder_acquires() {
        let home = tempfile::tempdir().unwrap();
        let path = lock_path(home.path(), "/w", "rel");
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(&path, "stale").unwrap();
        assert!(acquire(home.path(), "/w", "rel").is_ok());
    }

    #[test]
    fn lock_path_is_per_cwd_and_batch_and_inside_dir() {
        let home = Path::new("/h");
        let base = lock_path(home, "/w", "rel");
        assert_ne!(base, lock_path(home, "/x", "rel"));
        assert_ne!(base, lock_path(home, "/w", "other"));
        assert!(acquire(tempfile::tempdir().unwrap().path(), "/w", "other").is_ok());
        let dots = lock_path(home, "/w", "..");
        assert_eq!(dots.parent(), base.parent());
        assert!(dots
            .file_name()
            .unwrap()
            .to_str()
            .unwrap()
            .ends_with("-...lock"));
    }

    const RO: Option<SandboxPreset> = Some(SandboxPreset::ReadOnly);
    const WW: Option<SandboxPreset> = Some(SandboxPreset::WorkspaceWrite);
    const FULL: Option<SandboxPreset> = Some(SandboxPreset::DangerFullAccess);

    #[test]
    fn strictest_never_picks_the_looser_level() {
        let order = [None, FULL, WW, RO];
        for (i, a) in order.into_iter().enumerate() {
            for (j, b) in order.into_iter().enumerate() {
                assert_eq!(strictest(a, b), order[i.max(j)], "{a:?} {b:?}");
            }
        }
    }

    #[test]
    fn a_recorded_level_only_gets_stricter() {
        let home = tempfile::tempdir().unwrap();
        let peek = || peek_level(home.path(), "/w", "rel").unwrap();
        assert_eq!(peek(), None, "no file");
        for (level, after) in [(None, None), (FULL, FULL), (RO, RO), (WW, RO), (None, RO)] {
            let (mut file, _) = acquire(home.path(), "/w", "rel").unwrap();
            record_level(&mut file, level).unwrap();
            assert_eq!(peek(), after, "{level:?}");
        }
        assert_eq!(peek_level(home.path(), "/w", "other").unwrap(), None);
    }

    #[test]
    fn a_damaged_record_is_refused() {
        for bytes in [
            "read-only".as_bytes(),
            b"\n",
            b"read-only\n\n",
            b"read-only\nworkspace",
            b"Read-Only\n",
            b"read-only\r\n",
            b"\xff\n",
        ] {
            assert!(parse_record(bytes).is_err(), "{bytes:?}");
        }
        let home = tempfile::tempdir().unwrap();
        let (mut file, path) = acquire(home.path(), "/w", "rel").unwrap();
        // Valid lines, but more than a record can hold.
        std::fs::write(&path, "read-only\n".repeat(26)).unwrap();
        assert!(read_level(&mut file).unwrap_err().contains("too long"));
    }

    #[test]
    fn parse_record_never_panics_on_a_small_stack() {
        let run = || {
            let mut seed = 0x9e37_79b9_7f4a_7c15_u64;
            let mut inputs = vec![
                vec![],
                b"\n".repeat(1 << 20),
                b"read-only\n".repeat(1 << 16),
            ];
            for len in 0..512 {
                let mut next = || {
                    seed ^= seed << 13;
                    seed ^= seed >> 7;
                    seed ^= seed << 17;
                    seed as u8
                };
                inputs.push((0..len).map(|_| next()).collect());
                let text: String = (0..len).map(|_| char::from(next())).collect();
                inputs.push(text.into_bytes());
            }
            for input in &inputs {
                let _ = parse_record(input);
            }
        };
        let thread = std::thread::Builder::new().stack_size(256 * 1024);
        thread.spawn(run).unwrap().join().unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn symlinked_lock_file_is_refused() {
        let home = tempfile::tempdir().unwrap();
        let path = lock_path(home.path(), "/w", "rel");
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        let target = home.path().join("elsewhere");
        std::fs::write(&target, "").unwrap();
        std::os::unix::fs::symlink(&target, &path).unwrap();
        assert!(matches!(
            acquire(home.path(), "/w", "rel"),
            Err(LockError::Io(_))
        ));
        assert!(peek_level(home.path(), "/w", "rel").is_err());
    }
}
