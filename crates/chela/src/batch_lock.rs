//! Advisory driver lock for `chela orchestrate --batch` (chela#256): one driver per
//! (canonical cwd, batch id). An OS `flock` on a file under `<home>/orchestrate-locks/`,
//! held for the life of the process, so a crashed driver never leaves a stale lock.
//! The std `File` opens close-on-exec, so a worker child never inherits it.
use std::fs::{File, OpenOptions};
use std::io;
use std::path::{Path, PathBuf};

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
    let mut options = OpenOptions::new();
    options.read(true).write(true).create(true).truncate(false);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    let file = options
        .open(&path)
        .map_err(|e| io_err("open the lock file", &e))?;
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
    }
}
