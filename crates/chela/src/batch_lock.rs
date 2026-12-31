//! Advisory driver lock for `chela orchestrate --batch` (chela#256): one driver per
//! (canonical cwd, batch id). An OS `flock` on a file under `<home>/orchestrate-locks/`,
//! held for the life of the process, so a crashed driver never leaves a stale lock.
//! The std `File` opens close-on-exec, so a worker child never inherits it.
//! The file also holds the batch's sandbox level (chela#652), so a resume keeps it: one preset
//! name per line, each stricter than the one before, written only by the lock's holder: appended
//! before submission, removed on refusal only if both ledger reads succeed and the rows match.
//! Uppercase ids use a case-safe path and also hold any legacy lock, read-only.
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

/// `<home>/orchestrate-locks/<16 hex of sha256(cwd)>-<batch id>.lock`, with
/// uppercase ids replaced by `<lowercase id>+<16 hex of sha256(batch id)>`.
pub(crate) fn lock_path(home: &Path, cwd: &str, batch_id: &str) -> PathBuf {
    let hex = short_digest(cwd);
    let name = if has_uppercase(batch_id) {
        format!(
            "{}+{}",
            batch_id.to_ascii_lowercase(),
            short_digest(batch_id)
        )
    } else {
        batch_id.to_owned()
    };
    home.join("orchestrate-locks")
        .join(format!("{hex}-{name}.lock"))
}

fn short_digest(text: &str) -> String {
    Sha256::digest(text.as_bytes())[..8]
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

fn has_uppercase(batch_id: &str) -> bool {
    batch_id.bytes().any(|b| b.is_ascii_uppercase())
}

fn legacy_path(path: &Path, cwd: &str, batch_id: &str) -> Option<PathBuf> {
    has_uppercase(batch_id).then(|| {
        let hex = short_digest(cwd);
        path.with_file_name(format!("{hex}-{batch_id}.lock"))
    })
}

pub(crate) struct BatchLock {
    pub(crate) current: File,
    pub(crate) legacy: Option<File>,
}

/// Most bytes a level record may hold: it only ever gets stricter, so three short lines.
const RECORD_MAX: u64 = 256;
const TOO_LONG: &str = "the batch's sandbox record is too long; use a new batch_id";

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

/// Return the strictest level and the suffix needed to finish a cut append.
fn parse_record(
    bytes: &[u8],
) -> Result<(Option<SandboxPreset>, Option<&'static str>), &'static str> {
    const BAD: &str = "the batch's sandbox record is not readable; use a new batch_id";
    let text = std::str::from_utf8(bytes).map_err(|_| BAD)?;
    let (lines, tail) = text
        .rfind('\n')
        .map_or(("", text), |i| text.split_at(i + 1));
    let mut level = None;
    for line in lines.split_terminator('\n') {
        level = strictest(level, Some(line.parse().map_err(|_| BAD)?));
    }
    if tail.is_empty() {
        return Ok((level, None));
    }
    // A cut append leaves a prefix. Keep the strongest level it could have written.
    for preset in [
        SandboxPreset::ReadOnly,
        SandboxPreset::WorkspaceWrite,
        SandboxPreset::DangerFullAccess,
    ] {
        if let Some(suffix) = preset.as_str().strip_prefix(tail) {
            return Ok((strictest(level, Some(preset)), Some(suffix)));
        }
    }
    Err(BAD)
}

/// Read an open record and leave the position at its end.
fn read_record(file: &mut File) -> Result<(Option<SandboxPreset>, Option<&'static str>), String> {
    file.rewind()
        .map_err(|e| format!("seek the batch's sandbox record: {e}"))?;
    let mut bytes = Vec::new();
    // One byte over the cap is enough to refuse.
    let read = file.take(RECORD_MAX + 1).read_to_end(&mut bytes);
    read.map_err(|e| format!("read the batch's sandbox record: {e}"))?;
    if bytes.len() as u64 > RECORD_MAX {
        return Err(TOO_LONG.into());
    }
    let record = parse_record(&bytes)?;
    if record
        .1
        .is_some_and(|suffix| bytes.len() + suffix.len() + 1 > RECORD_MAX as usize)
    {
        return Err(TOO_LONG.into());
    }
    Ok(record)
}

fn read_level(file: &mut File) -> Result<Option<SandboxPreset>, String> {
    read_record(file).map(|(level, _)| level)
}

fn open_existing(path: &Path) -> io::Result<Option<File>> {
    match open(path, false) {
        Ok(file) => Ok(Some(file)),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e),
    }
}

fn read_optional(file: &mut Option<File>) -> Result<Option<SandboxPreset>, String> {
    file.as_mut().map_or(Ok(None), read_level)
}

/// Read both records without the locks, before the driver configures its sandbox.
pub(crate) fn peek_level(
    home: &Path,
    cwd: &str,
    batch_id: &str,
) -> Result<Option<SandboxPreset>, String> {
    let path = lock_path(home, cwd, batch_id);
    let peek = |path: &Path| {
        let mut file =
            open_existing(path).map_err(|e| format!("open the batch's sandbox record: {e}"))?;
        read_optional(&mut file)
    };
    let legacy = legacy_path(&path, cwd, batch_id);
    Ok(strictest(
        peek(&path)?,
        legacy.as_deref().map_or(Ok(None), peek)?,
    ))
}

impl BatchLock {
    pub(crate) fn read_level(&mut self) -> Result<Option<SandboxPreset>, String> {
        Ok(strictest(
            read_level(&mut self.current)?,
            read_optional(&mut self.legacy)?,
        ))
    }

    /// Repair and sync the current record, adding a stricter level if requested.
    /// Return the offset of a new level, after any repair, so undo keeps the old line.
    pub(crate) fn record_level(
        &mut self,
        level: Option<SandboxPreset>,
    ) -> Result<Option<u64>, String> {
        let (recorded, suffix) = read_record(&mut self.current)?;
        let new_level = level.filter(|_| strictest(recorded, level) != recorded);
        let len = self
            .current
            .stream_position()
            .map_err(|e| format!("locate the batch's sandbox record: {e}"))?;
        let repaired = len + suffix.map_or(0, |s| s.len() as u64 + 1);
        if repaired + new_level.map_or(0, |p| p.as_str().len() as u64 + 1) > RECORD_MAX {
            return Err(TOO_LONG.into());
        }
        if let Some(suffix) = suffix {
            self.append_level(suffix)?;
        } else if recorded.is_some() && new_level.is_none() {
            self.current
                .sync_all()
                .map_err(|e| format!("sync the batch's sandbox record: {e}"))?;
        }
        if let Some(level) = new_level {
            self.append_level(level.as_str())?;
        }
        Ok(new_level.map(|_| repaired))
    }

    fn append_level(&mut self, text: &str) -> Result<(), String> {
        self.current
            .write_all(format!("{text}\n").as_bytes())
            .map_err(|e| format!("write the batch's sandbox record: {e}"))?;
        self.current
            .sync_all()
            .map_err(|e| format!("sync the batch's sandbox record: {e}"))
    }

    pub(crate) fn restore_record(&self, len: u64) -> Result<(), String> {
        self.current
            .set_len(len)
            .map_err(|e| format!("could not restore the batch's sandbox record: {e}"))?;
        self.current
            .sync_all()
            .map_err(|e| format!("could not sync the restored batch's sandbox record: {e}"))
    }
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

/// Take both locks without waiting. Keep this handle alive as long as the driver.
pub(crate) fn acquire(
    home: &Path,
    cwd: &str,
    batch_id: &str,
) -> Result<(BatchLock, PathBuf), LockError> {
    let path = lock_path(home, cwd, batch_id);
    let dir = path.parent().unwrap_or(home);
    create_dir(dir).map_err(|e| io_err("create the lock directory", &e))?;
    let legacy = if let Some(old) = legacy_path(&path, cwd, batch_id) {
        let file = open_existing(&old).map_err(|e| io_err("open the legacy lock file", &e))?;
        if let Some(file) = &file {
            try_lock(file, &old)?;
        }
        file
    } else {
        None
    };
    let current = open(&path, true).map_err(|e| io_err("open the lock file", &e))?;
    try_lock(&current, &path)?;
    #[cfg(unix)]
    {
        // Sync even on reopen: an earlier driver may not have finished syncing a new entry.
        for (parent, step) in [
            (dir, "sync the lock directory"),
            (home, "sync the lock directory's parent"),
        ] {
            File::open(parent)
                .and_then(|file| file.sync_all())
                .map_err(|e| io_err(step, &e))?;
        }
    }
    Ok((BatchLock { current, legacy }, path))
}

fn try_lock(file: &File, path: &Path) -> Result<(), LockError> {
    let regular = file
        .metadata()
        .map_err(|e| io_err("stat the lock file", &e))?
        .is_file();
    if !regular {
        return Err(LockError::Io("the lock path is not a regular file".into()));
    }
    match file.try_lock() {
        Ok(()) => Ok(()),
        Err(std::fs::TryLockError::WouldBlock) => Err(LockError::Busy(path.into())),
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

    #[cfg(unix)]
    #[test]
    fn acquire_refuses_if_the_lock_file_parent_cannot_be_synced() {
        use std::os::unix::fs::PermissionsExt;

        let home = tempfile::tempdir().unwrap();
        let path = lock_path(home.path(), "/w", "rel");
        let dir = path.parent().unwrap();
        std::fs::create_dir(dir).unwrap();
        std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o300)).unwrap();
        let result = acquire(home.path(), "/w", "rel");
        let can_open = File::open(dir).is_ok();
        std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        if !can_open {
            assert!(
                matches!(result, Err(LockError::Io(e)) if e.contains("sync the lock directory"))
            );
            assert!(
                path.is_file(),
                "the lock was created before the sync failed"
            );
        }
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
    fn case_variants_can_hold_distinct_current_records() {
        let home = tempfile::tempdir().unwrap();
        // Start uppercase first, before a lowercase file can alias the legacy path.
        let (mut upper, upper_path) = acquire(home.path(), "/w", "Ab").unwrap();
        let (mut lower, lower_path) = acquire(home.path(), "/w", "ab").unwrap();
        assert_ne!(
            upper_path.to_str().unwrap().to_ascii_lowercase(),
            lower_path.to_str().unwrap().to_ascii_lowercase()
        );
        assert_eq!(
            upper_path.file_name().unwrap(),
            "d1bb8ca354673cd5-ab+025b5573cb68f3af.lock"
        );
        upper.record_level(RO).unwrap();
        lower.record_level(WW).unwrap();
        assert_eq!(upper.read_level().unwrap(), RO);
        assert_eq!(lower.read_level().unwrap(), WW);
    }

    fn old_uppercase_path(home: &Path) -> PathBuf {
        let path = home
            .join("orchestrate-locks")
            .join("d1bb8ca354673cd5-Ab.lock");
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        path
    }

    #[test]
    fn legacy_record_is_joined_but_not_written() {
        let home = tempfile::tempdir().unwrap();
        let old = old_uppercase_path(home.path());
        std::fs::write(&old, "read-only\n").unwrap();
        let (mut lock, current) = acquire(home.path(), "/w", "Ab").unwrap();
        lock.record_level(WW).unwrap();
        assert_eq!(peek_level(home.path(), "/w", "Ab").unwrap(), RO);
        assert_eq!(lock.read_level().unwrap(), RO);
        assert_eq!(
            std::fs::read_to_string(&current).unwrap(),
            "workspace-write\n"
        );
        assert_eq!(std::fs::read_to_string(&old).unwrap(), "read-only\n");
    }

    #[test]
    fn legacy_lock_is_checked_and_held() {
        let home = tempfile::tempdir().unwrap();
        let old = old_uppercase_path(home.path());
        let other = open(&old, true).unwrap();
        other.try_lock().unwrap();
        assert!(matches!(acquire(home.path(), "/w", "Ab"), Err(LockError::Busy(p)) if p == old));
        other.unlock().unwrap();
        let (lock, _) = acquire(home.path(), "/w", "Ab").unwrap();
        assert!(matches!(
            other.try_lock(),
            Err(std::fs::TryLockError::WouldBlock)
        ));
        drop(lock);
        other.try_lock().unwrap();
    }

    #[test]
    fn a_recorded_level_only_gets_stricter() {
        let home = tempfile::tempdir().unwrap();
        let peek = || peek_level(home.path(), "/w", "rel").unwrap();
        assert_eq!(peek(), None, "no file");
        for (level, after) in [(None, None), (FULL, FULL), (RO, RO), (WW, RO), (None, RO)] {
            let (mut file, _) = acquire(home.path(), "/w", "rel").unwrap();
            file.record_level(level).unwrap();
            assert_eq!(peek(), after, "{level:?}");
        }
        assert_eq!(peek_level(home.path(), "/w", "other").unwrap(), None);
    }

    #[test]
    fn cut_level_writes_reopen_at_the_strictest_possible_level() {
        for (older, level) in [(None, FULL), (FULL, WW), (WW, RO), (RO, WW)] {
            let level = level.unwrap();
            let name = level.as_str();
            for cut in 1..=name.len() {
                let home = tempfile::tempdir().unwrap();
                let (mut lock, path) = acquire(home.path(), "/w", "rel").unwrap();
                lock.record_level(older).unwrap();
                lock.current.write_all(&name.as_bytes()[..cut]).unwrap();
                drop(lock);
                let expected = strictest(older, Some(level));
                assert_eq!(peek_level(home.path(), "/w", "rel"), Ok(expected));
                let (mut lock, _) = acquire(home.path(), "/w", "rel").unwrap();
                assert_eq!(lock.read_level(), Ok(expected));
                lock.record_level(RO).unwrap();
                assert_eq!(std::fs::read(&path).unwrap().last(), Some(&b'\n'));
                assert_eq!(peek_level(home.path(), "/w", "rel"), Ok(RO));
            }
        }
    }

    #[test]
    fn record_writes_fit_the_limit_or_leave_the_file_untouched() {
        let home = tempfile::tempdir().unwrap();
        let (mut lock, path) = acquire(home.path(), "/w", "rel").unwrap();
        let full = "danger-full-access\n";
        let ww = "workspace-write\n";
        let ro = "read-only\n";
        for (prefix, tail, append) in [
            (full.repeat(2) + &ww.repeat(13), "", ro),
            (full.repeat(13), "", ro),
            (ww.repeat(15), ww, ""),
            (full.repeat(11) + &ww.repeat(2), ww, ""),
            (full.repeat(2) + &ww.repeat(12), ww, ro),
            (full.repeat(12), full, ro),
        ] {
            let original = format!("{prefix}{}", &tail[..tail.len().saturating_sub(4)]);
            let complete = format!("{prefix}{tail}{append}");
            std::fs::write(&path, &original).unwrap();
            let level = if append.is_empty() { None } else { RO };
            let result = lock.record_level(level);
            if complete.len() == RECORD_MAX as usize {
                assert_eq!(
                    result.unwrap(),
                    (!append.is_empty()).then_some((prefix.len() + tail.len()) as u64)
                );
                assert_eq!(std::fs::read_to_string(&path).unwrap(), complete);
                assert!(lock.read_level().unwrap().is_some());
            } else {
                assert_eq!(complete.len(), RECORD_MAX as usize + 1);
                assert_eq!(
                    result.unwrap_err(),
                    "the batch's sandbox record is too long; use a new batch_id"
                );
                assert_eq!(std::fs::read_to_string(&path).unwrap(), original);
            }
        }
    }

    #[test]
    fn a_damaged_record_is_refused() {
        for bytes in [
            b"\n".as_slice(),
            b"read-only\n\n",
            b"read-only\nunknown",
            b"read\nworkspace-write\n",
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
        assert!(file.read_level().unwrap_err().contains("too long"));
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
