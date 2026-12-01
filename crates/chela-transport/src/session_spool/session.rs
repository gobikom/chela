//! Session-dir files: the authoritative event spool, the append-only input spool,
//! `pid`/`status` with atomic renames, and the single-writer attach lock.
//!
//! Session-dir validation follows the new_feature caller-supplied-path rule:
//! the parent must exist and is canonicalized, the dir must be outside
//! `$CHELA_HOME`, a group/world-writable parent without the sticky bit is
//! rejected, the dir is created 0700 and files 0600 with `create_new`. A
//! caller-supplied path is never chmod'ed; only the dir this module itself
//! just created is set to exactly 0700 (umask could otherwise narrow it).

use std::fs::{File, OpenOptions};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};

/// The open event spool of one session dir.
///
/// `events.ndjson` is the AUTHORITATIVE sink in session-dir mode: the emitter
/// writes every seq-stamped complete line here with ONE `write_all` under its
/// lock, and stdout is not used. A spool write error is fatal and fail-closed
/// (plan "Output spool"): the emitter latches and refuses every later event.
pub struct SessionSpool {
    dir: PathBuf,
    events: File,
    on_failure: Option<Box<dyn Fn() + Send + Sync>>,
}

/// The files a session dir is made of (names are part of the wire contract).
pub const EVENTS_SPOOL: &str = "events.ndjson";
pub const INPUT_SPOOL: &str = "input.ndjson";
pub const PID_FILE: &str = "pid";
pub const STATUS_FILE: &str = "status";
pub const ATTACH_LOCK: &str = "attach.lock";
pub const KERNEL_LOG: &str = "kernel.log";

/// Session lifecycle states, as written to `<dir>/status`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SessionStatus {
    Starting,
    Running,
    Ended,
    Failed,
}

impl SessionStatus {
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Starting => "starting",
            Self::Running => "running",
            Self::Ended => "ended",
            Self::Failed => "failed",
        }
    }
}

impl SessionSpool {
    /// Validate `dir` per the caller-supplied-path rule, create it 0700, and
    /// create every session file 0600 with `create_new` (both spools and the
    /// attach lock, so an attach never has to create anything in the dir).
    ///
    /// # Errors
    /// Any validation failure or I/O error, with a message naming the rule that
    /// rejected the path.
    pub fn open(dir: &Path, chela_home: Option<&Path>) -> io::Result<Self> {
        // chela#1178 T4: the spool's attach lock and signalling are unix-only; refuse rather
        // than run a session whose single-writer lock cannot be taken.
        #[cfg(not(unix))]
        {
            let _ = (dir, chela_home);
            return Err(unsupported_spool());
        }
        #[cfg(unix)]
        {
            validate_session_dir(dir, chela_home)?;
            create_private_dir(dir)?;
            let events = create_private_file(&dir.join(EVENTS_SPOOL))?;
            create_private_file(&dir.join(INPUT_SPOOL))?;
            create_private_file(&dir.join(ATTACH_LOCK))?;
            Ok(Self {
                dir: dir.to_path_buf(),
                events,
                on_failure: None,
            })
        }
    }

    /// Open an ALREADY-CREATED session dir (the detach child's second half:
    /// the dir was created by this same bootstrap before the readiness `ok`).
    /// Never creates or truncates anything; the identity checks are in
    /// [`validate_private_session_dir`].
    ///
    /// # Errors
    /// Any identity-check failure, or the I/O error of the open.
    pub fn open_existing(dir: &Path, chela_home: Option<&Path>) -> io::Result<Self> {
        #[cfg(not(unix))]
        {
            let _ = (dir, chela_home);
            return Err(unsupported_spool());
        }
        #[cfg(unix)]
        {
            validate_private_session_dir(dir, chela_home)?;
            let events = open_no_follow(&dir.join(EVENTS_SPOOL), OpenOptions::new().append(true))?;
            Ok(Self {
                dir: dir.to_path_buf(),
                events,
                on_failure: None,
            })
        }
    }

    /// Append one complete `seq`-stamped line (which must end in `\n`) with a
    /// single `write_all`, then flush. A reader tailing the file waits for the
    /// newline, so it never consumes a torn line. Errors propagate: in
    /// session-dir mode a spool write error is terminal, never best-effort.
    pub fn append_event(&mut self, line_with_newline: &str) -> io::Result<()> {
        self.events.write_all(line_with_newline.as_bytes())?;
        self.events.flush()
    }

    /// Install the action the emitter runs once, right after it latches a
    /// spool write failure — the session uses it to stop ACTING (cancel the
    /// running turn, halt input), not only writing. It runs inside the
    /// emitter lock, so it must be lock-free (atomics only).
    pub fn set_failure_hook(&mut self, hook: Box<dyn Fn() + Send + Sync>) {
        self.on_failure = Some(hook);
    }

    pub(crate) fn notify_failure(&self) {
        if let Some(hook) = &self.on_failure {
            hook();
        }
    }

    /// The session dir path (for `pid`/`status`/lock files opened by name).
    #[must_use]
    pub fn dir(&self) -> &Path {
        &self.dir
    }

    /// Write a small file (`pid`, `status`) atomically: a pid-unique tmp
    /// created 0600 with `create_new`, then renamed over the target.
    ///
    /// # Errors
    /// The I/O error of the create, write or rename.
    pub fn write_atomic(dir: &Path, name: &str, contents: &str) -> io::Result<()> {
        let target = dir.join(name);
        let tmp = dir.join(format!("{name}.{}.tmp", std::process::id()));
        let mut file = create_private_file(&tmp)?;
        file.write_all(contents.as_bytes())?;
        file.flush()?;
        std::fs::rename(&tmp, &target)
    }

    /// Write `<dir>/status`.
    ///
    /// # Errors
    /// As [`Self::write_atomic`].
    pub fn write_status(dir: &Path, status: SessionStatus) -> io::Result<()> {
        Self::write_atomic(dir, STATUS_FILE, status.as_str())
    }
}

#[cfg(not(unix))]
fn unsupported_spool() -> io::Error {
    io::Error::new(
        io::ErrorKind::Unsupported,
        "session spool unsupported on this OS (chela#1178 T4)",
    )
}

/// Create a directory that is never wider than 0700 at any instant
/// (`DirBuilder::mode`, not create-then-chmod), then pin it to exactly 0700.
#[cfg_attr(not(unix), allow(dead_code))] // only the unix-only spool constructor calls it
fn create_private_dir(dir: &Path) -> io::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
        std::fs::DirBuilder::new().mode(0o700).create(dir)?;
        std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700))
    }
    #[cfg(not(unix))]
    std::fs::create_dir(dir)
}

/// Create (`create_new`, 0600, never following a symlink) a file inside a
/// session dir — the spools, the attach lock, `kernel.log`, tmp files.
///
/// # Errors
/// The I/O error; `AlreadyExists` when anything (including a planted
/// symlink) is already at `path`.
pub fn create_private_file(path: &Path) -> io::Result<File> {
    let mut options = OpenOptions::new();
    options.read(true).write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    options.open(path)
}

/// Open an existing file with `O_NOFOLLOW` and require a regular file owned by
/// this uid — the attach side never follows a planted symlink.
fn open_no_follow(path: &Path, options: &mut OpenOptions) -> io::Result<File> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
        let file = options.custom_flags(libc::O_NOFOLLOW).open(path)?;
        let meta = file.metadata()?;
        if !meta.is_file() || meta.uid() != unsafe { libc::geteuid() } {
            return Err(io::Error::other(format!(
                "{} is not a regular file owned by this user",
                path.display()
            )));
        }
        Ok(file)
    }
    #[cfg(not(unix))]
    options.open(path)
}

/// The caller-supplied-path validation rule (plan "Session dir validation").
///
/// - the parent must exist (never created by us) and is canonicalized;
/// - the resolved dir must be outside `$CHELA_HOME`;
/// - a group/world-writable parent WITHOUT the sticky bit is rejected;
/// - the dir itself must not already exist (a `--session-dir` always starts a
///   fresh session; resuming is `--attach`).
///
/// A read-only check: it never chmods or creates anything.
///
/// # Errors
/// Names the rule that rejected the path.
pub fn validate_session_dir(dir: &Path, chela_home: Option<&Path>) -> io::Result<PathBuf> {
    let parent = dir
        .parent()
        .ok_or_else(|| io::Error::other(format!("session dir {} has no parent", dir.display())))?;
    let canonical_parent = parent.canonicalize().map_err(|error| {
        io::Error::other(format!(
            "session dir parent {} does not exist or is not accessible: {error}",
            parent.display()
        ))
    })?;
    reject_inside_home(&canonical_parent, chela_home)?;
    reject_unsafe_parent(&canonical_parent)?;
    if dir.symlink_metadata().is_ok() {
        return Err(io::Error::other(format!(
            "session dir {} already exists — a new session needs a fresh dir; use --attach to rejoin",
            dir.display()
        )));
    }
    let name = dir
        .file_name()
        .ok_or_else(|| io::Error::other(format!("session dir {dir:?} has no final component")))?;
    Ok(canonical_parent.join(name))
}

fn reject_inside_home(path: &Path, chela_home: Option<&Path>) -> io::Result<()> {
    if let Some(home) = chela_home {
        if let Ok(home_canonical) = home.canonicalize() {
            if path.starts_with(&home_canonical) {
                return Err(io::Error::other(format!(
                    "session dir must be outside $CHELA_HOME ({}), got {}",
                    home.display(),
                    path.display()
                )));
            }
        }
    }
    Ok(())
}

fn reject_unsafe_parent(parent: &Path) -> io::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(parent)?.permissions().mode();
        let writable_by_others = mode & 0o0022 != 0;
        if writable_by_others && mode & 0o1000 == 0 {
            return Err(io::Error::other(format!(
                "session dir parent {} is group/world-writable without the sticky bit",
                parent.display()
            )));
        }
    }
    #[cfg(not(unix))]
    let _ = parent;
    Ok(())
}

/// Identity check for an EXISTING session dir (the detach child's re-open and
/// every `--attach`): the dir itself is a real directory (not a symlink) owned
/// by this uid with no group/other permission bits, it sits outside
/// `$CHELA_HOME` under a parent that passes the same parent rule as creation,
/// and both spools plus the attach lock are regular files owned by this uid.
/// A foreign user therefore cannot pre-create or plant anything an attach or
/// the kernel will open.
///
/// # Errors
/// Names the failed check.
pub fn validate_private_session_dir(dir: &Path, chela_home: Option<&Path>) -> io::Result<()> {
    let meta = dir.symlink_metadata().map_err(|error| {
        io::Error::other(format!("session dir {} not found: {error}", dir.display()))
    })?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if !meta.is_dir() || meta.uid() != unsafe { libc::geteuid() } || meta.mode() & 0o077 != 0 {
            return Err(io::Error::other(format!(
                "session dir {} must be a real directory owned by this user with mode 0700",
                dir.display()
            )));
        }
    }
    #[cfg(not(unix))]
    if !meta.is_dir() {
        return Err(io::Error::other(format!(
            "{} is not a directory",
            dir.display()
        )));
    }
    let canonical = dir.canonicalize()?;
    reject_inside_home(&canonical, chela_home)?;
    if let Some(parent) = canonical.parent() {
        reject_unsafe_parent(parent)?;
    }
    for name in [EVENTS_SPOOL, INPUT_SPOOL, ATTACH_LOCK] {
        open_no_follow(&dir.join(name), OpenOptions::new().read(true)).map_err(|error| {
            io::Error::other(format!(
                "session dir {} is not a chela-created session ({name}: {error})",
                dir.display()
            ))
        })?;
    }
    Ok(())
}

/// Open a session-dir file the attach side reads or appends to, refusing
/// symlinks and foreign-owned files.
///
/// # Errors
/// As [`open_no_follow`].
pub fn open_session_file(dir: &Path, name: &str, append: bool) -> io::Result<File> {
    let mut options = OpenOptions::new();
    if append {
        options.append(true);
    } else {
        options.read(true);
    }
    open_no_follow(&dir.join(name), &mut options)
}

/// Exclusive single-writer attach lock on `<dir>/attach.lock` (plan step 1).
///
/// `flock(LOCK_EX | LOCK_NB)` on the lock file the kernel created at session
/// creation (the attach never creates it); the holder records its pid inside
/// it. A second attach fails fast on the busy lock; `--steal` signals the
/// recorded holder (see [`Self::acquire_stealing`]). The lock never writes to
/// `events.ndjson`.
pub struct AttachLock {
    file: File,
}

impl AttachLock {
    /// Take the lock and record this pid (`Ok(None)` when busy).
    #[cfg(not(unix))]
    fn lock_or(_dir: &Path) -> io::Result<Option<Self>> {
        Err(unsupported_spool())
    }

    #[cfg(unix)]
    fn lock_or(dir: &Path) -> io::Result<Option<Self>> {
        let mut options = OpenOptions::new();
        options.read(true).write(true);
        let mut file = open_no_follow(&dir.join(ATTACH_LOCK), &mut options)?;
        match flock(&file, libc::LOCK_EX | libc::LOCK_NB) {
            Ok(()) => {}
            Err(error) if error.raw_os_error() == Some(libc::EWOULDBLOCK) => return Ok(None),
            // A real flock failure (EBADF, EDEADLK…) is not "busy": a silent
            // retry would spin on a broken fd while reporting a healthy lock.
            Err(error) => return Err(error),
        }
        file.set_len(0)?;
        file.write_all(format!("{}\n", std::process::id()).as_bytes())?;
        Ok(Some(Self { file }))
    }

    /// Try to take the lock without stealing.
    ///
    /// # Errors
    /// Names the busy lock or the real I/O cause.
    pub fn acquire(dir: &Path) -> io::Result<Self> {
        Self::lock_or(dir)?.ok_or_else(|| {
            io::Error::other(format!(
                "attach lock {} is held by another attach",
                dir.join(ATTACH_LOCK).display()
            ))
        })
    }

    /// Steal mode: SIGTERM the recorded holder ONCE (same uid only — kill(2)
    /// enforces that boundary), poll the lock until `timeout`, SIGKILL once
    /// past the deadline, then a final acquire. The holder's identity is
    /// re-checked against `/proc/<pid>/stat`'s start time before EACH signal,
    /// so a pid reused by an unrelated process is never killed.
    ///
    /// # Errors
    /// Names the still-held lock or the real I/O cause.
    #[cfg(not(unix))]
    pub fn acquire_stealing(_dir: &Path, _timeout: std::time::Duration) -> io::Result<Self> {
        Err(unsupported_spool())
    }

    /// Steal mode (unix): see the non-unix stub above for the refusal elsewhere.
    #[cfg(unix)]
    pub fn acquire_stealing(dir: &Path, timeout: std::time::Duration) -> io::Result<Self> {
        let deadline = std::time::Instant::now() + timeout;
        let lock_path = dir.join(ATTACH_LOCK);
        let mut signalled: Option<(i32, u64)> = None;
        loop {
            if let Some(lock) = Self::lock_or(dir)? {
                return Ok(lock);
            }
            if std::time::Instant::now() >= deadline {
                signal_holder_checked(&lock_path, &mut signalled, libc::SIGKILL);
                std::thread::sleep(std::time::Duration::from_millis(200));
                return Self::lock_or(dir)?.ok_or_else(|| {
                    io::Error::other(format!(
                        "attach lock {} still held after steal",
                        lock_path.display()
                    ))
                });
            }
            if signalled.is_none() {
                signal_holder_checked(&lock_path, &mut signalled, libc::SIGTERM);
            }
            std::thread::sleep(std::time::Duration::from_millis(200));
        }
    }
}

/// Read the recorded holder pid (first line only) and deliver `signal`, but
/// ONLY if the pid's start time (field 22 of /proc/<pid>/stat) matches the one
/// seen when we first decided to signal it (`known` records it).
#[cfg(unix)]
fn signal_holder_checked(path: &Path, known: &mut Option<(i32, u64)>, signal: i32) {
    let Ok(text) = std::fs::read_to_string(path) else {
        return;
    };
    let Some(holder) = text
        .lines()
        .next()
        .and_then(|line| line.trim().parse::<i32>().ok())
        .filter(|pid| *pid > 1)
    else {
        return;
    };
    match (known, proc_start_time(holder)) {
        (slot @ None, Some(start)) => {
            *slot = Some((holder, start));
            unsafe {
                libc::kill(holder, signal);
            }
        }
        (Some((pid, start)), Some(now)) if *pid == holder && *start == now => unsafe {
            libc::kill(holder, signal);
        },
        // Pid gone or reused: signal nothing.
        _ => {}
    }
}

/// Field 22 of `/proc/<pid>/stat` — the process start time in clock ticks.
#[cfg(target_os = "linux")]
fn proc_start_time(pid: i32) -> Option<u64> {
    let text = std::fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
    // comm is parenthesised and may contain spaces or parens: split on the
    // LAST ')'. After it, field 3 (state) is index 0, so 22 is index 19.
    let after = text.rsplit_once(')')?.1;
    after.split_whitespace().nth(19)?.parse::<u64>().ok()
}

/// chela#1008: macOS has no `/proc`; `proc_pidinfo(PROC_PIDTBSDINFO)` gives the
/// same identity — the process start time, here in microseconds.
#[cfg(target_os = "macos")]
fn proc_start_time(pid: i32) -> Option<u64> {
    // SAFETY: an all-zero `proc_bsdinfo` is a valid value for the call to overwrite.
    let mut info: libc::proc_bsdinfo = unsafe { std::mem::zeroed() };
    let size = i32::try_from(std::mem::size_of::<libc::proc_bsdinfo>()).ok()?;
    // SAFETY: `info` is a valid out-buffer of exactly `size` bytes.
    let got = unsafe {
        libc::proc_pidinfo(
            pid,
            libc::PROC_PIDTBSDINFO,
            0,
            std::ptr::addr_of_mut!(info).cast(),
            size,
        )
    };
    // A short or failed read is "unknown": the caller then signals nothing.
    (got == size).then(|| {
        info.pbi_start_tvsec
            .saturating_mul(1_000_000)
            .saturating_add(info.pbi_start_tvusec)
    })
}

/// Elsewhere the start time is unknown, so a steal signals nothing (fail closed).
#[cfg(all(unix, not(any(target_os = "linux", target_os = "macos"))))]
fn proc_start_time(_pid: i32) -> Option<u64> {
    None
}

impl Drop for AttachLock {
    fn drop(&mut self) {
        // Clear the holder record WHILE still holding the lock, then unlock:
        // writing after the unlock could corrupt the next holder's record.
        let _ = self.file.set_len(0);
        #[cfg(unix)]
        let _ = flock(&self.file, libc::LOCK_UN);
    }
}

#[cfg(unix)]
fn flock(file: &File, operation: i32) -> io::Result<()> {
    use std::os::unix::io::AsRawFd;
    if unsafe { libc::flock(file.as_raw_fd(), operation) } == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

/// One item from a bounded line reader: a complete line, or the byte count of
/// a line that exceeded the bound and was discarded unread (it is counted into
/// the `input_rejected` aggregate; it never reaches the parser or MAC).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BoundedLine {
    Line(String),
    Oversize(u64),
}

/// Splits a byte stream into newline-terminated lines with a hard length bound.
/// Bytes are kept raw until a line is complete and decoded once, so a
/// multi-byte character split across reads is never corrupted, and memory
/// never exceeds `max` plus one read chunk.
#[derive(Default)]
pub struct LineSplitter {
    pending: Vec<u8>,
    discarding: Option<u64>,
}

impl LineSplitter {
    /// Feed `bytes`; complete lines (without the `\n`) are pushed to `out`.
    pub fn feed(&mut self, bytes: &[u8], max: usize, out: &mut Vec<BoundedLine>) {
        let mut rest = bytes;
        while let Some(pos) = rest.iter().position(|b| *b == b'\n') {
            let (head, tail) = rest.split_at(pos);
            rest = &tail[1..];
            if let Some(discarded) = self.discarding.take() {
                out.push(BoundedLine::Oversize(discarded + pos as u64 + 1));
            } else if self.pending.len() + head.len() > max {
                out.push(BoundedLine::Oversize((self.pending.len() + pos + 1) as u64));
                self.pending.clear();
            } else {
                self.pending.extend_from_slice(head);
                let line = String::from_utf8_lossy(&self.pending).into_owned();
                out.push(BoundedLine::Line(line));
                self.pending.clear();
            }
        }
        if let Some(discarded) = self.discarding.as_mut() {
            *discarded += rest.len() as u64;
        } else if self.pending.len() + rest.len() > max {
            self.discarding = Some((self.pending.len() + rest.len()) as u64);
            self.pending.clear();
        } else {
            self.pending.extend_from_slice(rest);
        }
    }
}

/// The tail side of the INPUT spool: the kernel consumes complete lines in
/// file order, so a departed writer is simply silence — never end-of-session.
/// A partial trailing line waits in the splitter until its newline arrives.
pub struct InputSpoolTail {
    file: File,
    splitter: LineSplitter,
}

/// Bytes read from the input spool per poll, so one poll never allocates more
/// than this plus the line bound.
const TAIL_READ_BUDGET: usize = 1024 * 1024;

impl InputSpoolTail {
    /// Open the input spool for tailing from the START (barrier semantics: every
    /// frame appended before a hello is processed under the old epoch first).
    ///
    /// # Errors
    /// The open error.
    pub fn open(dir: &Path) -> io::Result<Self> {
        Ok(Self {
            file: open_session_file(dir, INPUT_SPOOL, false)?,
            splitter: LineSplitter::default(),
        })
    }

    /// Read up to [`TAIL_READ_BUDGET`] new bytes and return every line they
    /// complete, bounded at `max` bytes per line.
    ///
    /// # Errors
    /// Read errors propagate — the reader thread treats them as fatal
    /// (fail-closed), the same as a spool write error.
    pub fn poll_lines(&mut self, max: usize) -> io::Result<Vec<BoundedLine>> {
        let mut out = Vec::new();
        let mut chunk = vec![0u8; 64 * 1024];
        let mut budget = TAIL_READ_BUDGET;
        while budget > 0 {
            let n = match self.file.read(&mut chunk) {
                Ok(0) => break,
                Ok(n) => n,
                Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
                Err(error) => return Err(error),
            };
            self.splitter.feed(&chunk[..n], max, &mut out);
            budget = budget.saturating_sub(n);
        }
        Ok(out)
    }
}

/// Append one complete line to the input spool (the ATTACH side, `O_APPEND`,
/// line and newline in ONE write so concurrent appenders never interleave).
///
/// # Errors
/// Propagates the open or write error; the attach client surfaces it.
pub fn append_input_line(dir: &Path, line: &str) -> io::Result<()> {
    let mut file = open_session_file(dir, INPUT_SPOOL, true)?;
    let mut record = String::with_capacity(line.len() + 1);
    record.push_str(line);
    record.push('\n');
    file.write_all(record.as_bytes())
}

/// Off unix there is no `kill(2)` probe, so no pid is reported alive (chela#1178 T4).
/// Unreachable while `AttachLock` refuses first. `false` means "cannot probe", not "ended":
/// The follow entry refuses off unix first and never relies on this default (chela#1211).
#[must_use]
#[cfg(not(unix))]
pub fn pid_alive(_pid: u32) -> bool {
    false
}

/// Report whether a session's kernel pid is alive (`kill -0`). Pids 0 and 1
/// and values outside `pid_t` are never a session kernel; `EPERM` means the
/// pid exists (owned by someone else), which is "alive" for this check.
#[must_use]
#[cfg(unix)]
pub fn pid_alive(pid: u32) -> bool {
    let Ok(pid) = i32::try_from(pid) else {
        return false;
    };
    if pid <= 1 {
        return false;
    }
    if unsafe { libc::kill(pid, 0) } == 0 {
        return true;
    }
    io::Error::last_os_error().raw_os_error() == Some(libc::EPERM)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn scratch(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "chela-session-test-{tag}-{}-{}",
            std::process::id(),
            line!()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir(&dir).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        }
        dir
    }

    #[test]
    fn splitter_keeps_multibyte_chars_split_across_reads() {
        let text = "สวัสดี\n"; // 3-byte Thai characters
        let bytes = text.as_bytes();
        let mut splitter = LineSplitter::default();
        let mut out = Vec::new();
        splitter.feed(&bytes[..4], 1024, &mut out); // mid-character split
        assert!(out.is_empty(), "partial line waits");
        splitter.feed(&bytes[4..], 1024, &mut out);
        assert_eq!(out, vec![BoundedLine::Line("สวัสดี".to_string())]);
    }

    #[test]
    fn splitter_bounds_lines_and_resyncs_after_an_oversize_one() {
        let mut splitter = LineSplitter::default();
        let mut out = Vec::new();
        splitter.feed(&[b'x'; 10], 8, &mut out); // over the bound, no newline yet
        splitter.feed(b"yy\nok\n", 8, &mut out);
        assert_eq!(
            out,
            vec![
                BoundedLine::Oversize(13),
                BoundedLine::Line("ok".to_string())
            ]
        );
        let mut exact = Vec::new();
        LineSplitter::default().feed(b"12345678\n", 8, &mut exact);
        assert_eq!(exact, vec![BoundedLine::Line("12345678".to_string())]);
    }

    #[test]
    fn tail_reads_only_complete_lines_in_file_order() {
        let parent = scratch("tail");
        let dir = parent.join("s");
        SessionSpool::open(&dir, None).unwrap();
        let mut tail = InputSpoolTail::open(&dir).unwrap();
        append_input_line(&dir, "one").unwrap();
        let mut raw = OpenOptions::new()
            .append(true)
            .open(dir.join(INPUT_SPOOL))
            .unwrap();
        raw.write_all(b"tw").unwrap();
        assert_eq!(
            tail.poll_lines(64).unwrap(),
            vec![BoundedLine::Line("one".to_string())]
        );
        raw.write_all(b"o\n").unwrap();
        assert_eq!(
            tail.poll_lines(64).unwrap(),
            vec![BoundedLine::Line("two".to_string())]
        );
        let _ = std::fs::remove_dir_all(&parent);
    }

    #[test]
    fn attach_lock_is_exclusive_and_drop_clears_the_record() {
        let parent = scratch("lock");
        let dir = parent.join("s");
        SessionSpool::open(&dir, None).unwrap();
        let first = AttachLock::acquire(&dir).unwrap();
        let recorded = std::fs::read_to_string(dir.join(ATTACH_LOCK)).unwrap();
        assert_eq!(recorded.trim(), std::process::id().to_string());
        // flock is per open file description: a second open in this process
        // contends exactly like a second attach process would.
        assert!(
            AttachLock::acquire(&dir).is_err(),
            "second attach is refused"
        );
        drop(first);
        assert_eq!(std::fs::read_to_string(dir.join(ATTACH_LOCK)).unwrap(), "");
        assert!(AttachLock::acquire(&dir).is_ok());
        let _ = std::fs::remove_dir_all(&parent);
    }

    /// `--steal` against a LIVE holder in another process: the holder (this test
    /// binary re-executed) takes the lock and records its pid; the stealer
    /// SIGTERMs it (start time checked) and acquires within the timeout.
    #[test]
    fn steal_terminates_a_live_holder_and_takes_the_lock() {
        if let Ok(dir) = std::env::var("CHELA_LOCK_HOLDER_DIR") {
            let _lock = AttachLock::acquire(Path::new(&dir)).expect("holder takes the lock");
            println!("held");
            std::thread::sleep(std::time::Duration::from_secs(30));
            std::process::exit(0);
        }
        let parent = scratch("steal");
        let dir = parent.join("s");
        SessionSpool::open(&dir, None).unwrap();
        let mut holder = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "session_spool::session::tests::steal_terminates_a_live_holder_and_takes_the_lock",
                "--exact",
                "--nocapture",
            ])
            .env("CHELA_LOCK_HOLDER_DIR", &dir)
            .stdout(std::process::Stdio::piped())
            .spawn()
            .unwrap();
        // The harness prints its own lines first; wait for the holder's.
        let mut reader = std::io::BufReader::new(holder.stdout.take().unwrap());
        let mut line = String::new();
        while !line.contains("held") {
            line.clear();
            let n = std::io::BufRead::read_line(&mut reader, &mut line).unwrap();
            assert!(n > 0, "holder exited before taking the lock");
        }
        assert!(
            AttachLock::acquire(&dir).is_err(),
            "busy while the holder lives"
        );
        let stolen = AttachLock::acquire_stealing(&dir, std::time::Duration::from_secs(5));
        assert!(
            stolen.is_ok(),
            "steal must take the lock: {:?}",
            stolen.err()
        );
        let status = holder.wait().unwrap();
        assert!(!status.success(), "the holder was terminated by the steal");
        let _ = std::fs::remove_dir_all(&parent);
    }

    #[test]
    fn existing_dir_checks_refuse_planted_symlinks_and_never_truncate() {
        let parent = scratch("existing");
        let dir = parent.join("s");
        let mut spool = SessionSpool::open(&dir, None).unwrap();
        spool.append_event("{\"seq\":0}\n").unwrap();
        drop(spool);
        SessionSpool::open_existing(&dir, None).unwrap();
        assert_eq!(
            std::fs::read_to_string(dir.join(EVENTS_SPOOL)).unwrap(),
            "{\"seq\":0}\n",
            "open_existing never truncates"
        );
        std::fs::remove_file(dir.join(ATTACH_LOCK)).unwrap();
        #[cfg(unix)]
        std::os::unix::fs::symlink(parent.join("victim"), dir.join(ATTACH_LOCK)).unwrap();
        std::fs::write(parent.join("victim"), "keep").unwrap();
        assert!(validate_private_session_dir(&dir, None).is_err());
        assert!(AttachLock::acquire(&dir).is_err());
        assert_eq!(
            std::fs::read_to_string(parent.join("victim")).unwrap(),
            "keep"
        );
        let _ = std::fs::remove_dir_all(&parent);
    }

    #[cfg(unix)]
    #[test]
    fn pid_alive_rejects_sentinel_pids() {
        assert!(!pid_alive(0));
        assert!(!pid_alive(1));
        assert!(!pid_alive(u32::MAX));
        assert!(pid_alive(std::process::id()));
    }

    #[cfg(unix)]
    /// chela#1008: the pid identity used before signalling an attach holder is
    /// real on this host (Linux `/proc`, macOS `proc_pidinfo`): known and stable
    /// for a live pid, unknown for one that does not exist.
    #[test]
    fn proc_start_time_of_self_is_stable() {
        let me = i32::try_from(std::process::id()).expect("pid");
        let first = super::proc_start_time(me).expect("own start time");
        assert_eq!(super::proc_start_time(me), Some(first));
        let mut child = std::process::Command::new("sleep")
            .arg("5")
            .spawn()
            .expect("spawn");
        let pid = i32::try_from(child.id()).expect("pid");
        assert!(super::proc_start_time(pid).is_some());
        child.kill().expect("kill");
        child.wait().expect("reap");
        assert_eq!(
            super::proc_start_time(pid),
            None,
            "a reaped pid has no start time"
        );
    }
}
