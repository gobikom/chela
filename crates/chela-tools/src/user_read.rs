//! chela#651 P1c (K4): the user's `read_file`. The file is opened under the
//! session root without following any symlink, checked against policy twice
//! (the requested path, then the path the opened fd resolves to), read whole,
//! scanned for secrets, and returned only if it did not change meanwhile.

#[cfg(unix)]
use std::ffi::CString;
#[cfg(unix)]
use std::io::Read;
#[cfg(unix)]
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
#[cfg(unix)]
use std::os::unix::ffi::OsStrExt;
#[cfg(unix)]
use std::path::Component;
use std::path::{Path, PathBuf};

use chela_kernel::{UserFileRead, UserReadRefusal};

use crate::user_read_gate::Gate;
#[cfg(unix)]
use crate::user_read_gate::{admit, Identity};

/// chela#1433: the directory the session started in, opened once and pinned. A user
/// read walks from this fd, never from a re-opened pathname, and is refused once the
/// directory at `path` is no longer the one pinned (renamed, or replaced).
#[cfg(unix)]
pub struct PinnedRoot {
    fd: OwnedFd,
    path: PathBuf,
    dev_ino: (u64, u64),
}

/// Off unix there is no user read to confine (it refuses `unsupported_os`).
#[cfg(not(unix))]
pub struct PinnedRoot;

#[cfg(unix)]
impl PinnedRoot {
    /// Open `dir` as the root: its resolved path and `(dev, ino)` as they are now.
    pub(crate) fn open(dir: &Path) -> std::io::Result<Self> {
        let fd = open_at(None, dir, libc::O_RDONLY | libc::O_DIRECTORY)?;
        let path = fd_path(&fd)?;
        let (id, _) = identity(&fd)?;
        Ok(Self {
            fd,
            path,
            dev_ino: (id.0, id.1),
        })
    }

    /// The root's resolved path as pinned.
    pub(crate) fn path(&self) -> &Path {
        &self.path
    }

    /// The root is still the directory pinned, at the path pinned: `fstat(fd)` and
    /// `lstat(path)` are the pinned `(dev, ino)`, and the fd still resolves to `path`.
    /// A point-in-time check: the reader runs it before the walk, after the open and
    /// right before the bytes are returned. The reason is a fixed text — no pinned
    /// or current path reaches the client (chela#1433 r1 I2).
    /// `flavor` names the refusal (`read_file.root_changed`, `attachment.root_changed`).
    pub(crate) fn unchanged(&self, flavor: Flavor) -> Result<(), UserReadRefusal> {
        use std::os::unix::fs::MetadataExt as _;
        let changed = || refuse_as(flavor, "root_changed", ROOT_CHANGED);
        let (id, _) = identity(&self.fd).map_err(|_| changed())?;
        let at_path = std::fs::symlink_metadata(&self.path).map_err(|_| changed())?;
        let now = fd_path(&self.fd).map_err(|_| changed())?;
        let same = (id.0, id.1) == self.dev_ino && (at_path.dev(), at_path.ino()) == self.dev_ino;
        if !same || now != self.path {
            return Err(changed());
        }
        Ok(())
    }

    /// `fchdir` to the pinned fd in the child, right before exec. Async-signal-safe: one
    /// `fchdir` and an errno read, no allocation and no lock after the fork. The fd is
    /// `O_CLOEXEC` and lives for the process (`SESSION_ROOT` is never dropped).
    pub(crate) fn pin_child(&self, cmd: &mut std::process::Command) {
        use std::os::unix::process::CommandExt as _;
        let fd = self.fd.as_raw_fd();
        // SAFETY: the closure only calls `fchdir` and reads errno.
        unsafe {
            cmd.pre_exec(move || {
                if libc::fchdir(fd) == 0 {
                    Ok(())
                } else {
                    Err(std::io::Error::last_os_error())
                }
            });
        }
    }

    /// [`Self::unchanged`] for the file tools: an `io::Error`, the same fixed reason.
    fn check_unchanged(&self) -> std::io::Result<()> {
        self.unchanged(READ_FILE)
            .map_err(|_| std::io::Error::new(std::io::ErrorKind::PermissionDenied, ROOT_CHANGED))
    }
}

/// The `root_changed` reason: fixed, so it names no server-side path.
const ROOT_CHANGED: &str = "the session root was renamed, replaced or removed after it was pinned";

/// The `changed`-during-open reason: fixed, so it names no server-side path (chela#55).
const PATH_CHANGED: &str = "path changed during open";

#[cfg(unix)]
static SESSION_ROOT: std::sync::OnceLock<PinnedRoot> = std::sync::OnceLock::new();

/// chela#1433: pin the process cwd as the session root; call it right after the cwd
/// is final (`--cwd` applied), before anything slow. One session per process, so only
/// the first pin counts: `Ok(true)` pinned now, `Ok(false)` a root was already pinned
/// (it is kept), `Err` the cwd could not be opened (reads then refuse `root_unpinned`).
///
/// # Errors
/// Opening, resolving or `fstat`-ing the cwd failed.
#[cfg(unix)]
pub fn install_session_root() -> std::io::Result<bool> {
    if SESSION_ROOT.get().is_some() {
        return Ok(false);
    }
    Ok(SESSION_ROOT.set(PinnedRoot::open(Path::new("."))?).is_ok())
}

/// Off unix there is nothing to pin (a user read refuses `unsupported_os`).
///
/// # Errors
/// Never.
#[cfg(not(unix))]
pub fn install_session_root() -> std::io::Result<bool> {
    Ok(false)
}

#[cfg(unix)]
pub(crate) fn installed_session_root() -> Option<&'static PinnedRoot> {
    SESSION_ROOT.get()
}

#[cfg(not(unix))]
pub(crate) fn installed_session_root() -> Option<&'static PinnedRoot> {
    None
}

/// chela#41: the file tools' fail-closed gate. `Ok` when no root is pinned (tests and
/// legacy callers keep today's behaviour) or the pinned root is still the same
/// directory at the same path; otherwise a `PermissionDenied` with the fixed
/// [`ROOT_CHANGED`] reason, which names no path. The user restarts chela.
///
/// The gate sits in the shared resolver, so `await_reply`, `ping_reply` and the `agent_send`
/// marker refuse the same way when the root moves (intended).
///
/// # Errors
/// `PermissionDenied` once the pinned session root was renamed, replaced or removed.
#[cfg(unix)]
pub(crate) fn session_root_check() -> std::io::Result<()> {
    match installed_session_root() {
        None => Ok(()),
        Some(root) => root.check_unchanged(),
    }
}

/// chela#41 slice 2: run the child in the pinned session root by handle. When a root is
/// pinned and `cwd` is that root's path, the child `fchdir`s to the pinned fd after std's own
/// `chdir(cwd)`, so a pathname swapped in between the check and the exec is never entered.
/// Any other `cwd` (no pin, or a different directory) is left exactly as it was.
#[cfg(unix)]
pub(crate) fn pin_child_cwd(cmd: &mut std::process::Command, cwd: &Path) {
    if let Some(root) = installed_session_root() {
        pin_child_cwd_for(root, cmd, cwd);
    }
}

/// [`pin_child_cwd`] under an explicit root, so the wiring condition is testable.
#[cfg(unix)]
fn pin_child_cwd_for(root: &PinnedRoot, cmd: &mut std::process::Command, cwd: &Path) {
    if root.path == cwd {
        root.pin_child(cmd);
    }
}

#[cfg(not(unix))]
pub(crate) fn pin_child_cwd(_cmd: &mut std::process::Command, _cwd: &Path) {}

/// Off unix nothing is pinned, so there is nothing to check.
///
/// # Errors
/// Never.
#[cfg(not(unix))]
pub(crate) fn session_root_check() -> std::io::Result<()> {
    Ok(())
}

/// chela#1433: no root was pinned at session start, so there is nothing to confine
/// a read to — refuse rather than fall back to whatever the cwd is now.
pub(crate) fn root_unpinned() -> UserReadRefusal {
    refuse("root_unpinned", ROOT_UNPINNED)
}

/// The `root_unpinned` reason: fixed, so it names no server-side path.
const ROOT_UNPINNED: &str =
    "no session root was pinned at session start, so a read cannot be confined to it";

/// The ceiling on a user read (a request's `max_bytes` can only lower it).
pub const USER_READ_MAX_BYTES: u64 = 2 * 1024 * 1024;

/// Where a test may act between the steps (production passes a no-op).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(not(unix), allow(dead_code))]
pub(crate) enum Stage {
    /// The root passed its pre-check and the requested path its policy check; the
    /// walk from the pinned fd has not started.
    Walk,
    /// The final component is open; its path is not yet resolved.
    Opened,
    /// The whole content is read; the identity is not yet re-checked.
    Read,
}

/// Which caller opens the file: it names the refusal ids (`<prefix>.<rule>`) and
/// whether a missing file is its own rule (`<prefix>.not_found`, else `io`).
#[derive(Debug, Clone, Copy)]
#[cfg_attr(not(unix), allow(dead_code))]
pub(crate) struct Flavor {
    pub prefix: &'static str,
    pub missing_is_not_found: bool,
}

/// The user's `read_file` frame.
pub(crate) const READ_FILE: Flavor = Flavor {
    prefix: "read_file",
    missing_is_not_found: false,
};

/// chela#1330: a file attached to a prompt.
#[cfg_attr(not(unix), allow(dead_code))]
pub(crate) const ATTACHMENT: Flavor = Flavor {
    prefix: "attachment",
    missing_is_not_found: true,
};

fn refuse_as(flavor: Flavor, rule: &str, reason: impl Into<String>) -> UserReadRefusal {
    UserReadRefusal {
        policy_id: format!("{}.{rule}", flavor.prefix),
        reason: reason.into(),
    }
}

fn refuse(rule: &str, reason: impl Into<String>) -> UserReadRefusal {
    refuse_as(READ_FILE, rule, reason)
}

/// The requested path as components under `root`, lexically: absolute paths
/// must lie under `root`, and `..` may not climb out of it.
#[cfg(unix)]
fn lexical(flavor: Flavor, root: &Path, requested: &str) -> Result<Vec<PathBuf>, UserReadRefusal> {
    let refuse = |rule: &str, reason: String| refuse_as(flavor, rule, reason);
    let path = Path::new(requested);
    let relative = if path.is_absolute() {
        path.strip_prefix(root)
            .map_err(|_| refuse("path", format!("`{requested}` is outside the session root")))?
    } else {
        path
    };
    let mut parts: Vec<PathBuf> = Vec::new();
    for component in relative.components() {
        match component {
            Component::Normal(name) => parts.push(PathBuf::from(name)),
            Component::CurDir => {}
            Component::ParentDir if parts.pop().is_some() => {}
            _ => {
                return Err(refuse(
                    "path",
                    format!("`{requested}` escapes the session root"),
                ))
            }
        }
    }
    if parts.is_empty() {
        return Err(refuse("path", format!("`{requested}` names no file")));
    }
    Ok(parts)
}

#[cfg(unix)]
pub(crate) fn open_at(
    dir: Option<&OwnedFd>,
    name: &Path,
    flags: libc::c_int,
) -> std::io::Result<OwnedFd> {
    let name = CString::new(name.as_os_str().as_bytes())
        .map_err(|_| std::io::Error::from(std::io::ErrorKind::InvalidInput))?;
    let at = dir.map_or(libc::AT_FDCWD, AsRawFd::as_raw_fd);
    // SAFETY: `name` is a valid NUL-terminated string; `at` is an open fd or AT_FDCWD.
    let fd = unsafe { libc::openat(at, name.as_ptr(), flags | libc::O_CLOEXEC) };
    if fd < 0 {
        return Err(std::io::Error::last_os_error());
    }
    // SAFETY: `fd` was just returned by openat and is owned by nobody else.
    Ok(unsafe { OwnedFd::from_raw_fd(fd) })
}

/// `(st_dev, st_ino, st_ctime ns, st_size)` and whether it is a regular file.
/// ctime, not mtime: a same-uid process can set mtime, not ctime.
#[cfg(unix)]
pub(crate) fn identity(fd: &impl AsRawFd) -> std::io::Result<(Identity, bool)> {
    // SAFETY: an all-zero `stat` is a valid value for fstat to overwrite.
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    // SAFETY: `fd` is open and `st` is a valid out-pointer.
    if unsafe { libc::fstat(fd.as_raw_fd(), &mut st) } != 0 {
        return Err(std::io::Error::last_os_error());
    }
    let ctime = i128::from(st.st_ctime) * 1_000_000_000 + i128::from(st.st_ctime_nsec);
    let regular = st.st_mode & libc::S_IFMT == libc::S_IFREG;
    // `dev_t` is u64 on Linux and i32 on macOS. `as u64` is exactly what std's
    // `MetadataExt::dev` does, so this identity equals `path_identity`'s on both
    // (chela#1008): the cast is the identity's definition, not a lossy fallback.
    #[allow(
        clippy::useless_conversion,
        clippy::unnecessary_cast,
        clippy::cast_sign_loss
    )]
    Ok((
        (st.st_dev as u64, u64::from(st.st_ino), ctime, st.st_size),
        regular,
    ))
}

/// The path the open `fd` resolves to now — a security input (both policy
/// checks and the user-read gate key on it), so a host without a real
/// equivalent refuses rather than guesses.
#[cfg(target_os = "linux")]
pub(crate) fn fd_path(fd: &impl AsRawFd) -> std::io::Result<PathBuf> {
    std::fs::read_link(format!("/proc/self/fd/{}", fd.as_raw_fd()))
}

/// chela#1008: macOS has no `/proc`; `fcntl(F_GETPATH)` is the kernel's own
/// answer for the same question (the vnode's current path).
#[cfg(target_os = "macos")]
pub(crate) fn fd_path(fd: &impl AsRawFd) -> std::io::Result<PathBuf> {
    let mut buf = vec![0u8; libc::PATH_MAX as usize];
    // SAFETY: `fd` is open and `buf` holds PATH_MAX (MAXPATHLEN) bytes, the
    // size F_GETPATH writes at most (NUL included).
    if unsafe { libc::fcntl(fd.as_raw_fd(), libc::F_GETPATH, buf.as_mut_ptr()) } == -1 {
        return Err(std::io::Error::last_os_error());
    }
    let len = buf
        .iter()
        .position(|&b| b == 0)
        .ok_or_else(|| std::io::Error::other("F_GETPATH returned an unterminated path"))?;
    buf.truncate(len);
    Ok(PathBuf::from(
        <std::ffi::OsString as std::os::unix::ffi::OsStringExt>::from_vec(buf),
    ))
}

/// Elsewhere there is no equivalent wired in: every caller treats an error as
/// a refusal, so a user read fails closed.
#[cfg(all(unix, not(any(target_os = "linux", target_os = "macos"))))]
pub(crate) fn fd_path(_fd: &impl AsRawFd) -> std::io::Result<PathBuf> {
    Err(std::io::Error::new(
        std::io::ErrorKind::Unsupported,
        "resolving an open file's path is not supported on this OS",
    ))
}

/// A file opened under the session root with every confinement check passed:
/// the open `fd` (a regular file), its path relative to the root, the path the
/// fd resolved to, and its identity at open time.
#[cfg(unix)]
pub(crate) struct Confined {
    pub fd: OwnedFd,
    pub relative: PathBuf,
    pub resolved: PathBuf,
    pub before: Identity,
}

/// Open `requested` under the pinned root without following any symlink: the
/// lexical root check, `check` on the requested path, the no-follow dirfd walk
/// from the pinned fd (chela#1433), the root re-check, the fd's resolved path
/// compared with the requested one, `check` on the resolved path, and a
/// regular-file test. `seam` is where a test may act between the steps.
#[cfg(unix)]
pub(crate) fn open_confined_regular(
    flavor: Flavor,
    pinned: &PinnedRoot,
    requested: &str,
    check: &mut dyn FnMut(&Path) -> Result<(), UserReadRefusal>,
    seam: &mut dyn FnMut(Stage, &Path),
) -> Result<Confined, UserReadRefusal> {
    let refuse = |rule: &str, reason: String| refuse_as(flavor, rule, reason);
    let root = pinned.path.as_path();
    let parts = lexical(flavor, root, requested)?;
    let relative: PathBuf = parts.iter().collect();
    pinned.unchanged(flavor)?;
    check(&root.join(&relative))?;

    let io = |what: &str, e: std::io::Error| refuse("io", format!("{what} `{requested}`: {e}"));
    // chela#312: a moved root outranks any walk error.
    let walk = |e: std::io::Error| {
        pinned
            .unchanged(flavor)
            .err()
            .unwrap_or_else(|| match e.raw_os_error() {
                Some(libc::ELOOP | libc::ENOTDIR) => refuse(
                    "symlink",
                    format!("`{requested}`: a path component is a symlink or not a directory"),
                ),
                // Only an attachment names a missing file; `read_file` keeps `io`.
                Some(libc::ENOENT) if flavor.missing_is_not_found => {
                    refuse_as(flavor, "not_found", format!("`{requested}` does not exist"))
                }
                _ => io("cannot open", e),
            })
    };
    // chela#1433: the walk starts at the pinned fd, never at the root's pathname.
    seam(Stage::Walk, &root.join(&relative));
    let (last, dirs) = parts.split_last().unwrap_or((&parts[0], &[]));
    let mut walked: Option<OwnedFd> = None;
    for name in dirs {
        let next = open_at(
            Some(walked.as_ref().unwrap_or(&pinned.fd)),
            name,
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW,
        )
        .map_err(walk)?;
        walked = Some(next);
    }
    let dir = walked.as_ref().unwrap_or(&pinned.fd);
    // O_NONBLOCK: opening a FIFO must not wait for a writer (it is refused below).
    let flags = libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_NOCTTY;
    let fd = open_at(Some(dir), last, flags).map_err(walk)?;
    seam(Stage::Opened, &root.join(&relative));
    // chela#1433 r1 I3: an ancestor (the root) moved during the walk does not change
    // the file's own identity, so the root is checked again here, before any name check.
    pinned.unchanged(flavor)?;

    // The object's pathname at open time must be the one asked for under the
    // pinned root, and pass policy under that name too.
    let resolved = fd_path(&fd).map_err(|e| io("cannot resolve", e))?;
    if resolved != root.join(&relative) {
        return Err(refuse("changed", format!("`{requested}`: {PATH_CHANGED}")));
    }
    check(&resolved)?;

    let (before, regular) = identity(&fd).map_err(|e| io("cannot stat", e))?;
    if !regular {
        return Err(refuse(
            "not_regular",
            format!("`{requested}` is not a regular file"),
        ));
    }
    Ok(Confined {
        fd,
        relative,
        resolved,
        before,
    })
}

/// The open file must still be the one opened (same dev, ino, ctime and size)
/// and exactly `len` bytes long, after the whole content was read.
#[cfg(unix)]
pub(crate) fn verify_unchanged(
    flavor: Flavor,
    requested: &str,
    opened: &Confined,
    len: usize,
) -> Result<(), UserReadRefusal> {
    let (after, _) = identity(&opened.fd)
        .map_err(|e| refuse_as(flavor, "io", format!("cannot stat `{requested}`: {e}")))?;
    if after != opened.before || usize::try_from(after.3).ok() != Some(len) {
        return Err(refuse_as(
            flavor,
            "changed",
            format!("`{requested}` changed while it was read"),
        ));
    }
    Ok(())
}

/// Read `requested` for the user. `check` is the complete policy decision for
/// a path (it runs on the requested path before anything is opened, then on
/// the path the opened fd resolves to); `has_secret` is the #491 content scan;
/// `gate` is the N2 = B tracked-or-session-written gate on the opened object.
#[cfg(unix)]
pub(crate) fn read_user_file(
    pinned: &PinnedRoot,
    requested: &str,
    max_bytes: Option<u64>,
    check: &mut dyn FnMut(&Path) -> Result<(), UserReadRefusal>,
    has_secret: &dyn Fn(&str) -> bool,
    gate: &Gate<'_>,
    seam: &mut dyn FnMut(Stage, &Path),
) -> Result<UserFileRead, UserReadRefusal> {
    let io = |what: &str, e: std::io::Error| refuse("io", format!("{what} `{requested}`: {e}"));
    let opened = open_confined_regular(READ_FILE, pinned, requested, check, seam)?;
    let before = opened.before;
    let cap = max_bytes.map_or(USER_READ_MAX_BYTES, |m| m.min(USER_READ_MAX_BYTES));
    let too_large = || {
        refuse(
            "too_large",
            format!("`{requested}` is larger than {cap} bytes"),
        )
    };
    if u64::try_from(before.3).unwrap_or(u64::MAX) > cap {
        return Err(too_large());
    }
    let mut bytes = Vec::new();
    std::fs::File::from(opened.fd.try_clone().map_err(|e| io("cannot read", e))?)
        .take(cap + 1)
        .read_to_end(&mut bytes)
        .map_err(|e| io("cannot read", e))?;
    if bytes.len() as u64 > cap {
        return Err(too_large());
    }
    let content = String::from_utf8(bytes)
        .map_err(|_| refuse("not_text", format!("`{requested}` is not UTF-8 text")))?;
    // The whole content is scanned before any byte leaves this function.
    if has_secret(&content) {
        return Err(refuse(
            "secret_content",
            format!("`{requested}` contains a configured secret value (chela#491)"),
        ));
    }
    admit(
        gate.pin,
        requested,
        &opened.resolved,
        before,
        content.as_bytes(),
        (gate.written)(&opened.resolved),
    )?;
    seam(Stage::Read, &pinned.path.join(&opened.relative));
    verify_unchanged(READ_FILE, requested, &opened, content.len())?;
    // chela#1433 r1 I3: and once more right before the bytes leave this function.
    pinned.unchanged(READ_FILE)?;
    Ok(UserFileRead {
        path: opened.relative,
        size: content.len() as u64,
        content,
    })
}

/// chela#1178: this host has no no-follow dirfd walk, no `fstat` identity and no
/// `fd -> path` resolution, so a user read refuses before anything is opened.
#[cfg(not(unix))]
const NO_USER_READ: &str = "read_file is not supported on this platform (it needs a no-follow \
                             dirfd walk, which only unix hosts have)";

/// The off-unix refusal; the executor returns it before it resolves anything (#1221).
#[cfg(not(unix))]
pub(crate) fn unsupported_os() -> UserReadRefusal {
    refuse("unsupported_os", NO_USER_READ)
}

#[cfg(not(unix))]
pub(crate) fn read_user_file(
    _root: &PinnedRoot,
    _requested: &str,
    _max_bytes: Option<u64>,
    _check: &mut dyn FnMut(&Path) -> Result<(), UserReadRefusal>,
    _has_secret: &dyn Fn(&str) -> bool,
    _gate: &Gate<'_>,
    _seam: &mut dyn FnMut(Stage, &Path),
) -> Result<UserFileRead, UserReadRefusal> {
    Err(unsupported_os())
}

/// Not unix: there is no open-file identity, so the gate cannot key on one.
#[cfg(not(unix))]
pub(crate) fn identity(
    _file: &std::fs::File,
) -> std::io::Result<(crate::user_read_gate::Identity, bool)> {
    Err(std::io::Error::new(
        std::io::ErrorKind::Unsupported,
        NO_USER_READ,
    ))
}

/// Not unix: no equivalent is wired in, so every caller refuses.
#[cfg(not(unix))]
pub(crate) fn fd_path(_file: &std::fs::File) -> std::io::Result<PathBuf> {
    Err(std::io::Error::new(
        std::io::ErrorKind::Unsupported,
        NO_USER_READ,
    ))
}

/// chela#1178: off unix the user read refuses before anything is opened, with
/// its own block id (not the transient `io` one). Compile-checked on the
/// windows-gnu target; it runs once a windows CI target exists.
#[cfg(test)]
#[cfg(not(unix))]
mod non_unix_tests {
    use crate::user_read_gate::{Gate, ReadPin};

    #[test]
    fn the_stubs_refuse_with_the_unsupported_os_block_id() {
        let gate = Gate {
            pin: &ReadPin::NotARepo,
            written: &|_| None,
        };
        assert!(!super::install_session_root().expect("never fails off unix"));
        assert!(super::installed_session_root().is_none());
        let r = super::read_user_file(
            &super::PinnedRoot,
            "a.txt",
            None,
            &mut |_| Ok(()),
            &|_| false,
            &gate,
            &mut |_, _| {},
        );
        let refusal = r.expect_err("a user read must refuse off unix");
        assert_eq!(refusal.policy_id, "read_file.unsupported_os");
        assert!(chela_kernel::READ_FILE_BLOCK_IDS.contains(&refusal.policy_id.as_str()));
        // A real file (a directory cannot be opened on windows), so these
        // asserts always run.
        let path = std::env::temp_dir().join(format!("chela-nonunix-{}", std::process::id()));
        let f = std::fs::File::create(&path).expect("create a temp file");
        assert!(super::identity(&f).is_err());
        assert!(super::fd_path(&f).is_err());
        drop(f);
        let _ = std::fs::remove_file(&path);
    }
}

#[cfg(test)]
#[cfg(unix)]
mod tests {
    use super::{read_user_file, PinnedRoot, Stage, USER_READ_MAX_BYTES};
    use crate::user_read_gate::{path_identity, Gate, ReadPin, Written};
    use chela_kernel::{UserFileRead, UserReadRefusal};
    use std::path::{Path, PathBuf};

    fn as_written(path: &Path) -> Option<Written> {
        use sha2::Digest as _;
        let bytes = std::fs::read(path).ok()?;
        Some((
            path_identity(path).ok()?,
            sha2::Sha256::digest(&bytes).into(),
        ))
    }
    /// Every file counts as session-written, so these tests exercise the
    /// reader; `user_read_gate`'s own tests exercise the gate.
    const AS_WRITTEN: Gate<'static> = Gate {
        pin: &ReadPin::NotARepo,
        written: &as_written,
    };

    fn root(label: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "chela-651-user-read-{label}-{}-{:?}",
            std::process::id(),
            std::thread::current().id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("sub")).expect("root");
        std::fs::write(dir.join("sub/a.txt"), "hello\n").expect("file");
        dir.canonicalize().expect("canonical")
    }

    /// chela#1433: the test constructor of a pinned root.
    fn pin(root: &Path) -> PinnedRoot {
        PinnedRoot::open(root).expect("pin the root")
    }

    /// Reads with an allow-all check that records every path it was asked about.
    fn read(
        root: &Path,
        path: &str,
        seam: &mut dyn FnMut(Stage, &Path),
    ) -> (Result<UserFileRead, UserReadRefusal>, Vec<PathBuf>) {
        read_pinned(&pin(root), path, seam)
    }

    /// [`read`] under a root pinned earlier.
    fn read_pinned(
        root: &PinnedRoot,
        path: &str,
        seam: &mut dyn FnMut(Stage, &Path),
    ) -> (Result<UserFileRead, UserReadRefusal>, Vec<PathBuf>) {
        let mut asked = Vec::new();
        let mut check = |p: &Path| {
            asked.push(p.to_path_buf());
            Ok(())
        };
        let result = read_user_file(
            root,
            path,
            None,
            &mut check,
            &|t| t.contains("SECRET"),
            &AS_WRITTEN,
            seam,
        );
        (result, asked)
    }

    fn rule(result: &Result<UserFileRead, UserReadRefusal>) -> &str {
        match result {
            Ok(_) => "ok",
            Err(refusal) => &refusal.policy_id,
        }
    }

    /// Invariant: an admitted read was checked under the requested name before
    /// opening and under the opened fd's resolved name after.
    #[test]
    fn a_plain_file_is_read_and_checked_twice() {
        let r = root("plain");
        let (result, asked) = read(&r, "sub/./a.txt", &mut |_, _| {});
        let read = result.expect("read");
        assert_eq!((read.content.as_str(), read.size), ("hello\n", 6));
        assert_eq!(asked, vec![r.join("sub/a.txt"), r.join("sub/a.txt")]);
    }

    /// Invariant: no symlink is followed anywhere in the path, even one that
    /// points inside the root (step 2, no-follow dirfd walk).
    #[test]
    fn a_symlink_at_any_component_is_refused() {
        let r = root("symlink");
        std::os::unix::fs::symlink(r.join("sub/a.txt"), r.join("link.txt")).expect("link");
        std::os::unix::fs::symlink(r.join("sub"), r.join("dirlink")).expect("link");
        for path in ["link.txt", "dirlink/a.txt"] {
            assert_eq!(
                rule(&read(&r, path, &mut |_, _| {}).0),
                "read_file.symlink",
                "{path}"
            );
        }
    }

    /// Invariant: a path that escapes the root is refused before any check or open.
    #[test]
    fn an_escaping_path_is_refused_before_anything_is_opened() {
        let r = root("escape");
        for path in ["../x", "sub/../../x", "/etc/hostname", ""] {
            let (result, asked) = read(&r, path, &mut |_, _| {});
            assert_eq!(rule(&result), "read_file.path", "{path}");
            assert!(asked.is_empty(), "{path}: nothing checked or opened");
        }
        let absolute = r.join("sub/a.txt");
        assert_eq!(
            rule(&read(&r, absolute.to_str().expect("utf8"), &mut |_, _| {}).0),
            "ok"
        );
    }

    /// Invariant: a denial of the requested path opens nothing; a denial of the
    /// resolved path refuses after open (step 1, both checks).
    #[test]
    fn a_policy_denial_on_either_check_refuses() {
        let r = root("policy");
        for deny_call in [1, 2] {
            let mut calls = 0;
            let mut opened = false;
            let mut check = |_: &Path| {
                calls += 1;
                if calls == deny_call {
                    return Err(UserReadRefusal {
                        policy_id: "test.deny".into(),
                        reason: "no".into(),
                    });
                }
                Ok(())
            };
            let result = read_user_file(
                &pin(&r),
                "sub/a.txt",
                None,
                &mut check,
                &|_| false,
                &AS_WRITTEN,
                &mut |s, _| {
                    opened |= s == Stage::Opened;
                },
            );
            assert_eq!(rule(&result), "test.deny");
            assert_eq!(opened, deny_call == 2, "deny #{deny_call}");
        }
    }

    /// Invariant: only a regular file within the cap, UTF-8, with no secret
    /// value in its whole content is returned (steps 3 and 4).
    #[test]
    fn non_regular_oversized_binary_and_secret_files_are_refused() {
        let r = root("kinds");
        let fifo = std::ffi::CString::new(r.join("fifo").into_os_string().into_encoded_bytes())
            .expect("path");
        // SAFETY: a valid NUL-terminated path.
        assert_eq!(unsafe { libc::mkfifo(fifo.as_ptr(), 0o600) }, 0);
        std::fs::write(r.join("bin"), [0xff, 0xfe]).expect("bin");
        std::fs::write(r.join("s.txt"), "a\nkey=SECRET\n").expect("secret");
        let big = vec![b'a'; usize::try_from(USER_READ_MAX_BYTES).expect("cap") + 1];
        std::fs::write(r.join("big"), big).expect("big");
        for (path, expected) in [
            ("fifo", "read_file.not_regular"),
            ("sub", "read_file.not_regular"),
            ("bin", "read_file.not_text"),
            ("s.txt", "read_file.secret_content"),
            ("big", "read_file.too_large"),
        ] {
            assert_eq!(rule(&read(&r, path, &mut |_, _| {}).0), expected, "{path}");
        }
        let mut check = |_: &Path| Ok(());
        let small = read_user_file(
            &pin(&r),
            "sub/a.txt",
            Some(3),
            &mut check,
            &|_| false,
            &AS_WRITTEN,
            &mut |_, _| {},
        );
        assert_eq!(
            rule(&small),
            "read_file.too_large",
            "max_bytes lowers the cap"
        );
    }

    /// Invariant: a file whose (dev, ino, ctime, size) moved during the read is
    /// refused; a ctime-only change (chmod) counts (step 5).
    #[test]
    fn a_file_changed_during_the_read_is_refused() {
        let r = root("toctou");
        let append = |p: &Path| {
            use std::io::Write;
            let mut f = std::fs::OpenOptions::new()
                .append(true)
                .open(p)
                .expect("open");
            f.write_all(b"more\n").expect("write");
        };
        let chmod = |p: &Path| {
            use std::os::unix::fs::PermissionsExt;
            std::thread::sleep(std::time::Duration::from_millis(20));
            std::fs::set_permissions(p, std::fs::Permissions::from_mode(0o640)).expect("chmod");
        };
        for change in [&append as &dyn Fn(&Path), &chmod] {
            let (result, _) = read(&r, "sub/a.txt", &mut |stage, path| {
                if stage == Stage::Read {
                    change(path);
                }
            });
            assert_eq!(rule(&result), "read_file.changed");
        }
    }

    /// Invariant: the opened object's name at open time must be the requested
    /// one — a parent renamed between open and resolve is refused.
    #[test]
    fn a_path_that_changes_during_open_is_refused() {
        let r = root("rename");
        let (result, _) = read(&r, "sub/a.txt", &mut |stage, _| {
            if stage == Stage::Opened {
                std::fs::rename(r.join("sub"), r.join("moved")).expect("rename");
            }
        });
        assert_eq!(rule(&result), "read_file.changed");
    }

    /// chela#55: the `changed` refusal names the requested path, never the resolved
    /// server-side one the object was found under.
    #[test]
    fn a_changed_during_open_refusal_names_no_server_path() {
        let r = root("changed-leak");
        let moved = format!("moved-MARK55-{}", std::process::id());
        let (result, _) = read(&r, "sub/a.txt", &mut |stage, _| {
            if stage == Stage::Opened {
                std::fs::rename(r.join("sub"), r.join(&moved)).expect("rename");
            }
        });
        let refusal = result.expect_err("refused");
        assert_eq!(refusal.policy_id, "read_file.changed");
        let reason = refusal.reason.clone();
        assert!(!reason.contains("MARK55"), "{reason}");
        assert!(!reason.contains(r.to_str().expect("utf8")), "{reason}");
        assert!(reason.contains("`sub/a.txt`"), "{reason}");
    }

    /// chela#1433 T4: a root renamed after the pin, or replaced by a new directory or a
    /// symlink under the same name, refuses `root_changed` before anything is checked
    /// or opened: nothing of the stand-in directory is read. This distinguishes the
    /// pre-walk root check only (mutant: drop it, the refusal becomes `changed`/`io`);
    /// the walk's start at the pinned fd is pinned down by
    /// `the_walk_starts_at_the_pinned_fd_not_at_the_root_pathname`.
    #[test]
    fn a_root_renamed_or_replaced_after_the_pin_is_refused() {
        type Swap = fn(&Path, &Path);
        let swaps: [(&str, Swap); 3] = [
            ("renamed", |r, away| {
                std::fs::rename(r, away).expect("rename")
            }),
            ("replaced by a new dir", |r, away| {
                std::fs::rename(r, away).expect("rename");
                std::fs::create_dir_all(r.join("sub")).expect("new root");
                std::fs::write(r.join("sub/a.txt"), "stand-in\n").expect("file");
            }),
            ("replaced by a symlink", |r, away| {
                std::fs::rename(r, away).expect("rename");
                std::os::unix::fs::symlink(away, r).expect("link");
            }),
        ];
        for (label, swap) in swaps {
            let r = root(&format!("swap-{}", label.len()));
            let away = r.with_extension("away");
            let _ = std::fs::remove_dir_all(&away);
            let pinned = pin(&r);
            swap(&r, &away);
            let (result, asked) = read_pinned(&pinned, "sub/a.txt", &mut |_, _| {});
            assert_eq!(rule(&result), "read_file.root_changed", "{label}");
            assert!(asked.is_empty(), "{label}: refused before any check");
            let _ = std::fs::remove_file(&r);
            let _ = std::fs::remove_dir_all(&r);
            let _ = std::fs::remove_dir_all(&away);
        }
    }

    /// chela#1433 r1 I3: a root renamed after the walk (at the open, or after the whole
    /// content is read) does not change the file's own identity, and is still refused
    /// as `root_changed`. Mutants: no post-open check (`changed` at the open); no
    /// pre-return check (the read after the content is served).
    #[test]
    fn a_root_renamed_after_the_walk_is_refused_as_root_changed() {
        for stage_at in [Stage::Opened, Stage::Read] {
            let r = root(&format!("root-rename-{stage_at:?}"));
            let away = r.with_extension("away");
            let _ = std::fs::remove_dir_all(&away);
            let pinned = pin(&r);
            let (result, _) = read_pinned(&pinned, "sub/a.txt", &mut |stage, _| {
                if stage == stage_at {
                    std::fs::rename(&r, &away).expect("rename");
                }
            });
            assert_eq!(rule(&result), "read_file.root_changed", "{stage_at:?}");
            let _ = std::fs::remove_dir_all(&away);
        }
    }

    /// chela#312: a walk that fails after the root moved is `root_changed`, not `io`.
    #[test]
    fn a_failed_walk_after_a_root_rename_is_refused_as_root_changed() {
        for (label, gone) in [("leaf", "sub/a.txt"), ("dir", "sub")] {
            let r = root(&format!("walk-fail-{label}"));
            let away = r.with_extension("away");
            let _ = std::fs::remove_dir_all(&away);
            let pinned = pin(&r);
            let (result, _) = read_pinned(&pinned, "sub/a.txt", &mut |stage, _| {
                if stage == Stage::Walk {
                    std::fs::rename(&r, &away).expect("rename");
                    let victim = away.join(gone);
                    if victim.is_dir() {
                        std::fs::remove_dir_all(victim).expect("rm dir");
                    } else {
                        std::fs::remove_file(victim).expect("rm file");
                    }
                }
            });
            assert_eq!(rule(&result), "read_file.root_changed", "{label}");
            let _ = std::fs::remove_dir_all(&away);
        }
    }

    /// chela#1433 r1 M6: the walk starts at the pinned fd. The root passes its pre-check,
    /// then (before the walk) it is moved away and a stand-in takes its name; once the
    /// leaf is open the real root is moved back, so every later check passes. Walking
    /// from the pinned fd opened the real file: the read serves it. Mutant: re-open the
    /// root by pathname for the walk (the stand-in's file is opened; refused `changed`).
    #[test]
    fn the_walk_starts_at_the_pinned_fd_not_at_the_root_pathname() {
        let r = root("walk-from-fd");
        let away = r.with_extension("away");
        let _ = std::fs::remove_dir_all(&away);
        let stand_in = r.with_extension("stand-in");
        let _ = std::fs::remove_dir_all(&stand_in);
        let pinned = pin(&r);
        let (result, _) = read_pinned(&pinned, "sub/a.txt", &mut |stage, _| match stage {
            Stage::Walk => {
                std::fs::rename(&r, &away).expect("move the root away");
                std::fs::create_dir_all(r.join("sub")).expect("stand-in");
                std::fs::write(r.join("sub/a.txt"), "stand-in\n").expect("stand-in file");
            }
            Stage::Opened => {
                std::fs::rename(&r, &stand_in).expect("move the stand-in away");
                std::fs::rename(&away, &r).expect("move the root back");
            }
            Stage::Read => {}
        });
        assert_eq!(result.expect("the pinned root's file").content, "hello\n");
        let _ = std::fs::remove_dir_all(&r);
        let _ = std::fs::remove_dir_all(&stand_in);
    }

    /// chela#1433 T8 (guard): under a pinned root a symlinked component is still
    /// refused, whether it points inside the root or out of it.
    #[test]
    fn a_symlinked_component_under_the_pinned_root_is_refused() {
        let r = root("pinned-symlink");
        let outside = root("pinned-symlink-outside");
        std::os::unix::fs::symlink(&outside, r.join("out")).expect("link");
        std::os::unix::fs::symlink(outside.join("sub/a.txt"), r.join("sub/out.txt")).expect("link");
        std::os::unix::fs::symlink(r.join("sub"), r.join("in")).expect("link");
        let pinned = pin(&r);
        for path in ["out/sub/a.txt", "sub/out.txt", "in/a.txt"] {
            let (result, _) = read_pinned(&pinned, path, &mut |_, _| {});
            assert_eq!(rule(&result), "read_file.symlink", "{path}");
        }
        assert_eq!(
            rule(&read_pinned(&pinned, "sub/a.txt", &mut |_, _| {}).0),
            "ok"
        );
    }

    /// Invariant (N2 = B): the reader runs the gate on the opened object before
    /// returning anything; an unrecorded file outside git is refused, with a
    /// policy id the kernel turns into `policy_block`. Mutant: drop `admit`.
    #[test]
    fn an_unrecorded_file_outside_git_is_refused_by_the_gate() {
        let r = root("gate");
        let gate = Gate {
            pin: &ReadPin::NotARepo,
            written: &|_| None,
        };
        let mut check = |_: &Path| Ok(());
        let result = read_user_file(
            &pin(&r),
            "sub/a.txt",
            None,
            &mut check,
            &|_| false,
            &gate,
            &mut |_, _| {},
        );
        assert_eq!(rule(&result), "read_file.not_admitted");
    }

    /// chela#1008: `identity`'s device id is exact, equal to std's on every unix
    /// (macOS `dev_t` is i32), so the gate's identity compare never drifts.
    #[test]
    fn identity_dev_is_exact() {
        use std::os::unix::fs::MetadataExt as _;
        let dir = root("identity");
        let file = std::fs::File::open(dir.join("sub/a.txt")).expect("open");
        let (id, regular) = super::identity(&file).expect("identity");
        let meta = std::fs::metadata(dir.join("sub/a.txt")).expect("metadata");
        assert!(regular);
        assert_eq!((id.0, id.1), (meta.dev(), meta.ino()));
        assert_eq!(
            id,
            path_identity(&dir.join("sub/a.txt")).expect("path identity")
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// chela#1008: `fd_path` names the opened object (no `/proc` on macOS), and
    /// follows it across a rename rather than reporting the name it was opened by.
    #[test]
    fn fd_path_names_the_opened_file() {
        let dir = root("fd-path");
        let file = std::fs::File::open(dir.join("sub/a.txt")).expect("open");
        assert_eq!(
            super::fd_path(&file).expect("fd_path"),
            dir.join("sub/a.txt")
        );
        std::fs::rename(dir.join("sub/a.txt"), dir.join("sub/b.txt")).expect("rename");
        assert_eq!(
            super::fd_path(&file).expect("fd_path"),
            dir.join("sub/b.txt")
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// chela#41 slice 2: the child lands in the pinned directory by handle. std's own
    /// `chdir("/")` runs first, so only the pre-exec `fchdir` can bring it back. After the
    /// root is renamed it is still the original directory (now under its new name): the
    /// pathname is never re-walked. Mutant: drop the `fchdir` and the child stays at `/`.
    #[test]
    fn pinned_child_runs_in_the_original_directory_by_handle() {
        let dir = root("pin-child");
        let pinned = pin(&dir);
        let moved = dir.with_file_name(format!(
            "{}-moved",
            dir.file_name().expect("name").to_string_lossy()
        ));
        std::fs::rename(&dir, &moved).expect("rename the root");
        let mut cmd = std::process::Command::new("/bin/sh");
        cmd.args(["-c", "pwd -P; ls"]).current_dir("/");
        pinned.pin_child(&mut cmd);
        let out = cmd.output().expect("spawn");
        assert!(out.status.success(), "{out:?}");
        let text = String::from_utf8(out.stdout).expect("utf8");
        assert_eq!(text.lines().next(), moved.to_str(), "{text}");
        assert!(text.lines().any(|l| l == "sub"), "{text}");
        let _ = std::fs::remove_dir_all(&moved);
    }

    /// chela#41 slice 2: the wiring. `pin_child_cwd_for` pins the child only when `cwd` is
    /// the pinned path, and then by handle: after a rename the child is still in the old
    /// directory. A different `cwd` leaves the child where std put it. Mutant: force the
    /// condition false (`root.path == cwd && false`) and the first half fails; force it
    /// true and the second half fails.
    #[test]
    fn pin_child_cwd_for_pins_only_the_pinned_path() {
        let dir = root("pin-child-wiring");
        let pinned = pin(&dir);
        let moved = dir.with_file_name(format!(
            "{}-moved",
            dir.file_name().expect("name").to_string_lossy()
        ));
        std::fs::rename(&dir, &moved).expect("rename the root");
        let run = |cwd: &Path| {
            let mut cmd = std::process::Command::new("/bin/sh");
            cmd.args(["-c", "pwd -P"]).current_dir("/");
            super::pin_child_cwd_for(&pinned, &mut cmd, cwd);
            let out = cmd.output().expect("spawn");
            assert!(out.status.success(), "{out:?}");
            String::from_utf8(out.stdout).expect("utf8")
        };
        assert_eq!(run(&pinned.path).trim_end(), moved.to_str().expect("utf8"));
        let elsewhere = run(Path::new("/tmp"));
        assert_eq!(
            elsewhere.trim_end(),
            std::fs::canonicalize("/")
                .expect("root")
                .to_str()
                .expect("utf8")
        );
        let _ = std::fs::remove_dir_all(&moved);
    }
}
