//! chela#651 P1c (N2 = B): the identity-bound gate on the user's `read_file`.
//! The opened file is served only if (ii) its object is the one Edit/Write
//! recorded this session from its own write fd, `(dev, ino, ctime_ns, size)`
//! all equal AND its bytes hash to the SHA-256 of what was written, or (i) it
//! is committed, unchanged, in the repo state PINNED when the session was
//! created: the git binary, gitdir, work tree and `HEAD` commit, taken before
//! any agent tool could run (PSak L2 2026-10-13, N2 branch (i) pin amendment,
//! #651). The index, refs and object store are agent-writable, so nothing is
//! taken from them at read time on trust: the commit, every tree on the path
//! and the bytes read are hashed and must equal the oids that name them.
//!
//! Admission needs POSITIVE evidence. Every git outcome is classified: exit
//! 128, any other unexpected code, a spawn error, a signal, non-UTF-8 or
//! unparseable output and a 5 s timeout all refuse as `git_unavailable`.
//! "Not a git repo" is only `rev-parse`'s own answer, never a failure.

use std::collections::BTreeMap;
use std::ffi::OsStr;
#[cfg(unix)]
use std::io::Read;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::Command;
#[cfg(unix)]
use std::process::Stdio;
#[cfg(unix)]
use std::sync::atomic::AtomicBool;
use std::sync::atomic::{AtomicUsize, Ordering};
#[cfg(unix)]
use std::sync::mpsc;
use std::sync::{Mutex, OnceLock, PoisonError};
use std::time::{Duration, Instant};

use chela_kernel::UserReadRefusal;

/// `(st_dev, st_ino, st_ctime ns, st_size)` of an opened object.
pub(crate) type Identity = (u64, u64, i128, i64);

/// The ceiling on ALL the git calls one read (or the pin) makes together.
pub(crate) const GIT_TIMEOUT: Duration = Duration::from_secs(5);

/// The ceiling on what the kernel reads from one git call's stdout or stderr:
/// a forged packed object can inflate to gigabytes (r8 security).
const GIT_OUTPUT_CAP: u64 = 16 * 1024 * 1024;
const OVER_CAP: &str = "output over the 16 MiB cap (object too large)";

/// The session-dir file the pin is persisted in (read back on resume).
pub const READ_PIN_FILE: &str = "read-pin";
const PIN_HEADER: &str = "chela-read-pin 1";

/// The repo state branch (i) admits against, for the session's whole life.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ReadPin {
    /// The absolute git binary, gitdir and work tree, and the `HEAD` commit.
    Repo {
        git: PathBuf,
        gitdir: PathBuf,
        top: PathBuf,
        head: String,
    },
    /// Not inside a work tree at creation: only branch (ii) admits.
    NotARepo,
    /// A repo without a commit at creation: only branch (ii) admits.
    UnbornHead,
    /// No pin could be taken: every branch-(i) read refuses with this detail.
    Unavailable(String),
}

impl ReadPin {
    fn to_text(&self) -> Option<String> {
        let state = match self {
            Self::Repo {
                git,
                gitdir,
                top,
                head,
            } => {
                let [git, gitdir, top] = [git, gitdir, top].map(|p| p.to_str());
                return Some(format!(
                    "{PIN_HEADER}\ngit={}\ngitdir={}\ntop={}\nhead={head}\n",
                    git?, gitdir?, top?
                ))
                // A newline or CR in a path would split or end a field on read-back.
                .filter(|t| t.lines().count() == 5 && !t.contains('\r'));
            }
            Self::NotARepo => "not_a_repo_at_start".to_string(),
            Self::UnbornHead => "unborn_head_at_start".to_string(),
            Self::Unavailable(detail) => {
                format!("git_unavailable: {}", detail.replace(['\n', '\r'], " "))
            }
        };
        Some(format!("{PIN_HEADER}\nstate={state}\n"))
    }

    fn from_text(text: &str) -> Self {
        let mut lines = text.lines();
        let fields: Vec<(&str, &str)> = match lines.next() {
            Some(PIN_HEADER) => lines.filter_map(|l| l.split_once('=')).collect(),
            _ => Vec::new(),
        };
        let field = |key: &str| fields.iter().find(|(k, _)| *k == key).map(|(_, v)| *v);
        let path = |key: &str| field(key).map(PathBuf::from).filter(|p| p.is_absolute());
        match (
            field("state"),
            path("git"),
            path("gitdir"),
            path("top"),
            field("head"),
        ) {
            (Some("not_a_repo_at_start"), ..) => Self::NotARepo,
            (Some("unborn_head_at_start"), ..) => Self::UnbornHead,
            (Some(state), ..) if state.starts_with("git_unavailable: ") => {
                Self::Unavailable(state["git_unavailable: ".len()..].to_string())
            }
            (None, Some(git), Some(gitdir), Some(top), Some(head)) if is_oid(head) => Self::Repo {
                git,
                gitdir,
                top,
                head: head.to_string(),
            },
            _ => Self::Unavailable("the session's read pin is unreadable".to_string()),
        }
    }
}

static PIN: OnceLock<ReadPin> = OnceLock::new();

/// Install the session's pin; one session per process, so only the first counts.
pub fn install_read_pin(pin: ReadPin) -> bool {
    PIN.set(pin).is_ok()
}

pub(crate) fn installed_read_pin() -> Option<&'static ReadPin> {
    PIN.get()
}

/// What Edit/Write recorded for a path this session (branch ii): the object
/// its write fd named after the write, and the SHA-256 of the bytes written
/// (ctime is coarse, so a same-size overwrite inside one tick keeps the
/// identity; the content hash closes that).
pub(crate) type Written = (Identity, [u8; 32]);

static WRITTEN: Mutex<BTreeMap<PathBuf, Written>> = Mutex::new(BTreeMap::new());
static NOTES: Mutex<Vec<SessionNote>> = Mutex::new(Vec::new());

/// A failure to record what Edit/Write wrote, for a `session_note` event, so
/// a later refusal of that file can be explained.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SessionNote {
    pub kind: &'static str,
    pub path: PathBuf,
    pub errno: i32,
}

/// Off unix no user read can exist (it refuses `read_file.unsupported_os`), so there is
/// nothing to record and no failure to report (chela#1221).
#[cfg(not(unix))]
pub(crate) fn record_written(_file: &std::fs::File, _path: &Path, _bytes: &[u8]) {}

/// Record what Edit/Write just wrote through `file`, BEFORE it is closed: the
/// key is the path that fd resolves to (as a user read resolves it) and the
/// identity is its own `fstat`, never a re-open by name. `path` names the file
/// in a failure note.
#[cfg(unix)]
pub(crate) fn record_written(file: &std::fs::File, path: &Path, bytes: &[u8]) {
    let resolved = crate::user_read::fd_path(file);
    let id = crate::user_read::identity(file).map(|(id, _)| id);
    record(path, resolved, id, bytes);
}

/// Whether the object `file` holds before an Edit, `bytes`, could be served
/// to the user as it is. Edit writes most of those bytes back, so it records
/// only then: otherwise a shell copy of a secret plus one Edit would be served
/// under the copy's name (#710 r1 security). With no pin installed only a
/// session record can make it servable; any refusal is `false`.
pub(crate) fn servable(pin: Option<&ReadPin>, file: &std::fs::File, bytes: &[u8]) -> bool {
    let (Ok(at), Ok((id, _))) = (
        crate::user_read::fd_path(file),
        crate::user_read::identity(file),
    ) else {
        return false;
    };
    let pin = pin.unwrap_or(&ReadPin::NotARepo);
    admit(pin, &at.display().to_string(), &at, id, bytes, written(&at)).is_ok()
}

/// Drop what was recorded for the object `file` names: an Edit of a file
/// that was not servable leaves no record.
pub(crate) fn forget_written(file: &std::fs::File) {
    if let Ok(at) = crate::user_read::fd_path(file) {
        WRITTEN
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .remove(&at);
    }
}

/// The recording step, separated so a test can inject an `fstat` failure.
/// A failure records nothing, drops an older record of the path (under the
/// fd-resolved key when that resolved), and is never silent: logged and
/// queued as a `session_note`.
fn record(
    path: &Path,
    resolved: std::io::Result<PathBuf>,
    id: std::io::Result<Identity>,
    bytes: &[u8],
) {
    use sha2::Digest as _;
    let mut written = WRITTEN.lock().unwrap_or_else(PoisonError::into_inner);
    match (resolved, id) {
        (Ok(at), Ok(id)) => {
            written.insert(at, (id, sha2::Sha256::digest(bytes).into()));
        }
        (at, id) => {
            let e = match (&at, id) {
                (Err(e), _) => std::io::Error::from(e.kind()),
                (_, Err(e)) => e,
                (Ok(_), Ok(_)) => unreachable!(),
            };
            let e = at
                .as_ref()
                .err()
                .and_then(std::io::Error::raw_os_error)
                .map_or(e, std::io::Error::from_raw_os_error);
            written.remove(at.as_deref().unwrap_or(path));
            let errno = e.raw_os_error().unwrap_or(0);
            log(&format!(
                "[read_file] identity_record_failed: {} errno {errno}",
                path.display()
            ));
            note(SessionNote {
                kind: "identity_record_failed",
                path: path.to_path_buf(),
                errno,
            });
        }
    }
}

/// What Edit/Write recorded for the resolved `path` this session, if anything.
pub(crate) fn written(path: &Path) -> Option<Written> {
    WRITTEN
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .get(path)
        .copied()
}

/// Drain the recording failures, for `session_note` events.
pub fn take_session_notes() -> Vec<SessionNote> {
    std::mem::take(&mut *NOTES.lock().unwrap_or_else(PoisonError::into_inner))
}

/// The session's pin. `created_now`: this process just created the session
/// (dir), so the pin is taken now from the cwd and persisted in `file` (0600,
/// create_new). Otherwise (a resume) it is only read back: a missing pin
/// refuses every branch-(i) read, never re-pins from the agent-touched repo.
/// Call it before any agent tool runs.
/// `seal` is an HMAC under a key the agent never sees (the session key): the
/// persisted pin is sealed with it, and a read-back pin must verify, so a pin
/// the same-uid agent forged or planted is refused (#710 r1).
/// An unavailable pin, transient cause included, is persisted as such on
/// purpose: re-pinning on resume would pin the repo the agent has since
/// touched, so the session stays fail-closed (chela#705).
pub fn pin_session(
    file: Option<&Path>,
    created_now: bool,
    seal: &dyn Fn(&[u8]) -> [u8; 32],
) -> ReadPin {
    // The #491 redactor, loaded as main loads it: the pin's paths come from git
    // (an agent can plant a `.git` pointer or `core.worktree` whose path holds a
    // secret value) and are persisted, so they are scanned first.
    let scan = chela_kernel::secrets::load_secrets(None)
        .ok()
        .map(|s| s.redactor);
    match std::env::current_dir() {
        Ok(root) => {
            let path = std::env::var_os("PATH").unwrap_or_default();
            pin_session_at(file, created_now, &root, &path, scan.as_ref(), seal)
        }
        Err(e) => surfaced(
            ReadPin::Unavailable(format!("cannot resolve the session root: {e}")),
            Path::new(""),
        ),
    }
}

/// An unavailable pin is never only a stderr line (chela#705): it is logged
/// (the fixed detail, never git's stderr) and queued as a
/// `session_note {read_pin_unavailable, <root>}`.
fn surfaced(pin: ReadPin, root: &Path) -> ReadPin {
    if let ReadPin::Unavailable(detail) = &pin {
        log(&format!("[read_file] pin: git_unavailable: {detail}"));
        note(SessionNote {
            kind: "read_pin_unavailable",
            path: root.to_path_buf(),
            errno: 0,
        });
    }
    pin
}

fn note(note: SessionNote) {
    #[cfg(test)]
    #[cfg(unix)]
    tests::NOTED.with(|n| n.borrow_mut().push(note.clone()));
    NOTES
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .push(note);
}

fn pin_session_at(
    file: Option<&Path>,
    created_now: bool,
    root: &Path,
    path_var: &OsStr,
    scan: Option<&chela_context::redactor::SecretRedactor>,
    seal: &dyn Fn(&[u8]) -> [u8; 32],
) -> ReadPin {
    surfaced(
        take_pin(file, created_now, root, path_var, scan, seal),
        root,
    )
}

fn take_pin(
    file: Option<&Path>,
    created_now: bool,
    root: &Path,
    path_var: &OsStr,
    scan: Option<&chela_context::redactor::SecretRedactor>,
    seal: &dyn Fn(&[u8]) -> [u8; 32],
) -> ReadPin {
    let mac = |body: &str| hex(&seal(body.as_bytes()));
    if let Some(file) = file {
        match std::fs::read_to_string(file) {
            // The session dir was created just now: a pin already in it was
            // planted between the mkdir and this call (#704 r8).
            Ok(_) if created_now => {
                return ReadPin::Unavailable("a read pin already existed in a new session".into())
            }
            // Read back on a resume, the pin must carry its seal, and the
            // pinned git must still be one this uid cannot rewrite, outside
            // the root, as when it was resolved.
            Ok(text) => {
                let body = text.rfind("mac=").and_then(|at| {
                    let (body, sealed) = (&text[..at], text[at + 4..].trim_end());
                    (body.ends_with('\n') && sealed == mac(body)).then_some(body)
                });
                return match body.map(ReadPin::from_text) {
                    None => ReadPin::Unavailable("the read pin's seal does not verify".into()),
                    Some(ReadPin::Repo { git, .. }) if !trusted_git(&git, root) => {
                        ReadPin::Unavailable("the read pin names an untrusted git".into())
                    }
                    Some(pin) => pin,
                };
            }
            Err(e) if e.kind() != std::io::ErrorKind::NotFound || !created_now => {
                return ReadPin::Unavailable(format!("cannot read the session's read pin: {e}"))
            }
            Err(_) => {}
        }
    }
    let pin = match resolve_git(path_var, root) {
        Ok(git) => pin_now(&git, root),
        Err(detail) => ReadPin::Unavailable(detail),
    };
    // Paths that hold a configured secret value are never persisted (or used);
    // with no scan at all (the secret config failed to load) nothing is pinned.
    let pin = match (&pin, scan) {
        (ReadPin::Repo { .. }, None) => {
            ReadPin::Unavailable("no secret scan for the pinned paths".to_string())
        }
        (ReadPin::Repo { .. }, Some(r))
            if !r.is_empty() && pin.to_text().is_some_and(|t| r.contains_secret(&t)) =>
        {
            ReadPin::Unavailable("a pinned path holds a configured secret value".to_string())
        }
        _ => pin,
    };
    let Some(file) = file else { return pin };
    // A pin that cannot be written as text is persisted as unavailable, so a
    // resume never finds the file missing and re-pins.
    let pin = match pin.to_text() {
        Some(_) => pin,
        None => ReadPin::Unavailable("a pinned path is not UTF-8 or has a newline".to_string()),
    };
    let persisted = pin
        .to_text()
        .ok_or_else(|| "unwritable pin".to_string())
        .and_then(|text| write_sealed_pin(file, &text, &mac(&text)));
    match persisted {
        Ok(()) => pin,
        Err(e) => ReadPin::Unavailable(format!("cannot persist the read pin: {e}")),
    }
}

/// Write the sealed pin to `file`, created exclusively with mode 0600.
#[cfg(unix)]
fn write_sealed_pin(file: &Path, text: &str, mac: &str) -> Result<(), String> {
    use std::os::unix::fs::OpenOptionsExt as _;
    std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(file)
        .and_then(|mut f| {
            let sealed = format!("{text}mac={mac}\n");
            f.write_all(sealed.as_bytes()).and_then(|()| f.sync_all())
        })
        .map_err(|e| e.to_string())
}

/// Not unix: there are no file modes to make the pin owner-only, and a weaker
/// file is not written, so the pin is unavailable (chela#1178, fail closed).
#[cfg(not(unix))]
fn write_sealed_pin(_file: &Path, _text: &str, _mac: &str) -> Result<(), String> {
    Err("owner-only pin files need unix file modes".to_string())
}

/// The first `git` on `path_var` that is an executable regular file, resolved
/// absolute; relative entries, anything under the session root, and a binary
/// this uid could rewrite (itself or any ancestor dir writable) are skipped.
/// None found: the detail says how many were skipped, and that as root every
/// path is writable (so the gate cannot pin as root; chela#705).
#[cfg(unix)]
fn resolve_git(path_var: &OsStr, root: &Path) -> Result<PathBuf, String> {
    let mut skipped = 0;
    for dir in std::env::split_paths(path_var).filter(|dir| dir.is_absolute()) {
        let Ok(git) = dir.join("git").canonicalize() else {
            continue;
        };
        if trusted_git(&git, root) {
            return Ok(git);
        }
        skipped += 1;
    }
    // SAFETY: geteuid(2) cannot fail and takes no arguments.
    let as_root = unsafe { libc::geteuid() } == 0;
    Err(format!(
        "no git binary on PATH outside the session root that this uid cannot rewrite \
         ({skipped} skipped{})",
        if as_root {
            "; running as root, every path is writable"
        } else {
            ""
        }
    ))
}

/// A canonical, executable regular file outside `root` that this uid cannot
/// rewrite (neither it nor any ancestor dir is writable).
#[cfg(unix)]
fn trusted_git(git: &Path, root: &Path) -> bool {
    use std::os::unix::fs::PermissionsExt as _;
    let Ok(root) = root.canonicalize() else {
        return false;
    };
    git.canonicalize().is_ok_and(|c| c == git)
        && !git.starts_with(&root)
        && std::fs::metadata(git).is_ok_and(|m| m.is_file() && m.permissions().mode() & 0o111 != 0)
        && !git.ancestors().any(writable)
}

/// Not unix: nothing can be shown unrewritable by this uid, so no git is trusted.
#[cfg(not(unix))]
fn trusted_git(_git: &Path, _root: &Path) -> bool {
    false
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

#[cfg(unix)]
fn writable(path: &Path) -> bool {
    use std::os::unix::ffi::OsStrExt as _;
    let Ok(path) = std::ffi::CString::new(path.as_os_str().as_bytes()) else {
        return true;
    };
    // SAFETY: a valid NUL-terminated path; access(2) only reads it.
    unsafe { libc::access(path.as_ptr(), libc::W_OK) == 0 }
}

/// What a git call returned; `Err` is the `git_unavailable` detail.
struct Run {
    code: i32,
    stdout: Vec<u8>,
    stderr: String,
}

impl Run {
    /// The fixed `<what> exit <code> (<class>)` detail. No byte of git's
    /// stderr is ever written anywhere (reason, `policy_block`, `read-pin`,
    /// kernel.log): an agent can make git echo any config value there, a
    /// secret included, and redaction kept losing to git's own framing
    /// (cuts, multi-line values, a 4096-byte buffer; #704 r4–r6). The class
    /// is chosen from a fixed list by matching known git message text.
    fn failed(&self, what: &str) -> String {
        format!("{what} exit {} ({})", self.code, class(&self.stderr))
    }

    fn text(&self, what: &str) -> Result<&str, String> {
        std::str::from_utf8(&self.stdout).map_err(|_| format!("{what}: non-UTF-8 output"))
    }
}

/// The gate's git: the pinned binary, hardened, with the pinned gitdir and work
/// tree, no replace refs and no transport. Building it spawns nothing, so every git process
/// the gate starts is one `run` bounds (none applies attributes).
pub(crate) fn pinned_git(git: &Path, gitdir: &Path, top: &Path) -> Command {
    // No transport at all (`hardened_git_unprobed` sets `protocol.allow=never`;
    // repo config can re-allow a protocol, so `run` also sets the env guards):
    // an agent-written promisor config would otherwise lazy-fetch a missing
    // object through a configured `uploadpack` command.
    let mut cmd = chela_context::hardened_git_unprobed(git, top);
    cmd.arg("--no-replace-objects")
        .arg(format!("--git-dir={}", gitdir.display()))
        .arg(format!("--work-tree={}", top.display()))
        .current_dir(top);
    cmd
}

fn not_admitted(requested: &str, why: &str) -> UserReadRefusal {
    UserReadRefusal {
        policy_id: "read_file.not_admitted".to_string(),
        reason: format!("`{requested}`: not committed-unchanged or session-written ({why})"),
    }
}

/// One kernel.log line (stderr when detached); a closed stderr must not panic.
fn log(line: &str) {
    let _logged = writeln!(std::io::stderr(), "{line}");
    #[cfg(test)]
    #[cfg(unix)]
    tests::LOGGED.with(|l| l.borrow_mut().push(line.to_string()));
}

/// What git's stderr says, as one of a fixed set of words; never its text.
/// Only git's own words count: the first line with every `'…'` span (where
/// git quotes a path or value, agent-chosen text) removed, so a planted value
/// cannot pick the class (chela#705).
fn class(stderr: &str) -> &'static str {
    let first = stderr.lines().next().unwrap_or("");
    let own: String = first.split('\'').step_by(2).collect();
    const CLASSES: [(&str, &str); 7] = [
        ("dubious ownership", "dubious ownership"),
        ("config value", "bad config"),
        ("bad config", "bad config"),
        ("hash mismatch", "corrupt object"),
        ("corrupt", "corrupt object"),
        ("Permission denied", "permission denied"),
        ("not a git repository", "not a repository"),
    ];
    CLASSES
        .iter()
        .find(|(needle, _)| own.contains(needle))
        .map_or(
            if stderr.is_empty() {
                "no message"
            } else {
                "other"
            },
            |(_, class)| class,
        )
}

/// A `git_unavailable` refusal; `detail` is fixed text, logged as given.
fn unavailable(detail: &str) -> UserReadRefusal {
    let reason = format!("git_unavailable: {detail}");
    log(&format!("[read_file] {reason}"));
    UserReadRefusal {
        policy_id: "read_file.git_unavailable".to_string(),
        reason,
    }
}

/// Kill the process group `process_group(0)` made the child lead.
#[cfg(unix)]
fn kill_group(child: &mut std::process::Child) {
    if let Ok(pid) = libc::pid_t::try_from(child.id()) {
        // SAFETY: kill(2) on a negative pid signals that process group only.
        if unsafe { libc::kill(-pid, libc::SIGKILL) } != 0 {
            // ESRCH: the group is already gone. Anything else is logged.
            let e = std::io::Error::last_os_error();
            if e.raw_os_error() != Some(libc::ESRCH) {
                log(&format!("[read_file] git group kill failed: {}", e.kind()));
            }
        }
    }
    let _reaped = child.wait();
}

/// Not unix: no git binary can be shown unrewritable by this uid, so none is trusted.
#[cfg(not(unix))]
fn resolve_git(_path_var: &OsStr, _root: &Path) -> Result<PathBuf, String> {
    Err("no trusted git: unix file permissions are needed to vouch for one".to_string())
}

/// Not unix: refuse before any spawn (no process-group kill can bound git here).
#[cfg(not(unix))]
fn run(_cmd: Command, _input: &[u8], _deadline: Instant) -> Result<Run, String> {
    Err("git is not run on this platform: no process group to bound it".to_string())
}

/// Run `cmd` with `input` on stdin, bounded by `deadline` end to end (exit AND
/// both pipes closed, so a grandchild holding a pipe cannot hang the read).
#[cfg(unix)]
fn run(mut cmd: Command, input: &[u8], deadline: Instant) -> Result<Run, String> {
    use std::os::unix::process::CommandExt as _;
    // The kernel's environment (provider keys included) never reaches git, and
    // nothing from it, the system or the user's global config (agent-writable)
    // can redirect git or let it run a transport. This drops an operator's
    // global `safe.directory` too: a repo owned by another uid then refuses as
    // `dubious ownership` (fail closed).
    let path = std::env::var_os("PATH").unwrap_or_default();
    cmd.env_clear()
        .env("PATH", path)
        .env("LC_ALL", "C")
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env("GIT_NO_REPLACE_OBJECTS", "1")
        .env("GIT_ALLOW_PROTOCOL", "")
        .env("GIT_NO_LAZY_FETCH", "1")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .process_group(0);
    let timeout = format!("timeout after {}s", GIT_TIMEOUT.as_secs());
    if Instant::now() >= deadline {
        return Err(format!(
            "the {}s budget was spent before this call",
            GIT_TIMEOUT.as_secs()
        ));
    }
    let mut child = cmd.spawn().map_err(|e| format!("spawn: {e}"))?;
    // chela#1062: tracked for the exit sweep; held until this function returns.
    let _group = chela_providers::process_group::track_std_child(&mut child)
        .map_err(|e| format!("spawn: {e}"))?;
    let over = std::sync::Arc::new(AtomicBool::new(false));
    let (tx, rx) = mpsc::channel::<(u8, std::io::Result<Vec<u8>>)>();
    let mut stdin = child.stdin.take();
    let feed = input.to_vec();
    let fed = tx.clone();
    std::thread::spawn(move || {
        let result = stdin.take().map_or(Ok(()), |mut s| s.write_all(&feed));
        // A git that stops reading has failed; its exit status says how.
        let result = result.or_else(|e| {
            if e.kind() == std::io::ErrorKind::BrokenPipe {
                Ok(())
            } else {
                Err(e)
            }
        });
        let _sent = fed.send((0, result.map(|()| Vec::new())));
    });
    for (tag, pipe) in [
        (
            1,
            child
                .stdout
                .take()
                .map(|p| Box::new(p) as Box<dyn Read + Send>),
        ),
        (
            2,
            child
                .stderr
                .take()
                .map(|p| Box::new(p) as Box<dyn Read + Send>),
        ),
    ] {
        let (tx, over) = (tx.clone(), over.clone());
        std::thread::spawn(move || {
            let mut buf = Vec::new();
            let result = pipe.map_or(Ok(0), |p| p.take(GIT_OUTPUT_CAP + 1).read_to_end(&mut buf));
            if buf.len() as u64 > GIT_OUTPUT_CAP {
                over.store(true, Ordering::SeqCst);
            }
            let _sent = tx.send((tag, result.map(|_| buf)));
        });
    }
    drop(tx);
    let status = loop {
        if over.load(Ordering::SeqCst) {
            kill_group(&mut child);
            return Err(OVER_CAP.to_string());
        }
        match child.try_wait() {
            Ok(Some(status)) => break status,
            Ok(None) if Instant::now() < deadline => std::thread::sleep(Duration::from_millis(5)),
            Ok(None) => {
                kill_group(&mut child);
                return Err(timeout);
            }
            Err(e) => {
                kill_group(&mut child);
                return Err(format!("wait: {e}"));
            }
        }
    };
    let (mut stdout, mut stderr) = (Vec::new(), Vec::new());
    for _ in 0..3 {
        // The child has exited: its pipes close at once unless a grandchild
        // holds them, so a short floor keeps a finished call from reading as
        // a timeout at the deadline's edge.
        let remaining = deadline
            .saturating_duration_since(Instant::now())
            .max(Duration::from_millis(200));
        match rx.recv_timeout(remaining) {
            Ok((1, Ok(bytes))) => stdout = bytes,
            Ok((2, Ok(bytes))) => stderr = bytes,
            Ok((_, Ok(_))) => {}
            Ok((tag, Err(e))) => {
                kill_group(&mut child);
                return Err(format!("{}: {e}", if tag == 0 { "write" } else { "read" }));
            }
            Err(mpsc::RecvTimeoutError::Timeout) => {
                kill_group(&mut child);
                return Err(timeout);
            }
            Err(mpsc::RecvTimeoutError::Disconnected) => {
                kill_group(&mut child);
                return Err("a pipe reader thread was lost".to_string());
            }
        }
    }
    if over.load(Ordering::SeqCst) {
        kill_group(&mut child);
        return Err(OVER_CAP.to_string());
    }
    let Some(code) = status.code() else {
        use std::os::unix::process::ExitStatusExt as _;
        return Err(status
            .signal()
            .map_or("signal (unknown)".to_string(), |n| format!("signal {n}")));
    };
    Ok(Run {
        code,
        stdout,
        stderr: String::from_utf8_lossy(&stderr).into_owned(),
    })
}

/// Take the pin from `root` with the resolved `git`, every call bounded.
fn pin_now(git: &Path, root: &Path) -> ReadPin {
    let deadline = Instant::now() + GIT_TIMEOUT;
    let mut cmd = chela_context::hardened_git_unprobed(git, root);
    cmd.current_dir(root).args([
        "rev-parse",
        "--is-inside-work-tree",
        "--show-toplevel",
        "--absolute-git-dir",
    ]);
    let probe = match run(cmd, b"", deadline) {
        Ok(probe) => probe,
        Err(e) => return ReadPin::Unavailable(format!("rev-parse: {e}")),
    };
    let text = match probe.text("rev-parse") {
        Ok(text) => text,
        Err(e) => return ReadPin::Unavailable(e),
    };
    // A `.git` in the root that git does not take as the repo (a broken HEAD,
    // say) is never "not a repo", nor a parent repo git climbed to (chela#705).
    let own_git = root.join(".git").symlink_metadata().is_ok();
    let lines: Vec<&str> = text.lines().collect();
    let (top, gitdir) = match (probe.code, lines.as_slice()) {
        (0, ["true", top, _])
            if own_git && root.canonicalize().ok().as_deref() != Some(Path::new(top)) =>
        {
            return ReadPin::Unavailable("git found a parent repo, not the root's .git".to_string())
        }
        (0, ["true", top, gitdir]) => (PathBuf::from(top), PathBuf::from(gitdir)),
        // Only git's own answer (LC_ALL=C); `not a git repository: <gitdir>`
        // is a broken repo, not "outside a repo".
        (128, _)
            if probe
                .stderr
                .starts_with("fatal: not a git repository (or any") =>
        {
            if own_git {
                return ReadPin::Unavailable("the root's .git is not a readable repo".to_string());
            }
            return ReadPin::NotARepo;
        }
        _ => return ReadPin::Unavailable(probe.failed("rev-parse")),
    };
    let mut cmd = pinned_git(git, &gitdir, &top);
    cmd.args(["rev-parse", "--verify", "--quiet", "HEAD^{commit}"]);
    match run(cmd, b"", deadline) {
        Ok(head) if head.code == 0 => match head.text("rev-parse HEAD").map(str::trim_end) {
            Ok(oid) if is_oid(oid) => ReadPin::Repo {
                git: git.to_path_buf(),
                gitdir,
                top,
                head: oid.to_string(),
            },
            Ok(_) => ReadPin::Unavailable("rev-parse HEAD: unparseable oid".to_string()),
            Err(e) => ReadPin::Unavailable(e),
        },
        // `--quiet` exits 1 for an unborn branch AND for a broken HEAD: only a
        // symbolic HEAD whose branch does not exist yet is unborn.
        Ok(head) if head.code == 1 => unborn_or_broken(git, &gitdir, &top, deadline),
        Ok(head) => ReadPin::Unavailable(head.failed("rev-parse HEAD")),
        Err(e) => ReadPin::Unavailable(format!("rev-parse HEAD: {e}")),
    }
}

fn unborn_or_broken(git: &Path, gitdir: &Path, top: &Path, deadline: Instant) -> ReadPin {
    let ask = |args: &[&str]| {
        let mut cmd = pinned_git(git, gitdir, top);
        cmd.args(args);
        run(cmd, b"", deadline).map_err(|e| format!("{}: {e}", args[0]))
    };
    let branch = match ask(&["symbolic-ref", "-q", "HEAD"]) {
        Ok(r) if r.code == 0 => r.text("symbolic-ref").map(|t| t.trim_end().to_string()),
        // `-q` exits 1 for a detached HEAD: one naming a missing commit.
        Ok(r) if r.code == 1 => Err("HEAD is detached at a missing commit".to_string()),
        Ok(r) => Err(r.failed("symbolic-ref HEAD")),
        Err(e) => Err(e),
    };
    let exists = branch
        .clone()
        .and_then(|b| ask(&["show-ref", "--verify", "-q", &b]));
    match (branch, exists) {
        (Ok(_), Ok(r)) if r.code == 1 => ReadPin::UnbornHead,
        // The branch name is agent-chosen text: never put it in the detail.
        (Ok(_), Ok(_)) => ReadPin::Unavailable("HEAD does not name a readable commit".to_string()),
        (Err(e), _) | (_, Err(e)) => ReadPin::Unavailable(e),
    }
}

/// The identity of `path` as `fstat` of an fd on it would report it.
#[cfg(test)]
#[cfg(unix)]
pub(crate) fn path_identity(path: &Path) -> std::io::Result<Identity> {
    use std::os::unix::fs::MetadataExt as _;
    let m = std::fs::metadata(path)?;
    let ctime = i128::from(m.ctime()) * 1_000_000_000 + i128::from(m.ctime_nsec());
    Ok((
        m.dev(),
        m.ino(),
        ctime,
        i64::try_from(m.size()).unwrap_or(i64::MAX),
    ))
}

fn is_oid(text: &str) -> bool {
    matches!(text.len(), 40 | 64) && text.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

/// The `(mode, hex oid)` of `name` in a raw tree body (`raw` bytes per oid).
fn tree_entry(body: &[u8], name: &str, raw: usize) -> Result<Option<(String, String)>, String> {
    let mut rest = body;
    while !rest.is_empty() {
        let space = rest.iter().position(|&b| b == b' ');
        let nul = rest.iter().position(|&b| b == 0);
        let (Some(space), Some(nul)) = (space, nul) else {
            return Err("unparseable tree".to_string());
        };
        let Some(oid) = rest.get(nul + 1..nul + 1 + raw).filter(|_| space < nul) else {
            return Err("unparseable tree".to_string());
        };
        if &rest[space + 1..nul] == name.as_bytes() {
            let mode = String::from_utf8_lossy(&rest[..space]).into_owned();
            return Ok(Some((
                mode,
                oid.iter().map(|b| format!("{b:02x}")).collect(),
            )));
        }
        rest = &rest[nul + 1 + raw..];
    }
    Ok(None)
}

/// How the gate reaches the session pin and the session's Edit/Write records.
pub(crate) struct Gate<'a> {
    /// The repo state branch (i) admits against.
    pub pin: &'a ReadPin,
    /// What Edit/Write recorded for a resolved path this session.
    pub written: &'a dyn Fn(&Path) -> Option<Written>,
}

/// Run `f` with the session's gate: the pin taken at session start, or an
/// unavailable one saying why there is none. The one place the gate is built, so
/// `read_file` and prompt attachments (chela#73 r2) cannot drift apart.
pub(crate) fn with_session_gate<R>(f: impl FnOnce(&Gate<'_>) -> R) -> R {
    // chela#705: name the cause. The pin is taken only when the session is
    // created with a human approval channel (`--approval-channel`).
    let unpinned = ReadPin::Unavailable(
        "no read pin was taken at session creation: read_file needs --approval-channel, \
         where a human answers"
            .into(),
    );
    f(&Gate {
        pin: installed_read_pin().unwrap_or(&unpinned),
        written: &written,
    })
}

/// Admit the opened file or say why not. `resolved` is the fd's resolved
/// path; `bytes` were read from that fd; `written` is what Edit/Write
/// recorded for that path this session, if any: branch (ii) admits only when
/// both the identity and the SHA-256 of the bytes read match it.
pub(crate) fn admit(
    pin: &ReadPin,
    requested: &str,
    resolved: &Path,
    opened: Identity,
    bytes: &[u8],
    written: Option<Written>,
) -> Result<(), UserReadRefusal> {
    use sha2::Digest as _;
    if written.is_some_and(|(id, sum)| {
        id == opened && <[u8; 32]>::from(sha2::Sha256::digest(bytes)) == sum
    }) {
        return Ok(());
    }
    let (git, gitdir, top, head) = match pin {
        ReadPin::Repo {
            git,
            gitdir,
            top,
            head,
        } => (git, gitdir, top, head),
        ReadPin::NotARepo => return Err(not_admitted(requested, "not_a_repo_at_start")),
        ReadPin::UnbornHead => return Err(not_admitted(requested, "unborn_head_at_start")),
        ReadPin::Unavailable(detail) => return Err(unavailable(detail)),
    };
    let deadline = Instant::now() + GIT_TIMEOUT;
    let call = |args: &[&str], input: &[u8]| {
        let mut cmd = pinned_git(git, gitdir, top);
        cmd.args(args);
        // The detail names the git call that failed (chela#705).
        run(cmd, input, deadline).map_err(|e| unavailable(&format!("{}: {e}", args[0])))
    };
    let fail = |out: &Run, what: &str| unavailable(&out.failed(what));
    // `--literally`: the object's id is recomputed, never fsck-judged, so a
    // legacy commit (no committer, say) still hashes (r8).
    let hash = |kind: &str, body: &[u8]| -> Result<String, UserReadRefusal> {
        let out = call(
            &[
                "hash-object",
                "-t",
                kind,
                "--no-filters",
                "--literally",
                "--stdin",
            ],
            body,
        )?;
        if out.code != 0 {
            return Err(fail(&out, "hash-object"));
        }
        match out.text("hash-object").map(str::trim_end) {
            Ok(oid) if is_oid(oid) => Ok(oid.to_string()),
            Ok(_) => Err(unavailable("hash-object: unparseable oid")),
            Err(e) => Err(unavailable(&e)),
        }
    };
    // git does not verify an object it reads, and the agent can write the
    // object store: each object is accepted only if it hashes to its oid.
    let object = |kind: &str, oid: &str| -> Result<Vec<u8>, UserReadRefusal> {
        let out = call(&["cat-file", kind, oid], b"")?;
        if out.code != 0 {
            return Err(fail(&out, "cat-file"));
        }
        if hash(kind, &out.stdout)? != oid {
            // Tamper evidence: logged as well as refused (oids are hex).
            log(&format!("[read_file] git_object_mismatch: {kind} {oid}"));
            return Err(UserReadRefusal {
                policy_id: "read_file.git_object_mismatch".to_string(),
                reason: format!("`{requested}`: the {kind} object {oid} does not hash to its id"),
            });
        }
        Ok(out.stdout)
    };
    let Ok(rel) = resolved.strip_prefix(top) else {
        return Err(not_admitted(requested, "outside the pinned work tree"));
    };
    let Some(rel) = rel.to_str() else {
        return Err(not_admitted(requested, "not a UTF-8 path"));
    };
    let commit = object("commit", head)?;
    let mut oid = commit
        .strip_prefix(b"tree ")
        .and_then(|rest| rest.get(..head.len()))
        .and_then(|hex| std::str::from_utf8(hex).ok())
        .filter(|hex| is_oid(hex))
        .ok_or_else(|| unavailable("cat-file commit: unparseable"))?
        .to_string();
    let parts: Vec<&str> = rel.split('/').collect();
    // The pinned commit's own `.gitignore` blobs on the path, verified like
    // every other object: the work tree's rules are the agent's to delete.
    let mut rules = Vec::new();
    for (i, part) in parts.iter().enumerate() {
        let tree = object("tree", &oid)?;
        let entry =
            |name: &str| tree_entry(&tree, name, head.len() / 2).map_err(|e| unavailable(&e));
        if let Some((mode, blob)) = entry(".gitignore")? {
            if !matches!(mode.as_str(), "100644" | "100755") {
                return Err(unavailable("a committed .gitignore is not a regular file"));
            }
            rules.push((parts[..i].join("/"), object("blob", &blob)?));
        }
        let Some((mode, next)) = entry(part)? else {
            return Err(not_admitted(requested, "not committed at session start"));
        };
        let expected = if i + 1 == parts.len() {
            matches!(mode.as_str(), "100644" | "100755")
        } else {
            mode == "40000"
        };
        if !expected {
            return Err(not_admitted(requested, "not a committed regular file"));
        }
        oid = next;
    }
    if hash("blob", bytes)? != oid {
        return Err(not_admitted(
            requested,
            "its bytes differ from the commit at session start, compared as is (no filter applied)",
        ));
    }
    // Refused if EITHER the work tree's rules or the pinned commit's rules
    // ignore it. Inverted polarity: 0 = ignored, 1 = not ignored only with no
    // warning (an unreadable rules file also exits 1), else an error. The
    // pinned rules get their own scratch tree only when there are any.
    let scratch = if rules.is_empty() {
        None
    } else {
        Some(Scratch::with_rules(&rules, rel, top).map_err(|e| unavailable(&e))?)
    };
    let works = std::iter::once(top.as_path()).chain(scratch.as_ref().map(|s| s.0.as_path()));
    // `./`: a path starting with `:` is never read as pathspec magic; and a
    // case-folded match counts as ignored, whatever the repo config says (r12).
    let dotted = format!("./{rel}");
    for work in works {
        let mut cmd = pinned_git(git, gitdir, work);
        cmd.args([
            "-c",
            "core.ignorecase=true",
            "check-ignore",
            "--no-index",
            "-q",
            "--",
            &dotted,
        ]);
        // The detail names the call, as every other git call's does (chela#705 R1).
        let out =
            run(cmd, b"", deadline).map_err(|e| unavailable(&format!("check-ignore: {e}")))?;
        match (out.code, out.stderr.is_empty()) {
            (1, true) => {}
            (0, _) => return Err(not_admitted(requested, "ignored")),
            _ => return Err(fail(&out, "check-ignore")),
        }
    }
    Ok(())
}

/// A private work tree holding only the pinned `.gitignore` blobs on a path
/// and an empty stand-in for the file, removed on drop.
struct Scratch(PathBuf);

impl Scratch {
    /// Under the temp dir, never inside the work tree `top` (the agent's to
    /// write), with an unguessable name, created fresh (0700, not reused).
    fn with_rules(rules: &[(String, Vec<u8>)], rel: &str, top: &Path) -> Result<Scratch, String> {
        use std::hash::{BuildHasher as _, Hasher as _};
        let tmp = std::env::temp_dir();
        if tmp
            .canonicalize()
            .unwrap_or_else(|_| tmp.clone())
            .starts_with(top)
        {
            return Err("ignore scratch: the temp dir is inside the work tree".to_string());
        }
        static SEQ: AtomicUsize = AtomicUsize::new(0);
        let n = SEQ.fetch_add(1, Ordering::Relaxed);
        let salt = std::collections::hash_map::RandomState::new()
            .build_hasher()
            .finish();
        let root = tmp.join(format!(
            "chela-ignore-{}-{n}-{salt:016x}",
            std::process::id()
        ));
        Self::fill(root, rules, rel).map_err(|e| format!("ignore scratch: {}", e.kind()))
    }

    fn fill(root: PathBuf, rules: &[(String, Vec<u8>)], rel: &str) -> std::io::Result<Scratch> {
        #[cfg_attr(not(unix), allow(unused_mut))]
        let mut dir = std::fs::DirBuilder::new();
        #[cfg(unix)]
        std::os::unix::fs::DirBuilderExt::mode(&mut dir, 0o700);
        dir.create(&root)?;
        let scratch = Scratch(root);
        for (dir, body) in rules {
            std::fs::create_dir_all(scratch.0.join(dir))?;
            std::fs::write(scratch.0.join(dir).join(".gitignore"), body)?;
        }
        let file = scratch.0.join(rel);
        std::fs::create_dir_all(file.parent().unwrap_or(&scratch.0))?;
        if !file.exists() {
            std::fs::write(&file, b"")?;
        }
        Ok(scratch)
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        if let Err(e) = std::fs::remove_dir_all(&self.0) {
            log(&format!(
                "[read_file] ignore scratch not removed: {}",
                e.kind()
            ));
        }
    }
}

/// chela#1178: the off-unix stubs fail closed. Compile-checked on the
/// windows-gnu target; it runs once a windows CI target exists.
#[cfg(test)]
#[cfg(not(unix))]
mod non_unix_tests {
    use super::*;

    #[test]
    fn the_stubs_refuse() {
        assert!(resolve_git(OsStr::new(""), Path::new(".")).is_err());
        assert!(!trusted_git(Path::new("git"), Path::new(".")));
        assert!(write_sealed_pin(Path::new("pin"), "t", "m").is_err());
        let cmd = Command::new("git");
        assert!(run(cmd, b"", Instant::now()).is_err());
    }

    #[test]
    fn a_write_records_nothing_and_raises_no_note() {
        let path = std::env::temp_dir().join(format!("chela-nonunix-w-{}", std::process::id()));
        let f = std::fs::File::create(&path).expect("create a temp file");
        record_written(&f, &path, b"x");
        assert!(!servable(None, &f, b"x"));
        assert!(WRITTEN
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .is_empty());
        assert!(NOTES
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .is_empty());
        drop(f);
        let _ = std::fs::remove_file(&path);
    }
}

#[cfg(test)]
#[cfg(unix)]
mod tests {
    thread_local! {
        /// The kernel.log lines this test thread wrote (see `super::log`).
        pub(super) static LOGGED: std::cell::RefCell<Vec<String>> = const { std::cell::RefCell::new(Vec::new()) };
        /// The session notes this test thread queued (see `super::note`).
        pub(super) static NOTED: std::cell::RefCell<Vec<super::SessionNote>> = const { std::cell::RefCell::new(Vec::new()) };
    }
    fn logged() -> Vec<String> {
        LOGGED.with(|l| l.borrow().clone())
    }
    fn secrets(values: &[&str]) -> chela_context::redactor::SecretRedactor {
        let map = values
            .iter()
            .enumerate()
            .map(|(i, v)| (format!("K{i}"), (*v).to_string()))
            .collect();
        chela_context::redactor::SecretRedactor::new(&map)
    }
    fn no_secrets() -> chela_context::redactor::SecretRedactor {
        secrets(&[])
    }
    /// The test session key's seal (the kernel's is an HMAC under K).
    fn seal(message: &[u8]) -> [u8; 32] {
        use sha2::Digest as _;
        sha2::Sha256::digest([b"test-key\0".as_slice(), message].concat()).into()
    }

    use super::{
        admit, path_identity, pin_now, pin_session_at, resolve_git, Identity, ReadPin, Written,
    };
    use chela_kernel::UserReadRefusal;
    use std::path::{Path, PathBuf};
    use std::process::Command;

    /// A private scratch dir, removed on drop; a committed repo when `git` is set.
    struct Dir(PathBuf);
    impl Drop for Dir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }
    fn dir(label: &str, git: bool) -> Dir {
        let d = std::env::temp_dir().join(format!(
            "chela-651-gate-{label}-{}-{:?}",
            std::process::id(),
            std::thread::current().id()
        ));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).expect("dir");
        let d = Dir(d.canonicalize().expect("canonical"));
        if git {
            sh(
                &d.0,
                "git init -q . && mkdir sub && printf 'readme\\n' > README.md \
                 && printf 'b\\n' > b.txt && printf 'in\\n' > sub/in.txt && printf 'log\\n' > build.log \
                 && ln -s README.md link && git add README.md b.txt sub/in.txt build.log link \
                 && git commit -qm init \
                 && printf '*.log\\n' > .gitignore && printf 'new\\n' > untracked.txt \
                 && printf 'KEY=hunter2\\n' > .env",
            );
        }
        d
    }
    fn sh(cwd: &Path, script: &str) {
        let script =
            format!("git() {{ command git -c user.name=t -c user.email=t@t \"$@\"; }}; {script}");
        let out = Command::new("sh")
            .arg("-c")
            .arg(&script)
            .current_dir(cwd)
            .output()
            .expect("sh");
        let err = String::from_utf8_lossy(&out.stderr);
        assert!(out.status.success(), "{script}: {err}");
    }
    fn real_git() -> PathBuf {
        let path = std::env::var_os("PATH").expect("PATH");
        resolve_git(&path, &std::env::temp_dir()).expect("git on PATH")
    }
    fn pin(root: &Path) -> ReadPin {
        pin_now(&real_git(), root)
    }

    /// `admit`, retried while the spawn fails with ETXTBSY: another test
    /// thread's fork can briefly hold a just-written fake git open (#971).
    /// Any other result, refusal or not, is returned as is. A spawn still busy
    /// after every retry panics: returned, it would count as `UNAVAILABLE` and
    /// pass those assertions without the fake ever running.
    fn admit_settled(
        pin: &ReadPin,
        rel: &str,
        path: &Path,
        opened: Identity,
        bytes: &[u8],
        written: Option<Written>,
    ) -> Result<(), UserReadRefusal> {
        let busy = format!(
            "spawn: {}",
            std::io::Error::from_raw_os_error(libc::ETXTBSY)
        );
        let mut tries = 0;
        loop {
            match admit(pin, rel, path, opened, bytes, written) {
                Err(r) if r.reason.ends_with(&busy) => {
                    assert!(tries < 20, "ETXTBSY persisted after 20 retries: {r:?}");
                    tries += 1;
                    std::thread::sleep(std::time::Duration::from_millis(50));
                }
                other => return other,
            }
        }
    }

    /// The gate's verdict on `rel` under `root`, as `read_user_file` calls it.
    fn verdict(pin: &ReadPin, root: &Path, rel: &str, written: Option<Written>) -> String {
        let path = root.join(rel);
        let bytes = std::fs::read(&path).expect("read");
        let opened = path_identity(&path).expect("stat");
        match admit_settled(pin, rel, &path, opened, &bytes, written) {
            Ok(()) => "ok".to_string(),
            Err(UserReadRefusal { policy_id, .. }) => policy_id,
        }
    }

    const NO: &str = "read_file.not_admitted";
    const UNAVAILABLE: &str = "read_file.git_unavailable";

    /// Invariant (N2 = B, branch i, pinned): only a file committed in the
    /// session-start commit, byte-identical, not ignored, is admitted without a
    /// session record. Mutants: drop the blob compare (i-a, i-b go green),
    /// read check-ignore exit 0 as "not ignored" (i-c goes green), accept any
    /// entry mode on the last component ("symlink entry" goes green).
    #[test]
    fn only_a_file_committed_unchanged_at_session_start_is_admitted() {
        let d = dir("committed", true);
        let r = &d.0;
        let p = pin(r);
        assert!(matches!(p, ReadPin::Repo { .. }), "{p:?}");
        assert_eq!(verdict(&p, r, "README.md", None), "ok");
        assert_eq!(verdict(&p, r, "sub/in.txt", None), "ok", "nested");
        assert_eq!(verdict(&p, r, "untracked.txt", None), NO, "untracked");
        // (i-a) a committed pathname swapped via mv for an untracked file.
        sh(r, "cp untracked.txt x && mv x README.md");
        assert_eq!(verdict(&p, r, "README.md", None), NO, "i-a");
        // (i-b) a committed file modified by a shell command ...
        sh(r, "printf 'more\\n' >> b.txt");
        assert_eq!(verdict(&p, r, "b.txt", None), NO, "i-b");
        // ... unless Edit/Write then wrote it (branch ii).
        let rewritten = rec(&r.join("b.txt"));
        assert_eq!(verdict(&p, r, "b.txt", rewritten), "ok", "i-b + ii");
        // (i-c) committed but matching an ignore pattern.
        assert_eq!(verdict(&p, r, "build.log", None), NO, "i-c");
        // A file where the commit holds a directory, with a committed file's bytes.
        sh(r, "rm -r sub && printf 'in\\n' > sub");
        assert_eq!(verdict(&p, r, "sub", None), NO, "dir entry");
        // A committed symlink replaced by a file holding its target's bytes:
        // the blob matches, the entry is not a regular file.
        sh(r, "rm link && printf 'README.md' > link");
        assert_eq!(verdict(&p, r, "link", None), NO, "symlink entry");
    }

    /// Invariant (r8): ignore rules are the pinned commit's as well as the work
    /// tree's, and an unreadable rules file is no evidence. Deleting or
    /// negating a committed rule (at the top or nested) admits nothing, and a
    /// rules file git warns it cannot read refuses as unavailable. Mutants:
    /// drop the pinned-rules check (the rm / negate rows go green), accept
    /// exit 1 with a warning (the chmod row goes green).
    #[test]
    fn agent_edited_or_unreadable_ignore_rules_admit_nothing() {
        let d = dir("ignore", true);
        let r = &d.0;
        sh(
            r,
            "printf 'nested\\n' > sub/secret.txt && printf 'secret.txt\\n' > sub/.gitignore \
             && git add -f .gitignore sub/.gitignore sub/secret.txt && git commit -qm rules",
        );
        let p = pin(r);
        assert_eq!(verdict(&p, r, "README.md", None), "ok", "control");
        assert_eq!(verdict(&p, r, "build.log", None), NO, "top rule");
        assert_eq!(verdict(&p, r, "sub/secret.txt", None), NO, "nested rule");
        sh(r, "rm .gitignore sub/.gitignore");
        assert_eq!(verdict(&p, r, "build.log", None), NO, "top rule removed");
        assert_eq!(
            verdict(&p, r, "sub/secret.txt", None),
            NO,
            "nested rule removed"
        );
        sh(
            r,
            "printf '!build.log\\n' > .gitignore && printf '!secret.txt\\n' > sub/.gitignore",
        );
        assert_eq!(verdict(&p, r, "build.log", None), NO, "top rule negated");
        assert_eq!(
            verdict(&p, r, "sub/secret.txt", None),
            NO,
            "nested rule negated"
        );
        sh(r, "chmod 000 .gitignore");
        assert_eq!(
            verdict(&p, r, "README.md", None),
            UNAVAILABLE,
            "unreadable rules"
        );
        sh(r, "chmod 600 .gitignore");
    }

    /// Invariant (the r1 bypass): nothing the agent does to git after the pin
    /// admits a file — staging, committing, or creating a repo. Mutant: take
    /// the commit from the current `HEAD` instead of the pin (the add+commit
    /// rows go green).
    #[test]
    fn agent_git_writes_after_the_pin_admit_nothing() {
        let d = dir("bypass", true);
        let r = &d.0;
        let p = pin(r);
        sh(r, "cp .env notes.txt && git add notes.txt");
        assert_eq!(verdict(&p, r, "notes.txt", None), NO, "git add");
        sh(r, "git commit -qm leak");
        assert_eq!(verdict(&p, r, "notes.txt", None), NO, "git commit");
        assert_eq!(
            verdict(&pin(r), r, "notes.txt", None),
            "ok",
            "control: a fresh pin would admit"
        );
        let bare = dir("init", false);
        let p = pin(&bare.0);
        assert_eq!(p, ReadPin::NotARepo);
        std::fs::write(bare.0.join("notes.txt"), "KEY=hunter2\n").expect("write");
        sh(
            &bare.0,
            "git init -q . && git add notes.txt && git commit -qm leak",
        );
        assert_eq!(verdict(&p, &bare.0, "notes.txt", None), NO, "git init");
    }

    /// Invariant (condition 1): an object read from the agent-writable store is
    /// accepted only if it hashes to its oid. A store serving a forged tree
    /// under the pinned tree's oid (as a doctored pack can: git checks loose
    /// objects on read, not packed ones) listing a secret is refused; a forged
    /// loose object is refused too. Mutant: skip the re-hash in `admit`'s
    /// `object` (the forged tree admits the secret's copy).
    #[test]
    fn a_forged_object_at_a_pinned_oid_is_refused() {
        use std::os::unix::fs::PermissionsExt as _;
        let d = dir("forged", true);
        let r = &d.0;
        let real = real_git();
        let p = pin(r);
        let ReadPin::Repo {
            gitdir, top, head, ..
        } = &p
        else {
            panic!("no pin");
        };
        let git = |args: &str| {
            let out = Command::new("sh")
                .arg("-c")
                .arg(format!("git {args}"))
                .current_dir(r)
                .output()
                .expect("git");
            String::from_utf8(out.stdout)
                .expect("utf-8")
                .trim()
                .to_string()
        };
        let pinned_tree = git("rev-parse HEAD^{tree}");
        sh(r, "cp .env notes.txt && git add notes.txt");
        let forged_tree = git("write-tree");
        let tools = dir("forged-tools", false);
        let body = tools.0.join("forged-tree");
        sh(
            r,
            &format!("git cat-file tree {forged_tree} > '{}'", body.display()),
        );
        let serving = tools.0.join("git-serving");
        std::fs::write(
            &serving,
            format!(
                "#!/bin/sh\ncase \"$*\" in *\"cat-file tree {pinned_tree}\"*) exec cat '{}';; esac\nexec {} \"$@\"\n",
                body.display(),
                real.display()
            ),
        )
        .expect("wrapper");
        std::fs::set_permissions(&serving, std::fs::Permissions::from_mode(0o755)).expect("chmod");
        let doctored = ReadPin::Repo {
            git: serving,
            gitdir: gitdir.clone(),
            top: top.clone(),
            head: head.clone(),
        };
        assert_eq!(
            verdict(&doctored, r, "notes.txt", None),
            "read_file.git_object_mismatch"
        );
        let loose = |oid: &str| r.join(format!(".git/objects/{}/{}", &oid[..2], &oid[2..]));
        std::fs::set_permissions(loose(&pinned_tree), std::fs::Permissions::from_mode(0o644))
            .expect("chmod");
        std::fs::copy(loose(&forged_tree), loose(&pinned_tree)).expect("forge");
        assert_ne!(
            verdict(&p, r, "notes.txt", None),
            "ok",
            "a forged loose object"
        );
    }

    /// Invariant (condition 2): the pin is taken once, when the session is
    /// created, and a resumed session reads it back; a corrupt pin refuses. A
    /// pin already present in a NEW session was planted, and a read-back pin
    /// whose git this uid could rewrite (or under the root) is refused (3b).
    /// The persisted pin is sealed with the session key, so a forged `gitdir`,
    /// `top` or `head` (unsealed, or sealed with another key) never verifies
    /// (#710 r1). Mutants: re-pin when the file exists (the resumed read
    /// admits); trust a pin found at creation; skip the read-back git check;
    /// skip the seal check.
    #[test]
    fn a_resumed_session_reads_its_creation_pin_back() {
        let d = dir("resume", true);
        let r = &d.0;
        let state = dir("resume-state", false);
        let file = state.0.join(super::READ_PIN_FILE);
        let path = std::env::var_os("PATH").expect("PATH");
        let created = pin_session_at(Some(&file), true, r, &path, Some(&no_secrets()), &seal);
        assert!(matches!(created, ReadPin::Repo { .. }), "{created:?}");
        sh(
            r,
            "cp .env notes.txt && git add notes.txt && git commit -qm leak",
        );
        let resumed = pin_session_at(Some(&file), false, r, &path, Some(&no_secrets()), &seal);
        assert_eq!(resumed, created, "resume reuses the creation pin");
        assert_eq!(verdict(&resumed, r, "notes.txt", None), NO);
        let planted = pin_session_at(Some(&file), true, r, &path, Some(&no_secrets()), &seal);
        assert!(
            matches!(&planted, ReadPin::Unavailable(d) if d.contains("already existed")),
            "{planted:?}"
        );
        let ReadPin::Repo {
            gitdir, top, head, ..
        } = created.clone()
        else {
            unreachable!()
        };
        // A forged field, unsealed or sealed with another key, never verifies.
        let other = |m: &[u8]| {
            let mut mac = seal(m);
            mac[0] ^= 1;
            mac
        };
        let sealed = |pin: &ReadPin, key: &dyn Fn(&[u8]) -> [u8; 32]| {
            let text = pin.to_text().expect("text");
            format!("{text}mac={}\n", super::hex(&key(text.as_bytes())))
        };
        let forge = |field: &str| {
            let mut pin = (gitdir.clone(), top.clone(), head.clone());
            match field {
                "gitdir" => pin.0 = state.0.join(".git"),
                "top" => pin.1 = state.0.clone(),
                _ => pin.2 = "0".repeat(head.len()),
            }
            ReadPin::Repo {
                git: real_git(),
                gitdir: pin.0,
                top: pin.1,
                head: pin.2,
            }
        };
        for field in ["gitdir", "top", "head"] {
            let forged = forge(field);
            for text in [forged.to_text().expect("text"), sealed(&forged, &other)] {
                std::fs::write(&file, text).expect("forge");
                let back = pin_session_at(Some(&file), false, r, &path, Some(&no_secrets()), &seal);
                assert!(
                    matches!(&back, ReadPin::Unavailable(d) if d.contains("seal")),
                    "{field}: {back:?}"
                );
            }
        }
        // Sealed with the session's own key, an untrusted git is still refused.
        let fake = state.0.join("git");
        // `/bin/true` on Linux, `/usr/bin/true` on macOS (chela#1008).
        let truth = ["/bin/true", "/usr/bin/true"]
            .into_iter()
            .find(|p| Path::new(p).exists())
            .expect("a `true` binary");
        std::fs::copy(truth, &fake).expect("fake git");
        for git in [fake, r.join("git")] {
            let forged = ReadPin::Repo {
                git,
                gitdir: gitdir.clone(),
                top: top.clone(),
                head: head.clone(),
            };
            std::fs::write(&file, sealed(&forged, &seal)).expect("forge");
            let back = pin_session_at(Some(&file), false, r, &path, Some(&no_secrets()), &seal);
            assert!(
                matches!(&back, ReadPin::Unavailable(d) if d.contains("untrusted git")),
                "{back:?}"
            );
        }
        std::fs::write(&file, "chela-read-pin 1\nhead=zz\n").expect("corrupt");
        let corrupt = pin_session_at(Some(&file), false, r, &path, Some(&no_secrets()), &seal);
        assert!(matches!(corrupt, ReadPin::Unavailable(_)), "{corrupt:?}");
        assert_eq!(verdict(&corrupt, r, "README.md", None), UNAVAILABLE);
    }

    /// Invariant: a resume never re-pins. With no pin file and `created_now`
    /// false the pin is unavailable and nothing is written. Mutant: ignore
    /// `created_now` (the resume pins the agent's commit).
    #[test]
    fn a_resume_without_its_pin_refuses_instead_of_re_pinning() {
        let d = dir("nopin", true);
        let r = &d.0;
        sh(
            r,
            "cp .env notes.txt && git add notes.txt && git commit -qm leak",
        );
        let state = dir("nopin-state", false);
        let file = state.0.join(super::READ_PIN_FILE);
        let path = std::env::var_os("PATH").expect("PATH");
        let resumed = pin_session_at(Some(&file), false, r, &path, Some(&no_secrets()), &seal);
        assert!(matches!(resumed, ReadPin::Unavailable(_)), "{resumed:?}");
        assert!(!file.exists(), "a resume writes no pin");
        assert_eq!(verdict(&resumed, r, "notes.txt", None), UNAVAILABLE);
    }

    /// Invariant: only a symbolic HEAD whose branch does not exist yet is
    /// "unborn"; a HEAD naming a missing commit is unavailable. Mutant: read
    /// `rev-parse --verify --quiet` exit 1 as unborn.
    #[test]
    fn an_unborn_head_is_not_a_broken_head() {
        let fresh = dir("unborn", false);
        sh(&fresh.0, "git init -q .");
        assert_eq!(pin(&fresh.0), ReadPin::UnbornHead);
        let broken = dir("brokenhead", true);
        sh(
            &broken.0,
            "git update-ref -d HEAD && mkdir -p .git/refs/heads && b=$(git symbolic-ref HEAD) \
            && printf '%040d\\n' 1 > .git/$b",
        );
        assert!(
            matches!(pin(&broken.0), ReadPin::Unavailable(_)),
            "{:?}",
            pin(&broken.0)
        );
    }

    /// Invariant: the gate's git never runs a transport, so an agent-written
    /// promisor config cannot run its `uploadpack` command when a pinned object
    /// is missing; the read is refused. Mutant: drop the transport guard.
    #[test]
    fn a_missing_object_never_lazy_fetches_through_agent_config() {
        let d = dir("promisor", true);
        let r = &d.0;
        let p = pin(r);
        let marker = r.join("uploadpack-ran");
        sh(r, &format!(
            "t=$(git rev-parse HEAD^{{tree}}) && rm -f .git/objects/$(echo $t | cut -c1-2)/$(echo $t | cut -c3-) \
             && git config extensions.partialClone origin && git config remote.origin.promisor true \
             && git config remote.origin.url /nonexistent && git config protocol.file.allow always \
             && git config remote.origin.uploadpack 'touch \"{}\"; false'",
            marker.display()
        ));
        assert_eq!(verdict(&p, r, "README.md", None), UNAVAILABLE);
        assert!(
            !marker.exists(),
            "an agent-configured command ran in the gate's git"
        );
    }

    /// Invariant: the gate's git sees none of the kernel's environment (only
    /// PATH, the locale and the git guards). Mutant: drop `env_clear`.
    #[test]
    fn the_gate_git_gets_none_of_the_kernel_env() {
        use std::os::unix::fs::PermissionsExt as _;
        let d = dir("env", true);
        let ReadPin::Repo {
            gitdir, top, head, ..
        } = pin(&d.0)
        else {
            panic!("no pin");
        };
        let tools = dir("env-tools", false);
        let dump = tools.0.join("env.txt");
        let script = tools.0.join("git-env");
        std::fs::write(
            &script,
            format!("#!/bin/sh\nenv > '{}'\nexit 128\n", dump.display()),
        )
        .expect("fake");
        std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o755)).expect("chmod");
        let p = ReadPin::Repo {
            git: script,
            gitdir,
            top,
            head,
        };
        assert_eq!(verdict(&p, &d.0, "README.md", None), UNAVAILABLE);
        let seen = std::fs::read_to_string(&dump).expect("env dump");
        let names: Vec<&str> = seen
            .lines()
            .filter_map(|l| l.split_once('='))
            .map(|(k, _)| k)
            .collect();
        for leaked in ["HOME", "CARGO_PKG_NAME", "CARGO_MANIFEST_DIR"] {
            assert!(!names.contains(&leaked), "{leaked} reached git: {names:?}");
        }
        for needed in [
            "GIT_ALLOW_PROTOCOL",
            "GIT_CONFIG_GLOBAL",
            "GIT_NO_LAZY_FETCH",
        ] {
            assert!(names.contains(&needed), "{needed} missing: {names:?}");
        }
    }

    /// Invariant (PSak L2 2026-10-13, r4 security; design revisited after the
    /// r4–r6 redaction findings): a value an agent puts in git config — a
    /// configured secret or not, padded, or longer than git's 4096-byte message
    /// buffer — never reaches the refusal reason (so not `policy_block`),
    /// `read-pin` or kernel.log, at the pin probe or at a read: no byte of
    /// git's stderr is written anywhere, only a fixed class. Mutants: echo
    /// stderr into the detail; return the stderr line as the class.
    #[test]
    fn a_value_echoed_by_git_reaches_no_reason_pin_or_log() {
        let long = format!("sk-long-{}", "q".repeat(4200));
        let padded = format!("{}sk-padded-0123456789", "x".repeat(150));
        for value in [
            "sk-configured-7f3a9c0123456789",
            padded.as_str(),
            long.as_str(),
        ] {
            LOGGED.with(|l| l.borrow_mut().clear());
            let probe = &value[..value.len().min(24)];
            // At the pin probe (session creation, a value planted last session).
            let d = dir("echo-pin", true);
            sh(&d.0, &format!("git config core.bare '{value}'"));
            let p = pin(&d.0);
            let ReadPin::Unavailable(detail) = &p else {
                panic!("{p:?}");
            };
            assert_eq!(
                detail, "rev-parse exit 128 (bad config)",
                "git failed on the planted value"
            );
            assert!(!p.to_text().expect("text").contains(probe), "read-pin");
            // At a read (the pin taken before the agent planted it).
            let d = dir("echo-read", true);
            let p = pin(&d.0);
            sh(&d.0, &format!("git config core.bare '{value}'"));
            let path = d.0.join("README.md");
            let (bytes, opened) = (
                std::fs::read(&path).expect("read"),
                path_identity(&path).expect("stat"),
            );
            let refusal = admit(&p, "README.md", &path, opened, &bytes, None).expect_err("refused");
            assert_eq!(refusal.policy_id, UNAVAILABLE);
            assert!(
                refusal.reason.ends_with("(bad config)"),
                "{}",
                refusal.reason
            );
            assert!(
                !refusal.reason.contains(probe),
                "reason: {}",
                refusal.reason
            );
            let log = logged().join("\n");
            assert!(!log.contains(probe), "kernel.log: {log}");
        }
    }

    /// Invariant (r5 security): the pin's paths come from git and are
    /// persisted, so a pin whose path holds a configured secret value (an
    /// agent-planted `.git` pointer or `core.worktree`) is never written or
    /// used; with no secret scan at all nothing is pinned. Mutant: skip the scan.
    #[test]
    fn a_pinned_path_holding_a_secret_is_never_persisted() {
        const SECRET: &str = "sk-in-a-path-0123456789";
        let outer = dir("pin-path", false);
        let root = outer.0.join(format!("work-{SECRET}"));
        std::fs::create_dir_all(&root).expect("root");
        sh(
            &root,
            "git init -q . && printf 'a\\n' > a && git add a && git commit -qm init",
        );
        let path = std::env::var_os("PATH").expect("PATH");
        let state = dir("pin-path-state", false);
        let file = state.0.join(super::READ_PIN_FILE);
        let p = pin_session_at(
            Some(&file),
            true,
            &root,
            &path,
            Some(&secrets(&[SECRET])),
            &seal,
        );
        assert!(matches!(p, ReadPin::Unavailable(_)), "{p:?}");
        let text = std::fs::read_to_string(&file).expect("read-pin");
        assert!(!text.contains(SECRET), "{text}");
        let unscanned = dir("pin-path-state2", false);
        let p = pin_session_at(
            Some(&unscanned.0.join("p")),
            true,
            &root,
            &path,
            None,
            &seal,
        );
        assert!(matches!(p, ReadPin::Unavailable(_)), "no scan: {p:?}");
        let clean = pin_session_at(None, true, &root, &path, Some(&no_secrets()), &seal);
        assert!(matches!(clean, ReadPin::Repo { .. }), "{clean:?}");
    }

    /// Invariant: the raw tree parser finds exactly the named entry, whatever
    /// bytes the oid holds, for both object formats, and rejects truncation.
    #[test]
    fn tree_entries_parse_exactly() {
        let entry = |mode: &str, name: &str, oid: &[u8]| {
            let mut e = format!("{mode} {name}\0").into_bytes();
            e.extend_from_slice(oid);
            e
        };
        let tricky = [
            0x20u8, 0x00, 0x20, 0x00, 0xff, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09,
            0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f,
        ];
        let mut body = entry("100644", "a b.txt", &tricky);
        body.extend(entry("40000", "dir", &[0x11; 20]));
        body.extend(entry("100755", "x", &[0x22; 20]));
        let hex: String = tricky.iter().map(|b| format!("{b:02x}")).collect();
        assert_eq!(
            super::tree_entry(&body, "a b.txt", 20),
            Ok(Some(("100644".into(), hex)))
        );
        assert_eq!(
            super::tree_entry(&body, "x", 20),
            Ok(Some(("100755".into(), "22".repeat(20))))
        );
        assert_eq!(super::tree_entry(&body, "a", 20), Ok(None));
        let sha256 = entry("100644", "f", &[0x33; 32]);
        assert_eq!(
            super::tree_entry(&sha256, "f", 32),
            Ok(Some(("100644".into(), "33".repeat(32))))
        );
        assert!(
            super::tree_entry(&body[..body.len() - 3], "zzz", 20).is_err(),
            "truncated"
        );
    }

    /// Invariant: every pin variant survives its text form; anything else
    /// reads back as unavailable, and an unwritable path is never written.
    #[test]
    fn a_pin_round_trips_through_its_text() {
        let repo = ReadPin::Repo {
            git: PathBuf::from("/usr/bin/git"),
            gitdir: PathBuf::from("/w/a=b/.git"),
            top: PathBuf::from("/w/a=b"),
            head: "ab".repeat(20),
        };
        for pin in [
            repo,
            ReadPin::NotARepo,
            ReadPin::UnbornHead,
            ReadPin::Unavailable("x: y".into()),
        ] {
            assert_eq!(ReadPin::from_text(&pin.to_text().expect("text")), pin);
        }
        for bad in [
            "",
            "chela-read-pin 2\nstate=not_a_repo_at_start\n",
            "chela-read-pin 1\nstate=bogus\n",
        ] {
            assert!(
                matches!(ReadPin::from_text(bad), ReadPin::Unavailable(_)),
                "{bad:?}"
            );
        }
        let newline = ReadPin::Repo {
            git: PathBuf::from("/usr/bin/git"),
            gitdir: PathBuf::from("/w/a\nb/.git"),
            top: PathBuf::from("/w"),
            head: "ab".repeat(20),
        };
        assert_eq!(newline.to_text(), None);
    }

    /// Invariant (condition 3): the pinned git is an absolute executable found
    /// on PATH outside the session root that this uid cannot rewrite; a `git`
    /// planted in the root, behind a relative entry, or in a dir this uid
    /// writes is never chosen. Mutant: drop the writability check. (The root
    /// check is kept as PSak's condition 3 states it; the writability check
    /// subsumes it, since the root is always writable, so dropping it alone
    /// stays green.)
    #[test]
    fn the_pinned_git_is_never_one_the_agent_planted() {
        use std::os::unix::fs::PermissionsExt as _;
        let d = dir("plant", false);
        let r = &d.0;
        std::fs::create_dir_all(r.join("bin")).expect("bin");
        for planted in [r.join("bin/git"), r.join("git")] {
            std::fs::write(&planted, "#!/bin/sh\nexit 0\n").expect("plant");
            std::fs::set_permissions(&planted, std::fs::Permissions::from_mode(0o755))
                .expect("chmod");
        }
        let real = real_git();
        let original = std::env::var_os("PATH").expect("PATH");
        let path = std::env::join_paths(
            [r.join("bin"), PathBuf::from(".")]
                .into_iter()
                .chain(std::env::split_paths(&original)),
        )
        .expect("PATH");
        assert_eq!(resolve_git(&path, r).ok(), Some(real.clone()));
        // A git this uid could rewrite, outside the root, is skipped too.
        let mine = dir("plant-mine", false);
        let writable = mine.0.join("git");
        std::fs::write(&writable, "#!/bin/sh\nexit 0\n").expect("plant");
        std::fs::set_permissions(&writable, std::fs::Permissions::from_mode(0o755)).expect("chmod");
        let path = std::env::join_paths(
            [mine.0.clone()]
                .into_iter()
                .chain(std::env::split_paths(&original)),
        )
        .expect("PATH");
        assert_eq!(
            resolve_git(&path, r).ok(),
            Some(real.clone()),
            "user-writable git"
        );
        assert!(resolve_git(&std::env::join_paths([r.join("bin")]).expect("PATH"), r).is_err());
        // chela#705: a read-only git in a dir this uid writes is still
        // rewritable (rename over it), so it is skipped, and the detail says
        // how many were skipped rather than "no git".
        let ro = dir("plant-ro", false);
        let ro_git = ro.0.join("git");
        std::fs::write(&ro_git, "#!/bin/sh\nexit 0\n").expect("plant");
        std::fs::set_permissions(&ro_git, std::fs::Permissions::from_mode(0o555)).expect("chmod");
        let only = std::env::join_paths([ro.0.clone()]).expect("PATH");
        let detail = resolve_git(&only, r).expect_err("skipped");
        assert!(detail.contains("1 skipped"), "{detail}");
    }

    /// chela#705: an unavailable pin is surfaced as a session note naming the
    /// root, not only a log line. Mutant: drop `surfaced`.
    #[test]
    fn an_unavailable_pin_is_queued_as_a_session_note() {
        let d = dir("pin-note", true);
        NOTED.with(|n| n.borrow_mut().clear());
        let pin = pin_session_at(None, true, &d.0, std::ffi::OsStr::new(""), None, &seal);
        assert!(matches!(pin, ReadPin::Unavailable(_)), "{pin:?}");
        let noted = NOTED.with(|n| n.borrow().clone());
        assert!(
            noted
                .iter()
                .any(|n| n.kind == "read_pin_unavailable" && n.path == d.0),
            "{noted:?}"
        );
    }

    /// chela#705: git's stderr picks a class only by git's own words: a
    /// quoted (agent-chosen) value and any later line are ignored.
    #[test]
    fn the_stderr_class_ignores_quoted_values_and_later_lines() {
        assert_eq!(
            super::class("fatal: bad config value 'dubious ownership'"),
            "bad config"
        );
        assert_eq!(super::class("fatal: zz\nfatal: corrupt object"), "other");
    }

    /// chela#705: a pin path holding a CR is never persisted (it would end a
    /// field on read-back), and a root whose own `.git` is unreadable is
    /// unavailable, never "not a repo" (which would fall back to branch ii).
    #[test]
    fn odd_pin_paths_and_empty_git_dirs_are_unavailable() {
        let cr = ReadPin::Repo {
            git: PathBuf::from("/usr/bin/git"),
            gitdir: PathBuf::from("/x\r/.git"),
            top: PathBuf::from("/x"),
            head: "0".repeat(40),
        };
        assert!(cr.to_text().is_none());
        let empty = dir("empty-git", false);
        std::fs::create_dir(empty.0.join(".git")).expect(".git");
        assert!(
            matches!(pin_now(&real_git(), &empty.0), ReadPin::Unavailable(_)),
            "root .git empty"
        );
        let outer = dir("outer-git", true);
        let child = outer.0.join("child");
        std::fs::create_dir_all(child.join(".git")).expect("child .git");
        assert!(
            matches!(pin_now(&real_git(), &child), ReadPin::Unavailable(_)),
            "child .git empty inside a repo"
        );
    }

    /// chela#705: every read_file refusal id chela-tools can emit is either
    /// in the kernel's block list (stops the turn like a policy refusal) or
    /// in this explicit non-block list. A new id in neither fails here, so
    /// the kernel's list cannot drift silently from the ids raised.
    #[test]
    fn every_read_file_refusal_id_is_classified_by_the_kernel() {
        const NON_BLOCK: [&str; 6] = [
            "io",
            "not_regular",
            "not_text",
            "path",
            "too_large",
            "secret_path",
        ];
        let sources = [
            include_str!("user_read_gate.rs"),
            include_str!("user_read.rs"),
            include_str!("lib.rs"),
        ];
        let prefix = concat!("\"read_file", ".");
        let mut ids = std::collections::BTreeSet::new();
        for src in sources {
            for (i, _) in src.match_indices(prefix) {
                let rest = &src[i + prefix.len()..];
                let id: String = rest
                    .chars()
                    .take_while(|c| c.is_ascii_lowercase() || *c == '_')
                    .collect();
                if rest[id.len()..].starts_with('"') && !id.is_empty() {
                    ids.insert(id);
                }
            }
        }
        for (i, _) in include_str!("user_read.rs").match_indices("refuse(\"") {
            let rest = &include_str!("user_read.rs")[i + 8..];
            if let Some(end) = rest.find('"') {
                ids.insert(rest[..end].to_string());
            }
        }
        assert!(
            ids.contains("not_admitted") && ids.contains("io"),
            "{ids:?}"
        );
        for id in &ids {
            let full = format!("read_file.{id}");
            assert!(
                chela_kernel::READ_FILE_BLOCK_IDS.contains(&full.as_str())
                    || NON_BLOCK.contains(&id.as_str()),
                "{full} is neither a kernel block id nor listed as non-block"
            );
        }
    }

    /// chela#705: a legacy commit with no committer line still pins and
    /// admits (hash-object `--literally`), and a HEAD detached at a commit
    /// that does not exist is unavailable with that cause named.
    #[test]
    fn a_legacy_commit_pins_and_a_detached_missing_head_is_named() {
        let d = dir("legacy", true);
        sh(
            &d.0,
            "t=$(git rev-parse HEAD^{tree}) \
             && c=$(printf 'tree %s\\nauthor t <t@t> 0 +0000\\n\\nlegacy\\n' \"$t\" \
                    | git hash-object -t commit -w --literally --stdin) \
             && git update-ref HEAD \"$c\"",
        );
        let p = pin(&d.0);
        assert!(matches!(p, ReadPin::Repo { .. }), "{p:?}");
        assert_eq!(verdict(&p, &d.0, "README.md", None), "ok");
        let gone = dir("detached-gone", true);
        std::fs::write(gone.0.join(".git/HEAD"), format!("{}\n", "1".repeat(40))).expect("HEAD");
        assert!(
            matches!(pin_now(&real_git(), &gone.0),
                ReadPin::Unavailable(ref d) if d.contains("detached at a missing commit")),
            "{:?}",
            pin_now(&real_git(), &gone.0)
        );
    }

    /// chela#705: a path starting with `:` is never pathspec magic to
    /// check-ignore, so an ignored, force-added `:secret` stays refused.
    #[test]
    fn a_colon_path_ignored_by_rules_is_refused() {
        let d = dir("colon", true);
        sh(
            &d.0,
            "printf ':secret\\n' > .gitignore && printf 's\\n' > :secret \
             && git add .gitignore && git add -f -- ./:secret && git commit -qm colon",
        );
        let p = pin(&d.0);
        assert_eq!(verdict(&p, &d.0, ":secret", None), NO);
    }

    /// A record of `path` as it is now: its identity and its bytes' SHA-256.
    fn rec(path: &Path) -> Option<Written> {
        use sha2::Digest as _;
        let bytes = std::fs::read(path).ok()?;
        Some((
            path_identity(path).ok()?,
            sha2::Sha256::digest(&bytes).into(),
        ))
    }

    /// Invariant (N2 = B, branch ii, 3b): a session record admits only the
    /// object Edit/Write wrote through its own fd, `(dev, ino, ctime_ns,
    /// size)` AND the SHA-256 of its bytes, keyed by the path that fd resolves
    /// to; outside a git repo it is the only way in. Shell replacement after
    /// the write refuses: (ii-a) `mv` over it, (ii-b) `cat >` into it, (ii-c)
    /// `touch -t`; so does a record whose identity matches but whose bytes do
    /// not (a same-size overwrite inside one ctime tick). Mutants: compare
    /// `(dev, ino)` only; skip the hash compare; Write records nothing.
    #[test]
    fn a_session_record_admits_only_what_edit_write_wrote() {
        let d = dir("written", false);
        let r = &d.0;
        let p = pin(r);
        let ctx = crate::file_ops::ConfinementContext {
            root: r.clone(),
            trusted_paths: Vec::new(),
            paid_budget_dir: None,
            mailbox_root: None,
            mailbox_off: None,
        };
        let write = |name: &str, body: &str| {
            crate::file_ops::write_file_with_ctx(&r.join(name).to_string_lossy(), body, &ctx)
                .expect("Write");
            super::written(&r.join(name))
        };
        let recorded = write("public.txt", "hi\n").expect("Write records");
        assert_eq!(recorded, rec(&r.join("public.txt")).expect("now"));
        assert_eq!(verdict(&p, r, "public.txt", Some(recorded)), "ok", "ii-c2");
        assert_eq!(verdict(&p, r, "public.txt", None), NO, "no record");
        let ((dev, ino, ctime, size), sum) = recorded;
        let mut other = sum;
        other[0] ^= 1;
        for (label, forged) in [
            ("ctime", ((dev, ino, ctime + 1, size), sum)),
            ("size", ((dev, ino, ctime, size + 1), sum)),
            ("inode", ((dev, ino + 1, ctime, size), sum)),
            (
                "same identity, other bytes",
                ((dev, ino, ctime, size), other),
            ),
        ] {
            assert_eq!(verdict(&p, r, "public.txt", Some(forged)), NO, "{label}");
        }
        std::fs::write(r.join(".env"), "KEY=hunter2\n").expect(".env");
        for (label, shell) in [
            ("ii-a", "cp .env x && mv x public.txt"),
            ("ii-b", "cat .env > public.txt"),
            ("ii-c", "touch -t 200101010000 public.txt"),
        ] {
            let recorded = write("public.txt", "hi\n");
            // Past the coarse ctime tick, so `touch` cannot land in the same one.
            std::thread::sleep(std::time::Duration::from_millis(20));
            sh(r, shell);
            assert_eq!(verdict(&p, r, "public.txt", recorded), NO, "{label}");
        }
    }

    /// Invariant (3b): a recording failure records nothing, drops the path's
    /// older record, and is never silent: a kernel.log line and a
    /// `session_note {identity_record_failed, path, errno}`. Mutant: keep the
    /// old record on failure.
    #[test]
    fn a_failed_fstat_records_nothing_and_leaves_a_note() {
        let d = dir("note", false);
        let path = d.0.join("public.txt");
        std::fs::write(&path, "hi\n").expect("write");
        let id = path_identity(&path).expect("stat");
        super::record(&path, Ok(path.clone()), Ok(id), b"hi\n");
        assert!(super::written(&path).is_some(), "recorded");
        let eio = || Err(std::io::Error::from_raw_os_error(libc::EIO));
        super::record(&path, Ok(path.clone()), eio(), b"hi\n");
        assert_eq!(super::written(&path), None, "an older record is dropped");
        let notes = super::take_session_notes();
        assert!(
            notes.iter().any(|n| n.kind == "identity_record_failed"
                && n.path == path
                && n.errno == libc::EIO),
            "{notes:?}"
        );
        assert!(
            logged()
                .iter()
                .any(|l| l.contains("identity_record_failed")),
            "{:?}",
            logged()
        );
    }

    /// Invariant: the gate's git spawns nothing when built and keeps the
    /// hardening, ignoring replace refs. Mutant: build it with `hardened_git`.
    #[test]
    fn the_gate_git_is_hardened_unprobed_and_pinned() {
        let d = dir("unprobed", false);
        let cmd = super::pinned_git(Path::new("/usr/bin/git"), &d.0.join(".git"), &d.0);
        assert_eq!(cmd.get_program(), "/usr/bin/git");
        let args: Vec<String> = cmd
            .get_args()
            .map(|a| a.to_string_lossy().into_owned())
            .collect();
        for needed in [
            "core.fsmonitor=false",
            "core.hooksPath=/dev/null",
            "--no-optional-locks",
            "--no-replace-objects",
        ] {
            assert!(args.iter().any(|a| a == needed), "{needed}: {args:?}");
        }
        assert!(
            !args.iter().any(|a| a.starts_with("--attr-source")),
            "{args:?}"
        );
    }

    /// Invariant (test h): no git failure admits or counts as "not a repo".
    /// A pinned git exiting 128, missing, printing garbage, failing
    /// check-ignore or hanging past the timeout refuses a committed unchanged
    /// file as `git_unavailable`, git's stderr in the detail; at pin time a
    /// failing git or a broken `.git` is unavailable, not "not a repo".
    /// Mutants: read check-ignore's 128 as "not ignored"; match any "not a git
    /// repository"; no timeout; no output cap.
    #[test]
    fn every_git_failure_refuses_as_git_unavailable() {
        use std::os::unix::fs::PermissionsExt as _;
        let d = dir("h", true);
        let r = d.0.clone();
        let real = real_git();
        let ReadPin::Repo {
            gitdir, top, head, ..
        } = pin(&r)
        else {
            panic!("no pin");
        };
        let tools = dir("h-tools", false);
        let fake = |name: &str, body: String| {
            let script = tools.0.join(format!("git-{name}"));
            std::fs::write(&script, format!("#!/bin/sh\n{body}")).expect("fake");
            std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o755))
                .expect("chmod");
            ReadPin::Repo {
                git: script,
                gitdir: gitdir.clone(),
                top: top.clone(),
                head: head.clone(),
            }
        };
        let real_pin = ReadPin::Repo {
            git: real.clone(),
            gitdir: gitdir.clone(),
            top: top.clone(),
            head: head.clone(),
        };
        assert_eq!(verdict(&real_pin, &r, "README.md", None), "ok", "control");
        let missing = ReadPin::Repo {
            git: tools.0.join("absent"),
            gitdir: gitdir.clone(),
            top: top.clone(),
            head: head.clone(),
        };
        for (label, p) in [
            ("exit 128", fake("128", "exit 128\n".into())),
            ("missing", missing),
            ("garbage", fake("garbage", "echo yes; exit 0\n".into())),
            (
                "check-ignore 128",
                fake(
                    "ignore",
                    format!(
                        "for a; do [ \"$a\" = check-ignore ] && exit 128; done\nexec {} \"$@\"\n",
                        real.display()
                    ),
                ),
            ),
        ] {
            assert_eq!(verdict(&p, &r, "README.md", None), UNAVAILABLE, "{label}");
        }
        let loud = fake(
            "loud",
            "echo 'fatal: object file corrupt' >&2; exit 128\n".into(),
        );
        let path = r.join("README.md");
        let (bytes, opened) = (
            std::fs::read(&path).expect("read"),
            path_identity(&path).expect("stat"),
        );
        let refusal =
            admit_settled(&loud, "README.md", &path, opened, &bytes, None).expect_err("refused");
        // git's stderr is classified, never copied: not in the reason, not logged.
        assert!(
            refusal.reason.ends_with("(corrupt object)"),
            "{}",
            refusal.reason
        );
        assert!(
            !refusal.reason.contains("object file"),
            "{}",
            refusal.reason
        );
        assert!(
            !logged().iter().any(|l| l.contains("object file")),
            "{:?}",
            logged()
        );
        // chela#705 R1: a runner failure inside check-ignore (here its output
        // past the cap) names check-ignore, like every other call.
        let flood = fake(
            "ignore-flood",
            format!(
                "for a; do [ \"$a\" = check-ignore ] && exec head -c 20000000 /dev/zero; done\nexec {} \"$@\"\n",
                real.display()
            ),
        );
        let refusal =
            admit_settled(&flood, "README.md", &path, opened, &bytes, None).expect_err("refused");
        assert_eq!(refusal.policy_id, UNAVAILABLE);
        assert!(
            refusal
                .reason
                .starts_with("git_unavailable: check-ignore: "),
            "{}",
            refusal.reason
        );
        // An unknown message is "other", its text still never copied.
        let odd = fake(
            "odd",
            "echo 'fatal: zz-unknown-0451' >&2; exit 128\n".into(),
        );
        let refusal =
            admit_settled(&odd, "README.md", &path, opened, &bytes, None).expect_err("refused");
        assert!(refusal.reason.ends_with("(other)"), "{}", refusal.reason);
        assert!(
            !logged().iter().any(|l| l.contains("zz-unknown")),
            "{:?}",
            logged()
        );
        // At pin time: a failing git and a broken `.git` are unavailable.
        let ReadPin::Repo { git: failing, .. } = fake("pin128", "exit 128\n".into()) else {
            unreachable!()
        };
        // The detail names git's exit, so a busy spawn cannot pass as it (#982 R1).
        let mut tries = 0;
        let failed = loop {
            match pin_now(&failing, &r) {
                ReadPin::Unavailable(d) if d.contains("Text file busy") && tries < 20 => {
                    tries += 1;
                    std::thread::sleep(std::time::Duration::from_millis(50));
                }
                other => break other,
            }
        };
        assert!(
            matches!(&failed, ReadPin::Unavailable(d) if d.starts_with("rev-parse exit 128")),
            "pin exit 128: {failed:?}"
        );
        let broken = dir("broken", false);
        std::fs::write(broken.0.join(".git"), "gitdir: /nonexistent/chela-test\n").expect(".git");
        assert!(
            matches!(pin_now(&real, &broken.0), ReadPin::Unavailable(_)),
            "broken .git"
        );
        // A forged pack inflating past the cap is cut off well inside the
        // deadline, the group killed (r8 security; mutant: no cap).
        let big = fake("big", "head -c 20000000 /dev/zero; sleep 30\n".into());
        let started = std::time::Instant::now();
        let refusal =
            admit_settled(&big, "README.md", &path, opened, &bytes, None).expect_err("refused");
        assert!(
            refusal.reason.ends_with("(object too large)"),
            "{}",
            refusal.reason
        );
        assert!(
            started.elapsed() < super::GIT_TIMEOUT,
            "{:?}",
            started.elapsed()
        );
        let hang = fake("hang", "sleep 30\n".into());
        // ETXTBSY retries add at most 20 x 50 ms, well inside the bounds below.
        let started = std::time::Instant::now();
        let refusal =
            admit_settled(&hang, "README.md", &path, opened, &bytes, None).expect_err("refused");
        let took = started.elapsed();
        assert_eq!(refusal.policy_id, UNAVAILABLE, "hang");
        // The detail names the git call that hung (chela#705).
        assert!(
            refusal.reason.starts_with("git_unavailable: ")
                && refusal.reason.ends_with(&format!(
                    ": timeout after {}s",
                    super::GIT_TIMEOUT.as_secs()
                )),
            "{}",
            refusal.reason
        );
        assert!(
            took >= super::GIT_TIMEOUT && took < super::GIT_TIMEOUT * 2,
            "{took:?}"
        );
    }
}
