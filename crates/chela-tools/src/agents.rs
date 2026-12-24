//! chela#309/#310: agent discovery via tmux — zero external API dependencies.
//!
//! tmux is ground truth: every agent that can receive a message is a live tmux
//! session, and no registry entry outranks what `tmux list-sessions` says is
//! running RIGHT NOW. The agent YAML files under the (operator-configured)
//! agents directory add name/role/platform metadata, but they only ever
//! ENRICH a live session — a YAML entry whose `tmux_session` is not running
//! is dead weight and is never resolvable.
//!
//! ## YAML subset contract (deliberate, documented)
//!
//! [`parse_agent_yaml`] supports ONLY top-level scalar `key: value` fields —
//! unquoted, single-quoted, or double-quoted. Comment lines, blank lines, and
//! anything else are ignored. This is the actual shape of the workspace's
//! agent YAMLs (`id`, `name`, `role`, `tmux_session`, `preferred_platform`)
//! parsed without adding a `serde_yaml` dependency to a lean crate whose
//! whole budget discipline (see `loc-budget.toml`) argues against one.
//! Nested maps, lists, and multiline scalars are out of scope: they are not
//! read, not rejected loudly, and not silently misinterpreted into a routing
//! decision — [`extract_yaml_field`] only ever matches `key:` at line start,
//! so nested content under a DIFFERENT key never aliases these fields.

use std::collections::HashMap;
use std::path::Path;

/// The one place a tmux command is built (chela#1178 T4 PR-1c). Every agent
/// helper starts here, so the supervision gate cannot be skipped per site.
pub(crate) const TMUX_REFUSED: &str =
    "agent tools are refused on this OS: process-tree supervision is unsupported";

#[cfg(test)]
thread_local! {
    pub(crate) static TMUX_LAUNCHES: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    pub(crate) static FORCE_UNSUPPORTED: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

fn tmux_supported() -> bool {
    let supported = chela_policy::process_registry::process_tree_supervision_supported();
    #[cfg(test)]
    let supported = supported && !FORCE_UNSUPPORTED.with(std::cell::Cell::get);
    supported
}

/// Refusal as a typed result for entry points that surface it to the model.
pub(crate) fn tmux_gate() -> Result<(), String> {
    if tmux_supported() {
        Ok(())
    } else {
        Err(TMUX_REFUSED.to_string())
    }
}

/// A tmux `Command`, or `Unsupported` before anything is built or spawned.
pub(crate) fn tmux_command() -> std::io::Result<std::process::Command> {
    if !tmux_supported() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::Unsupported,
            TMUX_REFUSED,
        ));
    }
    #[cfg(test)]
    TMUX_LAUNCHES.with(|c| c.set(c.get() + 1));
    let mut cmd = std::process::Command::new("tmux");
    chela_policy::child_env::scrub_inert_child_std(&mut cmd);
    Ok(cmd)
}

/// One discoverable agent: a live tmux session plus whatever the agent YAML
/// (if any) adds. Serialize directly — `agent_list` renders this as-is.
#[derive(Debug, Clone, serde::Serialize)]
pub struct AgentInfo {
    /// Agent id from YAML when present, else the session name.
    pub id: String,
    /// The live tmux session name — the only address `agent_send` accepts.
    pub session: String,
    /// Human name from YAML (`name:`).
    pub name: Option<String>,
    /// Role from YAML (`role:`).
    pub role: Option<String>,
    /// Platform: classified from the pane's running binary, falling back to
    /// the YAML `preferred_platform` when classification is inconclusive.
    /// `unknown` is a real answer, so this is never absent.
    pub platform: String,
    /// The pane's running binary (`#{pane_current_command}`), lowercased.
    pub command: String,
    /// Best-effort idle heuristic from the pane's last visible line.
    pub idle: bool,
}

/// chela#310: list every agent tmux session with metadata. tmux unavailable
/// or no server running → empty list, never an error (AC L6): a box without
/// tmux has no agents to talk to, which is an answer, not a failure.
pub fn list_agents(agents_dir: Option<&Path>) -> Vec<AgentInfo> {
    let Some(sessions) = tmux_list_sessions() else {
        return Vec::new();
    };
    let yamls = agents_dir.map(load_agent_yamls).unwrap_or_default();

    sessions
        .into_iter()
        .map(|session| {
            // A pane-probe failure here means the session died between
            // list-sessions and display-message (or a transient failure) — a
            // LIVE session vanishing from the roster silently is worse than
            // showing it with unknown facts, so degrade the row, keep the
            // session.
            let command = tmux_pane_command(&session).unwrap_or_default();
            let idle = tmux_is_idle(&session);
            let classified = classify_platform(&command);
            let yaml = yamls.get(&session);
            // YAML preferred_platform is a FALLBACK, never an override: the
            // binary actually running in the pane is the more current fact.
            let platform = if classified == "unknown" {
                yaml.and_then(|y| y.platform.clone())
                    .unwrap_or_else(|| classified.to_string())
            } else {
                classified.to_string()
            };
            AgentInfo {
                id: yaml
                    .map(|y| y.id.clone())
                    .unwrap_or_else(|| session.clone()),
                session: session.clone(),
                name: yaml.and_then(|y| y.name.clone()),
                role: yaml.and_then(|y| y.role.clone()),
                platform,
                command,
                idle,
            }
        })
        .collect()
}

/// chela#309: resolve a target to a live tmux session name, or `None`.
///
/// Resolution order (R2/R3 review contracts, both properties REQUIRED):
/// 1. `target` is itself an exact live session name.
/// 2. `target` matches an agent YAML `id`, whose `tmux_session` is live.
///
/// Property 1 — EXACT MATCH ONLY: a target like `dev` must NOT resolve to
/// `dev-claude`; prefix/selector matching was removed in review R3 because a
/// short prefix could route a keystroke injection to an unintended pane.
/// Property 2 — LIVE-ONLY: a YAML id whose session is not running resolves to
/// `None`; the registry cannot resurrect a dead pane.
pub fn resolve_session(target: &str, agents_dir: Option<&Path>) -> Option<String> {
    let live_sessions = tmux_list_sessions().unwrap_or_default();

    if live_sessions.iter().any(|s| s == target) {
        return Some(target.to_string());
    }
    if let Some(dir) = agents_dir {
        let yamls = load_agent_yamls(dir);
        if let Some(yaml) = yamls.values().find(|y| y.id == target) {
            if live_sessions.iter().any(|s| s == &yaml.tmux_session) {
                return Some(yaml.tmux_session.clone());
            }
        }
    }
    None
}

/// chela#302/#309: the live session this process is running in, or `None`
/// outside tmux (agent_send treats that as "no self-session to refuse").
pub fn self_session() -> Option<String> {
    std::env::var("TMUX").ok().filter(|v| !v.is_empty())?;
    let out = tmux_command()
        .ok()?
        .args(["display-message", "-p", "#{session_name}"])
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    Some(String::from_utf8_lossy(&out.stdout).trim().to_string())
}

/// chela#309: the tmux target spec for a session's ACTIVE pane. `paste-buffer`
/// and `send-keys` need a pane target; a bare session name would hit the
/// session's CURRENT window, which can change between commands — this locks
/// the delivery to the pane that was addressed at resolution time. chela#316: the session
/// is addressed as `=<session>:` so tmux cannot prefix- or fnmatch-widen it.
pub fn pane_target(session: &str) -> Option<String> {
    let out = tmux_command()
        .ok()?
        .args([
            "display-message",
            "-t",
            &format!("={session}:"),
            "-p",
            "#{session_name}:#{window_index}.#{pane_index}",
        ])
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    let target = String::from_utf8_lossy(&out.stdout).trim().to_string();
    if target.is_empty() {
        None
    } else {
        Some(target)
    }
}

/// chela#309: the binary running in a session's active pane (lowercased), or
/// `None` — the caller decides whether that is fatal. Delivery's codex
/// double-Enter probe uses `pane_current_command` on the resolved `%N` instead.
pub fn pane_command(session: &str) -> Option<String> {
    tmux_pane_command(session)
}

pub(crate) fn tmux_list_sessions() -> Option<Vec<String>> {
    tmux_list_sessions_why().ok()
}

/// The live session names, or why not: the io kind (`NotFound` = no tmux binary)
/// or tmux's exit status (no server).
pub(crate) fn tmux_list_sessions_why() -> Result<Vec<String>, String> {
    let kind = |e: std::io::Error| format!("{:?}", e.kind());
    let out = tmux_command()
        .map_err(kind)?
        .args(["list-sessions", "-F", "#{session_name}"])
        .output()
        .map_err(kind)?;
    if !out.status.success() {
        return Err(out.status.to_string());
    }
    Ok(String::from_utf8_lossy(&out.stdout)
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .map(String::from)
        .collect())
}

#[cfg(test)]
fn tmux_has_session(name: &str) -> bool {
    std::process::Command::new("tmux")
        .args(["has-session", "-t", name])
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status()
        .map(|s| s.success())
        .unwrap_or(false)
}

pub(crate) fn tmux_pane_command(session: &str) -> Option<String> {
    pane_current_command(&format!("={session}:"))
}

/// The binary running in the pane a tmux target addresses (a `%N` pane id or `=s:`),
/// lowercased, or `None`.
pub(crate) fn pane_current_command(tmux_target: &str) -> Option<String> {
    let out = tmux_command()
        .ok()?
        .args([
            "display-message",
            "-t",
            tmux_target,
            "-p",
            "#{pane_current_command}",
        ])
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    Some(String::from_utf8_lossy(&out.stdout).trim().to_lowercase())
}

/// Best-effort idle heuristic: the pane's last visible line looks like a
/// prompt (or the pane is empty). Any other content — running output, a
/// spinner, mid-edit text — reads as busy. A capture failure also reads as
/// busy: claiming an agent is idle when its pane could not be inspected is
/// the dangerous direction.
pub(crate) fn tmux_is_idle(session: &str) -> bool {
    let Ok(out) = tmux_command().and_then(|mut c| {
        c.args([
            "capture-pane",
            "-t",
            &format!("={session}:"),
            "-p",
            "-S",
            "-1",
        ])
        .output()
    }) else {
        return false;
    };
    if !out.status.success() {
        return false;
    }
    let captured = String::from_utf8_lossy(&out.stdout);
    let last = captured.trim();
    // Prompt terminators across the workspace's shells: `❯`/`>` (starship,
    // custom PS1), `$` (bash/sh), `%` (zsh), `#` (root shell). A pane whose
    // last visible line ends in one of these is showing a prompt, not work
    // in progress. Best-effort by contract — a false "busy" only delays a
    // heuristic flag, never delivery.
    last.is_empty()
        || last.ends_with('❯')
        || last.ends_with('>')
        || last.ends_with('$')
        || last.ends_with('%')
        || last.ends_with('#')
}

/// Classify the platform from the pane's running binary. `unknown` is a real
/// answer — the caller falls back to YAML `preferred_platform` for display.
fn classify_platform(command: &str) -> &'static str {
    let cmd = command.to_lowercase();
    if cmd.contains("chela") {
        "chela"
    } else if cmd.contains("claude") {
        "claude_code"
    } else if cmd.contains("codex") {
        "codex"
    } else {
        "unknown"
    }
}

/// chela#309: the message ceiling in CHARACTERS, shared by the tool and its
/// tests (the test asserting the cut used to re-hardcode the number — a
/// production change would have silently kept it green).
pub(crate) const AGENT_SEND_MAX_CHARS: usize = 10_000;

/// chela#309: cap a string at its first `max_chars` CHARACTERS. A
/// char-boundary snap-back, not a byte slice — a byte cut mid-codepoint
/// would corrupt the tail of every message containing non-ASCII.
pub(crate) fn truncate_chars(text: &str, max_chars: usize) -> std::borrow::Cow<'_, str> {
    if text.chars().count() <= max_chars {
        return std::borrow::Cow::Borrowed(text);
    }
    std::borrow::Cow::Owned(text.chars().take(max_chars).collect())
}

/// chela#316: the fixed reason an `agent_send` target with tmux address syntax is refused.
pub(crate) const TARGET_SYNTAX_REFUSED: &str =
    "agent_send reaches only tmux sessions on this machine's tmux server, by bare session name or agent id";

/// chela#316: refuse tmux address syntax before any tmux call: `host:sess`, `sess:0.1`,
/// `=exact`, `-L`/`-S` option smuggling, `user@host`, paths, whitespace, control chars.
/// `.` stays allowed (agent ids may hold it; tmux session names cannot).
pub(crate) fn check_target(target: &str) -> Result<(), String> {
    // `$N` / `%N` would name a session or pane by id, even after an `=` prefix.
    let bad = target.starts_with(['-', '='])
        || target.chars().any(|c| {
            c.is_control() || c.is_whitespace() || matches!(c, ':' | '@' | '/' | '\\' | '$' | '%')
        });
    if bad {
        // escape_debug: a control char in the error cannot reach a terminal.
        Err(format!(
            "target '{}' refused — {TARGET_SYNTAX_REFUSED}",
            target.escape_debug()
        ))
    } else {
        Ok(())
    }
}

/// chela#1307: every control character becomes a space, so an injected text is exactly
/// one line and a smuggled `\r/proactive resume` can never arrive as its own line.
pub(crate) fn one_line(text: &str) -> std::borrow::Cow<'_, str> {
    if text.chars().any(char::is_control) {
        let flat = text
            .chars()
            .map(|c| if c.is_control() { ' ' } else { c })
            .collect();
        std::borrow::Cow::Owned(flat)
    } else {
        std::borrow::Cow::Borrowed(text)
    }
}

/// chela#1307: who "self" is for `agent_send` and the `ping_reply` inject: from the
/// process env (`CHELA_AGENT_ID` at the call sites, `TMUX_PANE`, `CHELA_PARENT_CALL_ID`)
/// or a tmux query keyed on `$TMUX`, never from the model.
pub(crate) struct SelfIds {
    pub(crate) agent_id: String,
    pub(crate) session: Option<String>,
    pub(crate) pane: Option<String>,
    /// A subagent child (`CHELA_PARENT_CALL_ID` set): the session and pane it inherited
    /// are its parent's, which it may reach (D2 rule 2).
    pub(crate) child: bool,
}

impl SelfIds {
    pub(crate) fn current(agent_id: &str) -> Self {
        let non_empty = |key: &str| std::env::var(key).ok().filter(|v| !v.is_empty());
        Self {
            agent_id: agent_id.to_string(),
            session: self_session(),
            pane: non_empty("TMUX_PANE"),
            child: non_empty("CHELA_PARENT_CALL_ID").is_some(),
        }
    }

    /// Whether `target` (as given), its resolved `session` or its active `pane` id is
    /// this process's own.
    pub(crate) fn owns(&self, target: &str, session: &str, pane: Option<&str>) -> bool {
        target == self.agent_id
            || session == self.agent_id
            || (!self.child
                && (self.session.as_deref() == Some(session)
                    || (pane.is_some() && pane == self.pane.as_deref())))
    }
}

/// chela#1307: the `#{pane_id}` (`%N`) of the pane a tmux target addresses, or `None`.
pub(crate) fn pane_id(tmux_target: &str) -> Option<String> {
    let out = tmux_command()
        .ok()?
        .args(["display-message", "-t", tmux_target, "-p", "#{pane_id}"])
        .output()
        .ok()?;
    let id = String::from_utf8_lossy(&out.stdout).trim().to_string();
    (out.status.success() && !id.is_empty()).then_some(id)
}

/// chela#316: reply dirs older than this are removed on the next send. `await_reply` has
/// no upper timeout, so a reply still pending after 24 h loses its dir.
pub(crate) const REPLY_MAX_AGE_SECS: u64 = 86_400;
/// chela#316: at most this many reply dirs are kept per agent scope ...
pub(crate) const REPLY_KEEP: usize = 256;
/// ... except that a dir younger than this is never removed to meet the cap.
pub(crate) const REPLY_MIN_AGE_SECS: u64 = 3_600;

/// chela#131 A3 (C4) / v3: one agent's reply scope, `<mailbox root>/<agent id>` (the mailbox
/// root is `.../ping-reply`), held as an open directory handle. It is opened from the stored
/// mailbox root one component at a time with `openat(O_DIRECTORY|O_NOFOLLOW|O_NONBLOCK)` (a
/// missing `<agent id>` is made with `mkdirat` first), so a symlinked, swapped or
/// non-directory `ping-reply` / `<agent id>` is refused. Every later create, listing and removal goes through this handle (`mkdirat`,
/// `fstatat`, `unlinkat`), never by path after the check.
pub(crate) struct ReplyScopeDir {
    #[cfg(unix)]
    fd: std::os::fd::OwnedFd,
    #[cfg(not(unix))]
    path: std::path::PathBuf,
}

#[cfg(unix)]
const SCOPE_DIR_FLAGS: libc::c_int =
    libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_NONBLOCK;

#[cfg(unix)]
fn c_name(name: &std::ffi::OsStr) -> std::io::Result<std::ffi::CString> {
    use std::os::unix::ffi::OsStrExt as _;
    std::ffi::CString::new(name.as_bytes()).map_err(|_| {
        std::io::Error::new(std::io::ErrorKind::InvalidInput, "name contains a NUL byte")
    })
}

/// `openat(dir, name)` as a directory without following a link; a missing one is made
/// first. `shown` is the name relative to the stored root, the only form errors carry.
#[cfg(unix)]
fn open_or_make_dir(
    dir: &std::os::fd::OwnedFd,
    name: &str,
    shown: &str,
) -> std::io::Result<std::os::fd::OwnedFd> {
    use std::os::fd::AsRawFd as _;
    let refuse = |error: std::io::Error| {
        let why = match error.raw_os_error() {
            Some(libc::ELOOP | libc::ENOTDIR) => "a symlink or not a directory — refused".into(),
            _ => error.to_string(),
        };
        std::io::Error::new(error.kind(), format!("{shown}: {why}"))
    };
    match crate::user_read::open_at(Some(dir), Path::new(name), SCOPE_DIR_FLAGS) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            let c = c_name(name.as_ref())?;
            // SAFETY: a live directory fd and a NUL-terminated name.
            if unsafe { libc::mkdirat(dir.as_raw_fd(), c.as_ptr(), 0o777) } != 0 {
                let error = std::io::Error::last_os_error();
                if error.kind() != std::io::ErrorKind::AlreadyExists {
                    return Err(refuse(error));
                }
            }
            crate::user_read::open_at(Some(dir), Path::new(name), SCOPE_DIR_FLAGS).map_err(refuse)
        }
        other => other.map_err(refuse),
    }
}

/// The entries of an open directory (no `.`/`..`), each with whether it is a real
/// directory (`fstatat(AT_SYMLINK_NOFOLLOW)`: a symlink is never a directory here).
#[cfg(unix)]
fn list_dir(dir: &std::os::fd::OwnedFd) -> std::io::Result<Vec<(std::ffi::OsString, bool)>> {
    use std::os::fd::AsRawFd as _;
    use std::os::unix::ffi::OsStrExt as _;
    // SAFETY: duplicating a live fd; the copy is owned by the DIR stream below.
    let dup = unsafe { libc::fcntl(dir.as_raw_fd(), libc::F_DUPFD_CLOEXEC, 0) };
    if dup < 0 {
        return Err(std::io::Error::last_os_error());
    }
    // SAFETY: `dup` is a fresh directory fd; on success the stream owns it.
    let stream = unsafe { libc::fdopendir(dup) };
    if stream.is_null() {
        let error = std::io::Error::last_os_error();
        // SAFETY: fdopendir failed, so `dup` is still ours to close.
        unsafe { libc::close(dup) };
        return Err(error);
    }
    // SAFETY: a live stream. The dup shares the offset with `dir`, so start from the top.
    unsafe { libc::rewinddir(stream) };
    let mut names = Vec::new();
    loop {
        // SAFETY: a live stream; the entry is read before the next readdir call.
        let entry = unsafe { libc::readdir(stream) };
        if entry.is_null() {
            break;
        }
        // SAFETY: `d_name` is NUL-terminated inside a live entry.
        let name = unsafe { std::ffi::CStr::from_ptr((*entry).d_name.as_ptr()) };
        if name.to_bytes() != b"." && name.to_bytes() != b".." {
            names.push(name.to_owned());
        }
    }
    // SAFETY: closes the stream and its fd exactly once.
    unsafe { libc::closedir(stream) };
    Ok(names
        .into_iter()
        .map(|name| {
            // SAFETY: an all-zero `stat` is a valid value for fstatat to overwrite.
            let mut st: libc::stat = unsafe { std::mem::zeroed() };
            // SAFETY: a live directory fd, a NUL-terminated name and a valid out-pointer.
            let rc = unsafe {
                libc::fstatat(
                    dir.as_raw_fd(),
                    name.as_ptr(),
                    &mut st,
                    libc::AT_SYMLINK_NOFOLLOW,
                )
            };
            let is_dir = rc == 0 && st.st_mode & libc::S_IFMT == libc::S_IFDIR;
            (
                std::ffi::OsStr::from_bytes(name.to_bytes()).to_os_string(),
                is_dir,
            )
        })
        .collect())
}

/// `unlinkat(dir, name, flags)`, its result checked.
#[cfg(unix)]
fn unlink_at(
    dir: &std::os::fd::OwnedFd,
    name: &std::ffi::CStr,
    flags: libc::c_int,
) -> std::io::Result<()> {
    use std::os::fd::AsRawFd as _;
    // SAFETY: a live directory fd and a NUL-terminated name.
    if unsafe { libc::unlinkat(dir.as_raw_fd(), name.as_ptr(), flags) } == 0 {
        Ok(())
    } else {
        Err(std::io::Error::last_os_error())
    }
}

/// Removes the directory `name` in `parent` and everything in it, through handles only:
/// each level is opened `O_NOFOLLOW`, a symlink inside is unlinked (never followed).
#[cfg(unix)]
fn remove_tree_at(
    parent: &std::os::fd::OwnedFd,
    name: &std::ffi::OsStr,
    depth: u8,
) -> std::io::Result<()> {
    if depth > 16 {
        return Err(std::io::Error::other("reply dir nested too deep"));
    }
    let dir = crate::user_read::open_at(Some(parent), Path::new(name), SCOPE_DIR_FLAGS)?;
    for (child, is_dir) in list_dir(&dir)? {
        if is_dir {
            remove_tree_at(&dir, &child, depth + 1)?;
        } else {
            unlink_at(&dir, &c_name(&child)?, 0)?;
        }
    }
    unlink_at(parent, &c_name(name)?, libc::AT_REMOVEDIR)
}

impl ReplyScopeDir {
    /// Opens (making it when missing) `<mailbox_root>/<agent_id>`. The mailbox root itself
    /// must already be a real directory (startup made it, chela#131 v3); it is opened
    /// `O_NOFOLLOW`, so a symlinked mailbox root is refused.
    pub(crate) fn open(mailbox_root: &Path, agent_id: &str) -> std::io::Result<Self> {
        validate_agent_id(agent_id)
            .map_err(|message| std::io::Error::new(std::io::ErrorKind::InvalidInput, message))?;
        #[cfg(unix)]
        {
            let root =
                crate::user_read::open_at(None, mailbox_root, SCOPE_DIR_FLAGS).map_err(|e| {
                    std::io::Error::new(e.kind(), format!("the {PING_REPLY_DIR} mailbox root: {e}"))
                })?;
            let shown = format!("{PING_REPLY_DIR}/{agent_id}");
            Ok(Self {
                fd: open_or_make_dir(&root, agent_id, &shown)?,
            })
        }
        #[cfg(not(unix))]
        {
            let path = reply_scope(mailbox_root, agent_id);
            std::fs::create_dir_all(&path)?;
            Ok(Self { path })
        }
    }

    /// A test seam: an existing directory used as the scope as it is.
    #[cfg(test)]
    pub(crate) fn open_existing(path: &Path) -> std::io::Result<Self> {
        #[cfg(unix)]
        {
            Ok(Self {
                fd: crate::user_read::open_at(None, path, SCOPE_DIR_FLAGS)?,
            })
        }
        #[cfg(not(unix))]
        {
            Ok(Self {
                path: path.to_path_buf(),
            })
        }
    }

    /// `mkdirat(scope, name)`: this send's reply dir.
    pub(crate) fn make_dir(&self, name: &str) -> std::io::Result<()> {
        #[cfg(unix)]
        {
            use std::os::fd::AsRawFd as _;
            let c = c_name(name.as_ref())?;
            // SAFETY: a live directory fd and a NUL-terminated name.
            if unsafe { libc::mkdirat(self.fd.as_raw_fd(), c.as_ptr(), 0o777) } == 0 {
                Ok(())
            } else {
                Err(std::io::Error::last_os_error())
            }
        }
        #[cfg(not(unix))]
        {
            std::fs::create_dir(self.path.join(name))
        }
    }

    /// Removes the EMPTY reply dir `name` (a failed send's), through the handle.
    pub(crate) fn remove_empty_dir(&self, name: &str) -> std::io::Result<()> {
        #[cfg(unix)]
        {
            unlink_at(&self.fd, &c_name(name.as_ref())?, libc::AT_REMOVEDIR)
        }
        #[cfg(not(unix))]
        {
            std::fs::remove_dir(self.path.join(name))
        }
    }

    /// `(name, is a real directory)` for every entry of the scope.
    fn entries(&self) -> std::io::Result<Vec<(std::ffi::OsString, bool)>> {
        #[cfg(unix)]
        {
            list_dir(&self.fd)
        }
        #[cfg(not(unix))]
        {
            Ok(std::fs::read_dir(&self.path)?
                .flatten()
                .map(|e| (e.file_name(), e.file_type().is_ok_and(|t| t.is_dir())))
                .collect())
        }
    }

    /// Removes the directory `name` and its content, through the handle.
    fn remove_tree(&self, name: &std::ffi::OsStr) -> std::io::Result<()> {
        #[cfg(unix)]
        {
            remove_tree_at(&self.fd, name, 0)
        }
        #[cfg(not(unix))]
        {
            std::fs::remove_dir_all(self.path.join(name))
        }
    }
}

/// chela#316: removes stale reply dirs under ONE agent's scope
/// (`<stored mailbox root>/<agent>`, chela#131 A3/v3: through its verified
/// handle, never by path) and returns how many were removed. Only real
/// directories named like [`send_uuid`] are candidates; files, symlinks and other names
/// are never touched. Age comes from the name, not the mtime. Pass 1 removes dirs older
/// than [`REPLY_MAX_AGE_SECS`]; pass 2 removes the oldest above [`REPLY_KEEP`] while they
/// are at least [`REPLY_MIN_AGE_SECS`] old. Best effort: a failed listing or removal is
/// skipped.
pub(crate) fn sweep_reply_dirs(scope: &ReplyScopeDir, now_secs: u64) -> usize {
    let Ok(entries) = scope.entries() else {
        return 0;
    };
    let mut dirs: Vec<(u64, std::ffi::OsString)> = entries
        .into_iter()
        .filter(|(_, is_dir)| *is_dir)
        .filter_map(|(name, _)| Some((reply_dir_secs(name.to_str()?)?, name)))
        .collect();
    let age = |secs: u64| now_secs.saturating_sub(secs);
    let mut removed = 0;
    let mut remove = |name: &std::ffi::OsString| {
        removed += usize::from(scope.remove_tree(name).is_ok());
    };
    dirs.retain(|(secs, name)| {
        let old = age(*secs) > REPLY_MAX_AGE_SECS;
        if old {
            remove(name);
        }
        !old
    });
    dirs.sort();
    let excess = dirs.len().saturating_sub(REPLY_KEEP);
    for (secs, name) in dirs.iter().take(excess) {
        if age(*secs) < REPLY_MIN_AGE_SECS {
            break;
        }
        remove(name);
    }
    removed
}

/// The `<secs>` of a [`send_uuid`]-shaped name (`<secs>-<hex>-<pid>`), else `None`.
fn reply_dir_secs(name: &str) -> Option<u64> {
    let mut parts = name.splitn(3, '-');
    let (secs, hex, pid) = (parts.next()?, parts.next()?, parts.next()?);
    let digits = |s: &str| !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit());
    let hex_ok = !hex.is_empty() && hex.bytes().all(|b| b.is_ascii_hexdigit());
    (digits(secs) && hex_ok && digits(pid)).then(|| secs.parse().ok())?
}

/// chela#309: named-buffer tmux delivery (load + bracketed paste), checked at every step.
/// The Enter is the caller's, so a failed Enter after a good paste is reported as such.
///
/// The sequence mirrors `inject_into_tmux` (chela#302) with the R2 hardening:
/// a NAMED per-send buffer (`chela-send-{uuid}` + `paste-buffer -d`) instead
/// of the shared buffer, and every command's exit status gates the next. Any
/// failure returns `delivered:false` naming the step AND the target, so
/// log-only consumers see where and to whom without the JSON envelope.
pub(crate) fn tmux_deliver_named(target: &str, text: &str, uuid: &str) -> Result<(), String> {
    let buf = format!("chela-send-{uuid}");
    let mut load_cmd = tmux_command().map_err(|_| TMUX_REFUSED.to_string())?;
    let load = load_cmd
        .args(["load-buffer", "-b", &buf, "-"])
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn()
        .map_err(|_| {
            format!("tmux load-buffer failed to spawn (target {target}) — is tmux installed?")
        })
        .and_then(|mut child| {
            use std::io::Write as _;
            let write = child
                .stdin
                .take()
                .ok_or_else(|| format!("tmux load-buffer stdin unavailable (buffer {buf})"))
                .and_then(|mut piped| {
                    piped
                        .write_all(text.as_bytes())
                        .map_err(|e| format!("tmux load-buffer write failed (buffer {buf}): {e}"))
                });
            // The stdin handle must be DROPPED before wait(): `load-buffer -`
            // reads until EOF, and a still-open pipe means tmux never exits —
            // a deadlock this closure's shape exists to prevent.
            write?;
            child
                .wait()
                .map_err(|e| format!("tmux load-buffer wait failed (buffer {buf}): {e}"))
        });
    let load = load?;
    if !load.success() {
        return Err(format!(
            "tmux load-buffer exited non-zero (buffer {buf}, target {target})"
        ));
    }

    let paste = tmux_command()
        .map_err(|_| TMUX_REFUSED.to_string())?
        .args(["paste-buffer", "-p", "-d", "-b", &buf, "-t", target])
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status()
        .map_err(|_| format!("tmux paste-buffer failed to run (target {target})"))?;
    if !paste.success() {
        // `-d` only deletes on a successful paste; a failed one can leak the
        // named buffer. Best-effort cleanup — never masks the real error.
        if let Ok(mut cleanup) = tmux_command() {
            let _ = cleanup
                .args(["delete-buffer", "-b", &buf])
                .stdout(std::process::Stdio::null())
                .stderr(std::process::Stdio::null())
                .status();
        }
        return Err(format!(
            "tmux paste-buffer failed (buffer {buf}, target {target}) — session may have disappeared"
        ));
    }

    Ok(())
}

/// chela#309: a per-send unique id — buffer name and reply dir in one, so a
/// delivery and its reply path are correlatable from the tool result alone.
pub(crate) fn send_uuid() -> String {
    let t = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default();
    format!(
        "{}-{:x}-{}",
        t.as_secs(),
        t.subsec_nanos(),
        std::process::id()
    )
}

/// chela#131 fix (Amendment A1): the reply scope name allowlist: `[A-Za-z0-9._-]{1,64}`,
/// and never `.` or `..`. Anything else would widen or move the per-agent scope.
pub(crate) fn validate_agent_id(id: &str) -> Result<(), String> {
    let allowed = |b: u8| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-');
    if !id.is_empty() && id.len() <= 64 && id != "." && id != ".." && id.bytes().all(allowed) {
        return Ok(());
    }
    Err(format!(
        "CHELA_AGENT_ID {id:?} is not a reply scope name (allowed: [A-Za-z0-9._-]{{1,64}}, not `.` or `..`)"
    ))
}

/// chela#131 fix: the scope name from `CHELA_AGENT_ID`: absent is `chela` (the ping-reply
/// default), non-UTF-8 is refused (never silently defaulted), and any invalid value is
/// refused by [`validate_agent_id`].
pub(crate) fn agent_id_from_env() -> Result<String, String> {
    match std::env::var("CHELA_AGENT_ID") {
        Ok(id) => {
            validate_agent_id(&id)?;
            Ok(id)
        }
        Err(std::env::VarError::NotPresent) => Ok("chela".to_string()),
        Err(std::env::VarError::NotUnicode(_)) => Err(
            "CHELA_AGENT_ID is not valid UTF-8 — refused: the reply scope cannot be named"
                .to_string(),
        ),
    }
}

/// The last component of the ping-reply mailbox root (`<HOME>/.task-state/ping-reply`, the
/// cross-tool `/ping` convention; chela#131 v3).
pub(crate) const PING_REPLY_DIR: &str = "ping-reply";

/// chela#131 v3 (mailbox-root-single-source): the one definition of the reply scope path,
/// `<mailbox_root>/<agent id>`. `agent_send` creates its reply dirs here (`<scope>/<uuid>`)
/// and `await_reply` confines to the same scope; both take the mailbox root from the
/// executor's confinement (`mailbox_root()`), never from HOME or CHELA_HOME.
pub(crate) fn reply_scope(mailbox_root: &std::path::Path, agent_id: &str) -> std::path::PathBuf {
    mailbox_root.join(agent_id)
}

/// Parsed top-level fields of one agent YAML. See the module docs for the
/// subset contract.
#[derive(Debug, Clone)]
struct AgentYaml {
    id: String,
    name: Option<String>,
    role: Option<String>,
    tmux_session: String,
    platform: Option<String>,
}

/// Load every parseable `*.yaml` / `*.yml` in `dir`, keyed by `tmux_session`.
/// Missing dir, unreadable entries, and unparseable files are skipped —
/// enrichment is optional by contract (agent_list works with zero YAMLs).
fn load_agent_yamls(dir: &Path) -> HashMap<String, AgentYaml> {
    let mut map = HashMap::new();
    let Ok(entries) = std::fs::read_dir(dir) else {
        return map;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        let is_yaml = path
            .extension()
            .and_then(|e| e.to_str())
            .is_some_and(|e| e == "yaml" || e == "yml");
        if is_yaml {
            if let Some(yaml) = parse_agent_yaml(&path) {
                map.insert(yaml.tmux_session.clone(), yaml);
            }
        }
    }
    map
}

fn parse_agent_yaml(path: &Path) -> Option<AgentYaml> {
    let content = std::fs::read_to_string(path).ok()?;
    let id = extract_yaml_field(&content, "id")?;
    let tmux_session = extract_yaml_field(&content, "tmux_session").unwrap_or_else(|| id.clone());
    Some(AgentYaml {
        id,
        name: extract_yaml_field(&content, "name"),
        role: extract_yaml_field(&content, "role"),
        tmux_session,
        platform: extract_yaml_field(&content, "preferred_platform"),
    })
}

/// Strip a trailing `# comment` from a YAML scalar. Only a `#` that begins a
/// comment — preceded by whitespace or at value start, and OUTSIDE quotes —
/// starts a comment; `#` inside quotes or glued to the value (`v#x`) is data.
fn strip_yaml_comment(value: &str) -> &str {
    let bytes = value.as_bytes();
    let mut in_single = false;
    let mut in_double = false;
    for (i, &b) in bytes.iter().enumerate() {
        match b {
            b'\'' if !in_double => in_single = !in_single,
            b'"' if !in_single => in_double = !in_double,
            b'#' if !in_single && !in_double => {
                let boundary = i == 0 || bytes[i - 1].is_ascii_whitespace();
                if boundary {
                    return value[..i].trim_end();
                }
            }
            _ => {}
        }
    }
    value
}

/// Extract a top-level scalar `key: value` field (see module docs for the
/// subset contract). Unquoted, `'single'`, and `"double"` quoted values are
/// supported; trailing comments are stripped; empty values are absent.
fn extract_yaml_field(content: &str, key: &str) -> Option<String> {
    for line in content.lines() {
        // TOP-LEVEL ONLY: match `key:` at column 0, never after indentation.
        // The subset contract (module docs) promises nested content under a
        // different parent key can never alias these routing fields — a nested
        // `metadata:\n  tmux_session: other` must not hijack an id-addressed
        // send. trim_start() would make that promise false.
        if !line.starts_with(key) {
            continue;
        }
        let Some(rest) = line.strip_prefix(key) else {
            continue;
        };
        let Some(value) = rest.strip_prefix(':') else {
            continue;
        };
        let v = strip_yaml_comment(value.trim())
            .trim()
            .trim_matches('\'')
            .trim_matches('"');
        if !v.is_empty() {
            return Some(v.to_string());
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    /// chela#294: the agents/ping tmux child drops the supervisor's one-shot grant.
    #[test]
    #[cfg(unix)]
    fn agent_tmux_children_drop_the_grant() {
        FORCE_UNSUPPORTED.with(|f| f.set(false));
        let cmd = tmux_command().expect("supported path hands out a command");
        assert!(cmd
            .get_envs()
            .any(|(key, value)| key == "CHELA_IRREVERSIBLE_GRANT" && value.is_none()));
    }

    /// chela#389: the agents/ping tmux child drops provider keys.
    #[test]
    #[cfg(unix)]
    fn agent_tmux_children_drop_provider_keys() {
        let _guard = crate::test_env_lock();
        FORCE_UNSUPPORTED.with(|f| f.set(false));
        std::env::set_var("ZAI_B389_API_KEY", "sk-test-dummy");
        std::env::set_var("ANTHROPIC_B389_PROBE", "sk-test-dummy");
        std::env::set_var("B389_CONTROL", "kept");
        let cmd = tmux_command().expect("supported path hands out a command");
        std::env::remove_var("ZAI_B389_API_KEY");
        std::env::remove_var("ANTHROPIC_B389_PROBE");
        std::env::remove_var("B389_CONTROL");
        let removed: Vec<String> = cmd
            .get_envs()
            .filter(|(_, v)| v.is_none())
            .map(|(k, _)| k.to_string_lossy().into_owned())
            .collect();
        for key in ["ZAI_B389_API_KEY", "OPENAI_API_KEY", "ANTHROPIC_B389_PROBE"] {
            assert!(removed.iter().any(|r| r == key), "{key} reached tmux");
        }
        assert!(!removed.iter().any(|r| r == "B389_CONTROL"));
    }

    // Every tmux-touching test holds `crate::test_env_lock()`: they share one
    // process-wide env with lib.rs's agent_send tests, whose private server
    // (chela#638) points TMUX_TMPDIR elsewhere for the life of a test.

    fn tmux_available() -> bool {
        std::process::Command::new("tmux")
            .arg("display-message")
            .arg("-p")
            .arg("#{session_name}")
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .status()
            .map(|s| s.success())
            .unwrap_or(false)
    }

    /// A UNIQUE session name: tmux `-t` does prefix matching, so a test
    /// session must never be a prefix of another live session's name (nor
    /// vice versa) — otherwise `has-session -t` can answer for the wrong
    /// session. The fixed suffix keeps names distinct from every real agent.
    fn unique_session(label: &str) -> String {
        let t = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default();
        format!(
            "chela-agents-test-{label}-{}-{}",
            t.as_secs(),
            t.subsec_nanos()
        )
    }

    fn create_session(name: &str) {
        let ok = std::process::Command::new("tmux")
            .args([
                "new-session",
                "-d",
                "-s",
                name,
                "-x",
                "80",
                "-y",
                "24",
                "sleep",
                "300",
            ])
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .status()
            .map(|s| s.success())
            .unwrap_or(false);
        assert!(ok, "failed to create tmux test session {name}");
    }

    fn kill_session(name: &str) {
        let _ = std::process::Command::new("tmux")
            .args(["kill-session", "-t", name])
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .status();
    }

    fn temp_dir(label: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "chela-agents-{label}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).expect("temp dir");
        dir
    }

    // ---- pure-function tests (no tmux, no filesystem) ----

    #[test]
    fn classify_platform_matches_command_families() {
        assert_eq!(classify_platform("chela"), "chela");
        assert_eq!(classify_platform("Claude"), "claude_code");
        assert_eq!(classify_platform("CODEX"), "codex");
        assert_eq!(classify_platform("vim"), "unknown");
        assert_eq!(classify_platform(""), "unknown");
    }

    #[test]
    fn extract_yaml_field_reads_the_documented_subset() {
        let doc = "# leading comment\nid: dev-claude\nname: \"Dev Claude\"  # trailing\n\
                   role: 'Implementation'\ntmux_session: dev-claude\npreferred_platform: claude\n\n";
        assert_eq!(extract_yaml_field(doc, "id").as_deref(), Some("dev-claude"));
        assert_eq!(
            extract_yaml_field(doc, "name").as_deref(),
            Some("Dev Claude")
        );
        assert_eq!(
            extract_yaml_field(doc, "role").as_deref(),
            Some("Implementation")
        );
        assert_eq!(
            extract_yaml_field(doc, "tmux_session").as_deref(),
            Some("dev-claude")
        );
        assert_eq!(
            extract_yaml_field(doc, "preferred_platform").as_deref(),
            Some("claude")
        );
    }

    #[test]
    fn extract_yaml_field_ignores_nested_keys_entirely() {
        // The subset contract's security claim: a nested map under a
        // DIFFERENT parent key must never alias a routing field. A YAML
        // planted in the agents dir with `metadata:\n  tmux_session: victim`
        // must not redirect an id-addressed send (found by two review agents
        // independently — trim_start() made the documented promise false).
        let doc = "id: real-agent\ntmux_session: real-sess\nmetadata:\n  id: attacker\n  tmux_session: victim-session\n";
        assert_eq!(extract_yaml_field(doc, "id").as_deref(), Some("real-agent"));
        assert_eq!(
            extract_yaml_field(doc, "tmux_session").as_deref(),
            Some("real-sess")
        );
    }

    #[test]
    fn extract_yaml_field_handles_missing_and_malformed() {
        // Missing key, empty value, and a key that is only a PREFIX of the
        // line's leading token must all read as absent.
        let doc = "empty:\nother:\nidx-ray: not-the-key-id\nid: real\n";
        assert_eq!(extract_yaml_field(doc, "missing"), None);
        assert_eq!(extract_yaml_field(doc, "empty"), None);
        assert_eq!(extract_yaml_field(doc, "id").as_deref(), Some("real"));
        assert_eq!(extract_yaml_field("", "id"), None);
    }

    #[test]
    fn parse_agent_yaml_defaults_tmux_session_to_id() {
        let dir = temp_dir("yaml-default");
        std::fs::write(dir.join("a.yaml"), "id: dev-x\nname: Dev X\n").expect("write yaml");
        let yaml = parse_agent_yaml(&dir.join("a.yaml")).expect("parses");
        assert_eq!(yaml.id, "dev-x");
        assert_eq!(yaml.tmux_session, "dev-x");
        assert_eq!(yaml.name.as_deref(), Some("Dev X"));
        assert_eq!(yaml.role, None);

        // No `id:` → not a usable agent YAML at all.
        std::fs::write(dir.join("b.yaml"), "name: No Id\n").expect("write yaml");
        assert!(parse_agent_yaml(&dir.join("b.yaml")).is_none());
    }

    #[test]
    fn load_agent_yamls_skips_non_yaml_and_keys_by_session() {
        let dir = temp_dir("yaml-load");
        std::fs::write(
            dir.join("one.yaml"),
            "id: agent-one\ntmux_session: sess-one\n",
        )
        .expect("write");
        std::fs::write(
            dir.join("two.yml"),
            "id: agent-two\ntmux_session: sess-two\n",
        )
        .expect("write");
        std::fs::write(dir.join("notes.txt"), "not yaml\n").expect("write");

        let map = load_agent_yamls(&dir);
        assert_eq!(map.len(), 2, "txt skipped, yaml+yml both loaded");
        assert!(map.contains_key("sess-one"));
        assert!(map.contains_key("sess-two"));

        let missing = load_agent_yamls(&dir.join("does-not-exist"));
        assert!(missing.is_empty(), "missing dir is not an error");
    }

    /// chela#316 rule 1: tmux address syntax is refused with the fixed error.
    #[test]
    fn check_target_refuses_address_syntax() {
        for t in [
            "h:s", "s:0.1", "=s", "-Lsock", "a b", "a/b", "u@h", "a\u{7}b", "a\\b", "a\tb", "$1",
            "%3", "x$y",
        ] {
            assert_eq!(
                check_target(t),
                Err(format!(
                    "target '{}' refused — {TARGET_SYNTAX_REFUSED}",
                    t.escape_debug()
                )),
                "{t:?}"
            );
        }
        assert_eq!(
            check_target("a\u{7}b").unwrap_err(),
            format!("target 'a\\u{{7}}b' refused — {TARGET_SYNTAX_REFUSED}")
        );
        for t in ["dev-claude", "gg.v2", "chela_1"] {
            assert_eq!(check_target(t), Ok(()), "{t}");
        }
    }

    /// chela#1307 A + D2 rule 2: the self predicate, row by row.
    #[test]
    fn self_ids_owns_table() {
        let parent = SelfIds {
            agent_id: "me".into(),
            session: Some("mine".into()),
            pane: Some("%3".into()),
            child: false,
        };
        let child = SelfIds {
            child: true,
            ..SelfIds {
                agent_id: "kid".into(),
                session: Some("mine".into()),
                pane: Some("%3".into()),
                child: false,
            }
        };
        let no_pane = SelfIds {
            agent_id: "me".into(),
            session: None,
            pane: None,
            child: false,
        };
        let rows: [(&SelfIds, &str, &str, Option<&str>, bool); 9] = [
            (&parent, "me", "other", None, true),
            (&parent, "mine", "mine", None, true),
            (&parent, "other", "other", Some("%3"), true),
            (&parent, "other", "other", Some("%4"), false),
            (&parent, "other", "other", None, false),
            (&child, "mine", "mine", None, false),
            (&child, "other", "other", Some("%3"), false),
            (&child, "kid", "other", None, true),
            (&no_pane, "other", "other", Some(""), false),
        ];
        for (i, (ids, target, session, pane, want)) in rows.into_iter().enumerate() {
            assert_eq!(ids.owns(target, session, pane), want, "row {}", i + 1);
        }
    }

    /// chela#1307 B: one line out, whatever control characters go in.
    #[test]
    fn one_line_flattens_every_control_char() {
        assert_eq!(
            one_line("a\r/proactive resume\n\x1b[201~b"),
            "a /proactive resume  [201~b"
        );
        assert_eq!(one_line("x\u{0}y\u{7f}z\u{85}w"), "x y z w");
        assert!(matches!(
            one_line("plain ไทย"),
            std::borrow::Cow::Borrowed("plain ไทย")
        ));
    }

    fn reply_names(scope: &Path) -> Vec<String> {
        let mut names: Vec<String> = std::fs::read_dir(scope)
            .expect("scope")
            .flatten()
            .map(|e| e.file_name().to_string_lossy().into_owned())
            .collect();
        names.sort();
        names
    }

    /// chela#316 R2: age pass, cap pass, and nothing foreign touched.
    #[test]
    fn sweep_reply_dirs_removes_old_and_caps() {
        let scope = temp_dir("sweep");
        let outside = temp_dir("sweep-outside");
        let now: u64 = 2_000_000_000;
        std::fs::create_dir(scope.join(format!("{}-a-1", now - 90_000))).expect("old");
        for i in 0..300u64 {
            std::fs::create_dir(scope.join(format!("{}-b-1", now - 7_200 - i))).expect("mid");
        }
        for i in 0..5u64 {
            std::fs::create_dir(scope.join(format!("{}-c{i}-1", now - 10))).expect("fresh");
        }
        std::fs::write(scope.join("notes.txt"), "keep").expect("file");
        std::fs::create_dir(scope.join("junk")).expect("junk");
        std::fs::write(scope.join(format!("{}-f-1", now - 90_000)), "file").expect("file");
        std::fs::create_dir(outside.join("inner")).expect("target");
        #[cfg(unix)]
        std::os::unix::fs::symlink(&outside, scope.join("9-a-1")).expect("symlink");

        let handle = ReplyScopeDir::open_existing(&scope).expect("scope handle");
        assert_eq!(sweep_reply_dirs(&handle, now), 1 + 49);

        let names = reply_names(&scope);
        assert!(
            !names.contains(&format!("{}-a-1", now - 90_000)),
            "old gone"
        );
        for i in 0..5u64 {
            assert!(
                names.contains(&format!("{}-c{i}-1", now - 10)),
                "fresh kept"
            );
        }
        // The 49 oldest of the 300 went (ages 7200+251 .. 7200+299).
        assert!(names.contains(&format!("{}-b-1", now - 7_200 - 250)));
        assert!(!names.contains(&format!("{}-b-1", now - 7_200 - 251)));
        for keep in ["notes.txt", "junk", "9-a-1"] {
            assert!(names.contains(&keep.to_string()), "{keep}");
        }
        assert!(names.contains(&format!("{}-f-1", now - 90_000)), "a file");
        assert!(outside.join("inner").is_dir(), "symlink target untouched");
        let matching = names
            .iter()
            .filter(|n| scope.join(n).is_dir() && n.ends_with("-1") && n.contains('-'))
            .filter(|n| !n.starts_with("9-"))
            .count();
        assert_eq!(matching, REPLY_KEEP);
        // A second sweep finds nothing to do; a missing scope has no handle to sweep.
        assert_eq!(sweep_reply_dirs(&handle, now), 0);
        assert!(ReplyScopeDir::open_existing(&scope.join("missing")).is_err());
    }

    /// chela#131 A3 (C4): the scope is held by handle, not path. A symlinked `ping-reply` is
    /// refused and nothing is made through it; once open, swapping the scope's path for a
    /// link to an outside dir moves neither the create nor the sweep.
    #[cfg(unix)]
    #[test]
    fn reply_scope_dir_is_held_by_handle_not_path() {
        let base = temp_dir("scope-handle");
        let root = base.join("ts");
        let outside = base.join("outside");
        std::fs::create_dir_all(&root).expect("root");
        std::fs::create_dir_all(&outside).expect("outside");
        let now: u64 = 2_000_000_000;
        let old = format!("{}-a-1", now - 90_000);
        std::fs::create_dir(outside.join(&old)).expect("outside old dir");
        // chela#131 v3: the mailbox root itself is `.../ping-reply`, opened O_NOFOLLOW.
        let mailbox = root.join("ping-reply");
        std::os::unix::fs::symlink(&outside, &mailbox).expect("link");
        let err = ReplyScopeDir::open(&mailbox, "agent")
            .err()
            .expect("a symlinked ping-reply is refused");
        assert!(
            err.to_string().contains("the ping-reply mailbox root"),
            "{err}"
        );
        assert!(!outside.join("agent").exists(), "nothing made through it");
        std::fs::remove_file(&mailbox).expect("unlink");
        std::fs::create_dir(&mailbox).expect("real mailbox root");

        let scope = ReplyScopeDir::open(&mailbox, "agent").expect("real scope");
        let real = root.join("ping-reply/agent");
        std::fs::create_dir(real.join(format!("{}-b-1", now - 90_000))).expect("stale");
        std::fs::rename(&real, base.join("moved")).expect("move away");
        std::os::unix::fs::symlink(&outside, &real).expect("swap in a link");
        let fresh = format!("{}-ab-1", now - 10);
        scope.make_dir(&fresh).expect("mkdirat");
        assert!(
            base.join("moved").join(&fresh).is_dir(),
            "made in the held dir"
        );
        assert!(!outside.join(&fresh).exists(), "never through the link");
        assert_eq!(sweep_reply_dirs(&scope, now), 1);
        assert!(!base.join(format!("moved/{}-b-1", now - 90_000)).exists());
        assert!(outside.join(&old).is_dir(), "the outside dir is untouched");
        scope.remove_empty_dir(&fresh).expect("unlinkat");
        assert!(!base.join("moved").join(&fresh).exists());
        let _ = std::fs::remove_dir_all(&base);
    }

    /// The sweep's name grammar is the one `send_uuid` produces, so a format change there
    /// cannot silently stop the sweep.
    #[test]
    fn reply_dir_secs_parses_send_uuid() {
        let before = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("clock")
            .as_secs();
        let secs = reply_dir_secs(&send_uuid()).expect("send_uuid is sweepable");
        assert!(secs == before || secs == before + 1, "{secs} vs {before}");
    }

    /// An empty `TMUX_PANE` / `CHELA_PARENT_CALL_ID` reads as unset.
    #[test]
    fn self_ids_current_treats_empty_env_as_unset() {
        let _lock = crate::test_env_lock();
        let _no_server = crate::PrivateTmux::no_server();
        let _pane = crate::TestEnvVar::set("TMUX_PANE", "");
        let _parent = crate::TestEnvVar::set("CHELA_PARENT_CALL_ID", "");
        let ids = SelfIds::current("x");
        assert_eq!(
            (ids.agent_id.as_str(), ids.session, ids.pane, ids.child),
            ("x", None, None, false)
        );
        let _pane = crate::TestEnvVar::set("TMUX_PANE", "%7");
        let _parent = crate::TestEnvVar::set("CHELA_PARENT_CALL_ID", "toolu_1");
        let ids = SelfIds::current("x");
        assert_eq!((ids.pane.as_deref(), ids.child), (Some("%7"), true));
    }

    /// chela#316 R2: the cap never removes a dir younger than REPLY_MIN_AGE_SECS, and a
    /// name from the future (clock behind) reads as age 0.
    #[test]
    fn sweep_reply_dirs_keeps_young_dirs_over_the_cap() {
        let scope = temp_dir("sweep-young");
        let now: u64 = 2_000_000_000;
        for i in 0..300u64 {
            std::fs::create_dir(scope.join(format!("{}-{i:x}-7", now - 60))).expect("dir");
        }
        std::fs::create_dir(scope.join(format!("{}-a-7", now + 500))).expect("future");
        let handle = ReplyScopeDir::open_existing(&scope).expect("scope handle");
        assert_eq!(sweep_reply_dirs(&handle, now), 0);
        assert_eq!(reply_names(&scope).len(), 301);
        // Malformed names are never candidates, however old they look.
        for bad in ["1-a-", "1--1", "-a-1", "1-g-1", "1-a-1-2", "x-a-1", "1-a-x"] {
            std::fs::create_dir(scope.join(bad)).expect("bad");
        }
        assert_eq!(sweep_reply_dirs(&handle, now), 0);
        assert_eq!(reply_names(&scope).len(), 308);
    }

    /// Backstop for chela#1307 C (the spawn tests in bash.rs prove the behaviour): both
    /// model-controlled spawns detach their session, and none keeps `process_group(0)`,
    /// which would make the child a group leader and `setsid` fail with EPERM.
    #[test]
    fn model_children_detach_their_session() {
        for (name, src, call) in [
            (
                "bash.rs",
                include_str!("bash.rs"),
                "pre_exec(detach_session)",
            ),
            (
                "monitor.rs",
                include_str!("monitor.rs"),
                "command.pre_exec(crate::bash::detach_session)",
            ),
        ] {
            let prod = src
                .split("\n#[cfg(test)]\nmod tests {")
                .next()
                .unwrap_or(src);
            assert_eq!(prod.matches("process_group(0)").count(), 0, "{name}");
            assert_eq!(prod.matches(call).count(), 1, "{name}");
        }
    }

    // ---- tmux-integration tests (skipped without a server) ----

    #[test]
    fn list_agents_without_tmux_reports_none_available() {
        let _lock = crate::test_env_lock();
        // chela#638: a controlled EMPTY socket, never the default one — an
        // ambient server's sessions would otherwise be listed and captured.
        let _no_server = crate::PrivateTmux::no_server();
        assert!(!tmux_available(), "no server behind the private socket");
        let agents = list_agents(None);
        assert!(agents.is_empty(), "no server → empty list, not panic");
    }

    #[test]
    fn resolve_and_delivery_paths_on_a_live_test_session() {
        let _lock = crate::test_env_lock();
        let Some(_tmux) = crate::PrivateTmux::start() else {
            eprintln!("SKIP: tmux not installed — resolve/live-path tests");
            return;
        };
        let name = unique_session("resolve");
        create_session(&name);

        // Resolution: exact live name resolves to itself.
        assert_eq!(
            resolve_session(&name, None),
            Some(name.clone()),
            "live exact session must resolve"
        );

        // Resolution: a prefix of the live name must NOT resolve.
        assert_eq!(
            resolve_session(&name[..name.len() - 1], None),
            None,
            "prefix must not resolve (exact-match contract)"
        );

        // Pane target + command shapes used by delivery.
        assert!(pane_target(&name).is_some());
        assert_eq!(pane_command(&name).as_deref(), Some("sleep"));

        // Enrichment: YAML maps this agent id → the live session.
        let dir = temp_dir("resolve-yaml");
        std::fs::write(
            dir.join("resolve.yaml"),
            format!("id: resolver-agent\ntmux_session: {name}\npreferred_platform: chela\n"),
        )
        .expect("write yaml");
        assert_eq!(
            resolve_session("resolver-agent", Some(&dir)),
            Some(name.clone()),
            "YAML id must resolve to its live session"
        );

        // Dead sessions never resolve, via both paths.
        let dead = unique_session("dead");
        assert_eq!(resolve_session(&dead, None), None);
        let dir2 = temp_dir("dead-yaml");
        std::fs::write(
            dir2.join("dead.yaml"),
            format!("id: dead-agent\ntmux_session: {dead}\n"),
        )
        .expect("write yaml");
        assert_eq!(
            resolve_session("dead-agent", Some(&dir2)),
            None,
            "YAML id with a dead session must not resolve"
        );

        // has-session negative (S7's underlying probe).
        assert!(!tmux_has_session(&dead));

        kill_session(&name);
    }

    #[test]
    fn list_agents_enriches_a_live_session_from_yaml() {
        let _lock = crate::test_env_lock();
        let Some(_tmux) = crate::PrivateTmux::start() else {
            eprintln!("SKIP: tmux not installed — enrichment test");
            return;
        };
        let name = unique_session("enrich");
        create_session(&name);

        let dir = temp_dir("enrich-yaml");
        std::fs::write(
            dir.join("enrich.yaml"),
            format!(
                "id: enrich-agent\nname: Enrich Agent\nrole: Tester\n\
                 tmux_session: {name}\npreferred_platform: claude\n"
            ),
        )
        .expect("write yaml");

        let agents = list_agents(Some(&dir));
        let me = agents
            .iter()
            .find(|a| a.session == name)
            .expect("live test session must be listed");
        assert_eq!(me.id, "enrich-agent");
        assert_eq!(me.name.as_deref(), Some("Enrich Agent"));
        assert_eq!(me.role.as_deref(), Some("Tester"));
        assert_eq!(me.command, "sleep");
        // classify_platform("sleep") = unknown → YAML preferred_platform used.
        assert_eq!(me.platform, "claude");
        // The blank `sleep` pane is deterministically idle — assert the flag
        // end-to-end through list_agents, not just tmux_is_idle in isolation.
        assert!(me.idle, "blank pane must read as idle in the roster");

        // Unenriched live session: id falls back to the session name.
        let plain = unique_session("plain");
        create_session(&plain);
        let agents = list_agents(Some(&dir));
        let me = agents
            .iter()
            .find(|a| a.session == plain)
            .expect("plain session listed");
        assert_eq!(me.id, plain);
        assert_eq!(me.name, None);
        assert_eq!(me.platform, "unknown");

        kill_session(&name);
        kill_session(&plain);
    }

    #[test]
    fn idle_detection_reads_the_pane_last_line() {
        let _lock = crate::test_env_lock();
        let Some(_tmux) = crate::PrivateTmux::start() else {
            eprintln!("SKIP: tmux not installed — idle test");
            return;
        };

        // Case 1 — blank pane: a `sleep` pane emits nothing; empty capture is
        // the "nothing running" signal and must read as idle.
        let blank = unique_session("idle-blank");
        create_session(&blank);
        assert!(tmux_is_idle(&blank), "blank pane must read as idle");
        kill_session(&blank);

        // Case 2 — a last line ending in a prompt terminator (`>`): keystrokes
        // typed into a non-shell pane are echoed verbatim, so a line ending
        // `>` (no Enter) is exactly a prompt-looking last visible line.
        let typed = unique_session("idle-typed");
        create_session(&typed);
        let ok = std::process::Command::new("tmux")
            .args(["send-keys", "-t", &typed, "chela >"])
            .status()
            .map(|s| s.success())
            .unwrap_or(false);
        assert!(ok, "failed to seed prompt-looking line");
        assert!(
            tmux_is_idle(&typed),
            "`>`-terminated line must read as idle"
        );
        kill_session(&typed);

        // Case 3 — a real shell pane: bash executes the printf, then redraws
        // its own `$` prompt on the same line, so the trimmed capture ends
        // with the prompt terminator `$` — the common live-agent shape.
        let shell = unique_session("idle-prompt");
        let ok = std::process::Command::new("tmux")
            .args([
                "new-session",
                "-d",
                "-s",
                &shell,
                "-x",
                "80",
                "-y",
                "24",
                "bash",
            ])
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .status()
            .map(|s| s.success())
            .unwrap_or(false);
        assert!(ok, "failed to create bash test session");
        let sent = std::process::Command::new("tmux")
            .args(["send-keys", "-t", &shell, "printf 'shell> '", "Enter"])
            .status()
            .map(|s| s.success())
            .unwrap_or(false);
        assert!(sent, "failed to seed prompt line");
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
        while !tmux_is_idle(&shell) && std::time::Instant::now() < deadline {
            std::thread::sleep(std::time::Duration::from_millis(100));
        }
        assert!(
            tmux_is_idle(&shell),
            "`$`-terminated prompt must read as idle"
        );
        kill_session(&shell);
    }

    #[test]
    fn self_session_is_none_outside_tmux_env() {
        let _lock = crate::test_env_lock();
        let saved = std::env::var_os("TMUX");
        std::env::remove_var("TMUX");
        assert_eq!(self_session(), None, "no TMUX env → no self session");
        if let Some(v) = saved {
            std::env::set_var("TMUX", v);
        }
    }

    /// chela#1178 T4: with the gate forced to Unsupported, every agent helper
    /// refuses explicitly and launches nothing; the positive control shows the
    /// seam counts a real launch when supported, so zero is not a dead counter.
    #[test]
    fn agent_tmux_helpers_refuse_before_any_launch_when_unsupported() {
        // chela#131 A3: agent_send reads CHELA_AGENT_ID before the tmux gate, and another
        // test sets it to an invalid value; the env lock keeps that test out.
        let _lock = crate::test_env_lock();
        let launches = || TMUX_LAUNCHES.with(std::cell::Cell::get);
        let before = launches();
        // A drop guard, so a failed assertion cannot leak the forced state (chela#1216).
        struct Reset;
        impl Drop for Reset {
            fn drop(&mut self) {
                FORCE_UNSUPPORTED.with(|f| f.set(false));
            }
        }
        let _reset = Reset;
        FORCE_UNSUPPORTED.with(|f| f.set(true));
        // chela#131 A2: a stored root (a path that need not exist) reaches the tmux gate.
        let ts = std::env::temp_dir().join(format!("chela-a2-ts-{}", std::process::id()));
        let send = crate::run_agent_send(
            &serde_json::json!({"target": "peer", "message": "hi"}),
            4096,
            None,
            Some(&ts),
        );
        assert!(
            send.is_err_and(|e| e == TMUX_REFUSED),
            "send refuses explicitly"
        );
        let list = crate::run_agent_list(&serde_json::json!({}), 4096, None);
        assert!(
            list.is_err_and(|e| e == TMUX_REFUSED),
            "list refuses explicitly"
        );
        let status =
            crate::run_agent_status(&serde_json::json!({"target": "peer"}), 4096, None, None);
        assert!(
            status.is_err_and(|e| e == TMUX_REFUSED),
            "status refuses explicitly, not resolved:false"
        );
        let injected = crate::inject_into_tmux("peer", "hi");
        assert!(
            injected.starts_with("refused:") && injected.contains(TMUX_REFUSED),
            "{injected}"
        );
        assert!(!injected.contains("unknown session") && !injected.contains("unavailable"));
        assert_eq!(
            tmux_deliver_named("peer", "hi", "u").unwrap_err(),
            TMUX_REFUSED
        );
        assert!(self_session().is_none() && pane_target("peer").is_none());
        assert!(tmux_list_sessions().is_none() && tmux_pane_command("peer").is_none());
        assert!(!tmux_is_idle("peer"));
        assert_eq!(launches(), before, "a refusal launched nothing");
        FORCE_UNSUPPORTED.with(|f| f.set(false));
        #[cfg(unix)]
        {
            let _ = tmux_command().expect("supported path hands out a command");
            assert_eq!(launches(), before + 1);
        }
    }

    /// Backstop only (the behavioral test above proves the runtime gate): no
    /// production source builds a tmux command outside the one seam.
    #[test]
    fn tmux_commands_are_built_only_by_the_seam() {
        for (name, src) in [
            ("agents.rs", include_str!("agents.rs")),
            ("lib.rs", include_str!("lib.rs")),
        ] {
            // agents.rs: production plus its one cfg(test) probe sit before `mod tests`;
            // lib.rs: test-only helpers (private tmux server) start at its first cfg(test) item.
            let cut = if name == "agents.rs" {
                "\n#[cfg(test)]\nmod tests {"
            } else {
                "\n#[cfg(test)]\n"
            };
            let prod = src.split(cut).next().unwrap_or(src);
            let hits = prod.matches("Command::new(\"tmux\")").count();
            let allowed = usize::from(name == "agents.rs") * 2; // the seam + cfg(test) probe
            assert_eq!(hits, allowed, "{name}: tmux built outside tmux_command");
        }
    }

    /// Backstop: each production wrapper of a gated `_if` seam passes the real
    /// support check, so none can be wired to a constant.
    #[test]
    fn gated_wrappers_pass_the_real_support_check() {
        for (name, src) in [
            ("bash.rs", include_str!("bash.rs")),
            ("monitor.rs", include_str!("monitor.rs")),
            ("subagent.rs", include_str!("subagent.rs")),
            ("sandbox.rs", include_str!("sandbox.rs")),
        ] {
            let prod = src
                .split("\n#[cfg(test)]\nmod tests {")
                .next()
                .unwrap_or(src);
            // bash.rs uses the `_suspended` variant (it creates the child suspended on
            // Windows, chela#1178 T4 PR-3); every other wrapper uses the unix-only check.
            assert!(
                prod.contains("process_tree_supervision_supported()")
                    || (name == "bash.rs"
                        && prod.contains("process_tree_supervision_supported_suspended()")),
                "{name}: no wrapper calls the support check"
            );
        }
    }
}
