//! chela#347 Tier 1: durable delegation callback (AC3).
//!
//! Safety net for the #346 gap: when a delegated task's process exits without
//! the model having sent the completion callback, the binary calls
//! [`send_delegation_callback`] so the caller still learns the terminal state.
//! Durable reply file FIRST (primary, authoritative — chela#302 contract),
//! tmux inject SECOND (best-effort convenience).
//!
//! The reply path is operator-delegated but model-fed, so it is validated
//! against a strict contract before any filesystem write (see
//! [`validate_reply_path`]): the R3 review's traversal fixes plus the R4
//! symlink-escape rejection.
//!
//! chela#131 A3 (reply-root-single-source): the root is the stored task-state root the
//! binary records once at startup (`ConfinementContext::task_state_root`), passed in as a
//! parameter — the same root `agent_send` builds reply dirs under and `await_reply` reads
//! from. `$HOME` and `~` are never read for a reply path.

use std::path::{Component, Path, PathBuf};

use chela_context::DelegationInfo;

/// Validate `reply_path` against the stored `task_state_root` before any write. Contract
/// (R3 + R4, chela#131 A3):
///
/// 1. Require an absolute path. A `~` path is NOT expanded (senders send absolute
///    paths; `~` would mean reading `$HOME`), so it is refused as not absolute.
/// 2. Reject any `Component::ParentDir` (`..`) — component-level, so
///    mid-path tricks like `a/../b` fail even though the resolved path would
///    stay inside the root.
/// 3. Reject every other non-Normal component except `RootDir` (no prefix,
///    no cur-dir).
/// 4. Require the path to sit under the stored task-state root.
/// 5. R4: walk each EXISTING component below the root and reject any that is a
///    symlink — a symlink planted there pointing outside the tree would
///    otherwise be followed by the directory creation and the write.
///    Non-existing leaf dirs are allowed: [`write_reply_file`] makes them as
///    normal directories, re-checking each component.
///
/// Returns the validated absolute path on success.
pub fn validate_reply_path(reply_path: &str, task_state_root: &Path) -> Result<PathBuf, String> {
    let path = Path::new(reply_path);

    // 1. Must be absolute; `~` is not expanded.
    if !path.is_absolute() {
        let why = if reply_path.starts_with('~') {
            " (a `~` path is not expanded; send the absolute reply path)"
        } else {
            ""
        };
        return Err(format!("reply_path must be absolute{why}: {reply_path}"));
    }

    // 2 + 3. Allow RootDir + Normal only; reject ParentDir/CurDir/Prefix.
    for component in path.components() {
        match component {
            Component::RootDir | Component::Normal(_) => {}
            Component::ParentDir => {
                return Err(format!("reply_path contains '..': {reply_path}"));
            }
            other => {
                return Err(format!(
                    "reply_path contains disallowed component {:?}: {reply_path}",
                    other
                ));
            }
        }
    }

    // 4. Must be under the stored task-state root.
    let Ok(relative) = path.strip_prefix(task_state_root) else {
        return Err(format!(
            "reply_path outside the task-state root: {reply_path}"
        ));
    };

    // 5. R4: reject symlink components under the root.
    let mut check_path = task_state_root.to_path_buf();
    for component in relative.components() {
        if let Component::Normal(name) = component {
            check_path = check_path.join(name);
            match std::fs::symlink_metadata(&check_path) {
                Ok(meta) if meta.file_type().is_symlink() => {
                    return Err(format!(
                        "reply_path contains symlink component: {}",
                        check_path.display()
                    ));
                }
                Ok(_) => {}
                // Remaining components don't exist yet — created as normal
                // directories by write_reply_file. Safe to stop here.
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => break,
                Err(e) => return Err(format!("stat {}: {e}", check_path.display())),
            }
        }
    }

    Ok(path.to_path_buf())
}

/// Whether `write_reply_file` actually wrote new content or preserved an
/// existing first-writer-wins reply.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CallbackWriteOutcome {
    /// New reply.md created with the safety-net message.
    Wrote,
    /// A valid reply.md already existed (model wrote it first); preserved.
    PreservedExisting,
    /// No reply_path configured; the tmux inject was delivered (no file written).
    TmuxOnly,
}

/// Send a delegation callback: durable reply file first (primary), tmux
/// inject second (best-effort beside a reply file; without one it is the only
/// channel and its failure is an `Err`, chela#1223). Matches `ping_reply` (chela#302).
///
/// `outcome` is `"DONE" | "BLOCKED" | "ESCALATE"`; `detail` is a short
/// suffix (`"pr=<url> review=0-issues"` / `"phase=verifying"`).
///
/// chela#131 A3: `task_state_root` is the stored task-state root (the only reply root).
/// `None` (a session without one): no reply file is written, a note is logged, and the
/// tmux inject is still attempted — it is then the only channel, so its failure (or no
/// tmux target) is an `Err`.
pub fn send_delegation_callback(
    delegation: &DelegationInfo,
    task_state_root: Option<&Path>,
    outcome: &str,
    detail: &str,
) -> Result<CallbackWriteOutcome, String> {
    send_delegation_callback_if(
        chela_policy::process_registry::process_tree_supervision_supported(),
        delegation,
        task_state_root,
        outcome,
        detail,
    )
}

/// `supported` is a parameter so a test can drive the unsupported-OS path on Linux
/// (chela#1214). A tmux-only callback whose inject fails, and a callback with no channel,
/// are an `Err` on every OS and never count as sent (chela#1223).
fn send_delegation_callback_if(
    supported: bool,
    delegation: &DelegationInfo,
    task_state_root: Option<&Path>,
    outcome: &str,
    detail: &str,
) -> Result<CallbackWriteOutcome, String> {
    let msg = format!(
        "[DELEGATE-{outcome}] task={} {detail}",
        delegation.task_id.as_deref().unwrap_or("unknown"),
    );
    if delegation.reply_path.is_none() && delegation.caller_tmux.is_none() {
        return Err("callback not delivered: no reply_path or caller_tmux configured".to_string());
    }

    // 1. Durable reply file (PRIMARY — always written when a path exists).
    let write_outcome = match (&delegation.reply_path, task_state_root) {
        (Some(reply_path), Some(root)) => {
            let safe_path = validate_reply_path(reply_path, root)?;
            write_reply_file(&safe_path, root, &msg)?
        }
        (Some(_), None) => {
            // chela#131 A3-B2: no stored root, so no reply root: write nothing, say why,
            // and still try the inject below.
            eprintln!(
                "[chela] auto-callback: reply file not written — this session has no \
                 verified task-state root"
            );
            if delegation.caller_tmux.is_none() {
                return Err(
                    "callback not delivered: no verified task-state root for the \
                            reply file and no caller_tmux configured"
                        .to_string(),
                );
            }
            CallbackWriteOutcome::TmuxOnly
        }
        (None, _) => CallbackWriteOutcome::TmuxOnly,
    };

    // 2. tmux inject (SECONDARY — best-effort when a reply file was written,
    //    and its failure is REPORTED on stderr so a stale session name is
    //    diagnosable — review R1; with no reply file it is the only channel,
    //    so its failure is the callback's `Err` — chela#1223).
    //    chela#352 Finding 3: gate tmux on write outcome — skip inject when
    //    first-writer-wins preserved an existing reply, preventing channel
    //    divergence (tmux shows safety-net message, file has model's reply).
    if write_outcome != CallbackWriteOutcome::PreservedExisting {
        if let Some(tmux) = &delegation.caller_tmux {
            if let Err(e) = inject_tmux_message_if(supported, tmux, &msg) {
                if write_outcome == CallbackWriteOutcome::Wrote {
                    eprintln!("[chela] tmux inject failed (reply file still written): {e}");
                } else {
                    return Err(format!(
                        "callback not delivered: no reply file configured and {e}"
                    ));
                }
            }
        }
    }

    Ok(write_outcome)
}

/// Create the validated reply directory and write `reply.md` into it.
///
/// Defense in depth against planted directory entries (reviews R1 + R2):
///
/// 1. Create the directory COMPONENT BY COMPONENT below the stored task-state
///    root (chela#131 A3: a parameter, never `$HOME`), checking each existing
///    component with `symlink_metadata` BEFORE descending into it — a bulk
///    `create_dir_all` would follow a planted mid-path symlink and create
///    real directories OUTSIDE the root before the post-hoc walk
///    noticed (R2 Medium: the side effect preceded the rejection). The root
///    itself must already be a real directory (startup creates it).
/// 2. The leaf `reply.md` is opened with `create_new` — the write NEVER
///    truncates an existing directory entry, so neither a planted symlink
///    nor a HARDLINK to a file outside the tree is followed/clobbered
///    (R1 Medium + R2 High). A legitimate prior reply (the common re-reply
///    case) is replaced by remove + create_new, and the remove itself
///    refuses a non-regular leaf.
///
/// Residual: the remove→create gap is a micro-race, but a racer who can win
/// it already has write access to the reply DIRECTORY and could forge the
/// reply file directly; the checks stop every plant-ahead vector, which is
/// the threat the model-fed path actually poses.
fn write_reply_file(
    validated_dir: &Path,
    task_state_root: &Path,
    msg: &str,
) -> Result<CallbackWriteOutcome, String> {
    match std::fs::symlink_metadata(task_state_root) {
        Ok(meta) if meta.is_dir() => {}
        Ok(_) => return Err("the task-state root is not a directory".to_string()),
        Err(e) => return Err(format!("the task-state root is unusable: {e}")),
    }

    // Component-by-component: check-then-descend, create-if-missing.
    let relative = validated_dir
        .strip_prefix(task_state_root)
        .map_err(|e| format!("path prefix strip failed: {e}"))?;
    let mut current = task_state_root.to_path_buf();
    for component in relative.components() {
        let Component::Normal(name) = component else {
            continue;
        };
        current = current.join(name);
        match std::fs::symlink_metadata(&current) {
            Ok(meta) => {
                if meta.file_type().is_symlink() {
                    return Err(format!(
                        "reply dir contains symlink component: {}",
                        current.display()
                    ));
                }
                if !meta.is_dir() {
                    return Err(format!(
                        "reply dir component is not a directory: {}",
                        current.display()
                    ));
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                std::fs::create_dir(&current)
                    .map_err(|e| format!("create reply dir {}: {e}", current.display()))?;
            }
            Err(e) => {
                return Err(format!("stat {}: {e}", current.display()));
            }
        }
    }

    // Leaf: first-writer-wins. If a valid reply.md already exists (the
    // model wrote it directly via write_file), SKIP — the safety net must
    // not overwrite the model's real reply content (PR URL, summary) with
    // generic boilerplate. A planted symlink/hardlink still fails.
    // Review R6 finding: plain-form delegations can't use ping_reply (no
    // PingContext), so the model's only path is write_file → reply.md.
    let reply_file = current.join("reply.md");
    match std::fs::symlink_metadata(&reply_file) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                return Err(format!("reply file is a symlink: {}", reply_file.display()));
            }
            #[cfg(unix)]
            {
                use std::os::unix::fs::MetadataExt as _;
                let link_count = meta.nlink();
                if link_count > 1 {
                    return Err(format!(
                        "reply file has multiple hard links: {}",
                        reply_file.display()
                    ));
                }
            }
            if !meta.is_file() {
                return Err(format!(
                    "reply file is not a regular file: {}",
                    reply_file.display()
                ));
            }
            return Ok(CallbackWriteOutcome::PreservedExisting);
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(format!("stat {}: {e}", reply_file.display())),
    }

    // create_new: fails rather than follows anything that appeared at the
    // leaf path between the checks above and this open.
    let mut file = match std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&reply_file)
    {
        Ok(f) => f,
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
            return Ok(CallbackWriteOutcome::PreservedExisting);
        }
        Err(e) => return Err(format!("create reply file: {e}")),
    };
    std::io::Write::write_all(&mut file, msg.as_bytes())
        .map_err(|e| format!("write reply file: {e}"))?;
    Ok(CallbackWriteOutcome::Wrote)
}

#[cfg(test)]
thread_local! {
    /// tmux spawns attempted on this thread (pre-spawn gate test).
    static TMUX_SPAWNS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    /// A fake tmux program for this thread's injects (chela#1223 M2 test seam).
    static FAKE_TMUX: std::cell::RefCell<Option<std::path::PathBuf>> =
        const { std::cell::RefCell::new(None) };
}

/// The tmux program (a test may point this thread at a fake, `FAKE_TMUX`).
fn tmux_command() -> std::process::Command {
    #[cfg(test)]
    if let Some(fake) = FAKE_TMUX.with(|f| f.borrow().clone()) {
        return std::process::Command::new(fake);
    }
    std::process::Command::new("tmux")
}

/// tmux paste. Mirrors `ping_reply`'s inject: session-exists
/// check, load-buffer + paste-buffer + separate Enter. A failure is returned as `Err`;
/// `send_delegation_callback_if` reports it on stderr when a reply file was written, and
/// otherwise returns it to the caller (chela#1223).
///
/// chela#1178 T4: the pre-spawn gate (chela#1214). Where the OS cannot supervise the
/// process tree no tmux process is spawned and the refusal is that same `Err`. `supported`
/// is a parameter so a test can drive the refusal on Linux.
fn inject_tmux_message_if(supported: bool, target: &str, text: &str) -> Result<(), String> {
    if !supported {
        return Err(
            "tmux inject refused: process-tree supervision is unsupported on this OS".to_string(),
        );
    }
    #[cfg(test)]
    TMUX_SPAWNS.with(|n| n.set(n.get() + 1));
    let exists = tmux_command()
        .args(["has-session", "-t", target])
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status()
        .map(|status| status.success())
        .unwrap_or(false);
    if !exists {
        return Err(format!("unknown session: {target}"));
    }
    let load = tmux_command()
        .args(["load-buffer", "-"])
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn()
        .and_then(|mut child| {
            use std::io::Write as _;
            if let Some(mut stdin) = child.stdin.take() {
                stdin.write_all(text.as_bytes())?;
            }
            child.wait()
        });
    match load {
        Ok(status) if status.success() => {}
        Ok(status) => return Err(format!("tmux load-buffer failed ({status})")),
        Err(_) => return Err("tmux unavailable".to_string()),
    }
    let pasted = tmux_command()
        .args(["paste-buffer", "-t", target])
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status()
        .map(|status| status.success())
        .unwrap_or(false);
    if !pasted {
        return Err("tmux paste-buffer failed".to_string());
    }
    // Separate Enter after a delay (chela#302 race findings). An unsubmitted paste was not
    // delivered (chela#1223 M2), e.g. the pane went away during the delay.
    std::thread::sleep(std::time::Duration::from_millis(500));
    let entered = tmux_command()
        .args(["send-keys", "-t", target, "Enter"])
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status()
        .is_ok_and(|status| status.success());
    if !entered {
        return Err("tmux send-keys Enter failed".to_string());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// HOME-hermetic temp home; restores HOME on drop. Serialised by the
    /// kernel's existing test_env_lock at call sites (env mutation).
    struct TempHome(std::path::PathBuf, Option<std::ffi::OsString>);

    impl TempHome {
        fn new(tag: &str) -> Self {
            let dir = std::env::temp_dir().join(format!(
                "chela-callback-{}-{}-{}",
                tag,
                std::process::id(),
                std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .unwrap_or_default()
                    .subsec_nanos()
            ));
            std::fs::create_dir_all(&dir).expect("create temp home");
            let old = std::env::var_os("HOME");
            std::env::set_var("HOME", &dir);
            Self(dir, old)
        }

        fn path(&self) -> &std::path::Path {
            &self.0
        }

        /// The stored task-state root for these tests: deliberately NOT `$HOME/.task-state`
        /// (chela#131 A3), so a callback that read HOME would miss it.
        fn root(&self) -> std::path::PathBuf {
            let root = self.0.join("stored/.task-state");
            std::fs::create_dir_all(&root).expect("create stored root");
            root
        }
    }

    impl Drop for TempHome {
        fn drop(&mut self) {
            match &self.1 {
                Some(home) => std::env::set_var("HOME", home),
                None => std::env::remove_var("HOME"),
            }
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    fn delegation_with_reply(reply: &str) -> DelegationInfo {
        DelegationInfo {
            caller: "psak".to_string(),
            caller_tmux: None,
            reply_path: Some(reply.to_string()),
            task_id: Some("tmux-test".to_string()),
            issue: None,
            repo: None,
            ping_form: false,
        }
    }

    /// `<root>/<rel>` as the absolute reply path string a sender sends.
    fn under(root: &Path, rel: &str) -> String {
        root.join(rel).display().to_string()
    }

    #[test]
    fn send_callback_writes_reply_file() {
        let _env = crate::test_env_lock();
        let home = TempHome::new("write");
        let root = home.root();
        let deleg = delegation_with_reply(&under(&root, "ping-reply/psak/abc"));
        send_delegation_callback(
            &deleg,
            Some(&root),
            "DONE",
            "pr=https://example/pr/1 review=0-issues",
        )
        .expect("callback succeeds");
        let written = std::fs::read_to_string(root.join("ping-reply/psak/abc/reply.md"))
            .expect("reply file exists");
        assert!(written.contains("[DELEGATE-DONE]"));
        assert!(written.contains("task=tmux-test"));
        assert!(written.contains("pr=https://example/pr/1"));
    }

    /// chela#131 A3-B1: CHELA_HOME set apart from HOME. The reply is written under the
    /// stored root the binary derived from CHELA_HOME (passed in), and `$HOME/.task-state`
    /// is never created. Mutation: read HOME in validate/write again and this goes red.
    #[test]
    fn a3_b1_callback_writes_under_the_stored_root_not_home() {
        let _env = crate::test_env_lock();
        let home = TempHome::new("a3b1");
        let chela_home = home.path().join("apart/x/.chela");
        let saved = std::env::var_os("CHELA_HOME");
        std::env::set_var("CHELA_HOME", &chela_home);
        let root = home.path().join("apart/x/.task-state");
        std::fs::create_dir_all(&root).expect("stored root");
        let reply = under(&root, "ping-reply/psak/b1");
        let sent = send_delegation_callback(
            &delegation_with_reply(&reply),
            Some(&root),
            "DONE",
            "phase=done",
        );
        match saved {
            Some(value) => std::env::set_var("CHELA_HOME", value),
            None => std::env::remove_var("CHELA_HOME"),
        }
        assert_eq!(sent, Ok(CallbackWriteOutcome::Wrote));
        assert!(root.join("ping-reply/psak/b1/reply.md").is_file());
        assert!(
            !home.path().join(".task-state").exists(),
            "$HOME/.task-state must not be used"
        );
    }

    /// chela#131 A3-B2: no stored root -> no file written anywhere, a note logged, and the
    /// inject still attempted (it is then the only channel). No tmux target -> an `Err`.
    #[cfg(unix)]
    #[test]
    fn a3_b2_no_stored_root_writes_nothing_and_still_injects() {
        use std::os::unix::fs::PermissionsExt as _;
        let _env = crate::test_env_lock();
        let home = TempHome::new("a3b2");
        let script = home.path().join("fake-tmux");
        std::fs::write(
            &script,
            "#!/bin/sh\ncase \"$1\" in\n  load-buffer) cat >/dev/null ;;\nesac\nexit 0\n",
        )
        .expect("fake tmux");
        std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o755)).expect("chmod");
        let _fake = FakeTmux::new(&script);
        let reply = under(&home.path().join(".task-state"), "ping-reply/psak/b2");
        let mut deleg = delegation_with_reply(&reply);
        deleg.caller_tmux = Some("chela-fake-pane".to_string());
        let before = TMUX_SPAWNS.with(std::cell::Cell::get);
        assert_eq!(
            send_delegation_callback_if(true, &deleg, None, "DONE", "x"),
            Ok(CallbackWriteOutcome::TmuxOnly)
        );
        assert!(
            TMUX_SPAWNS.with(std::cell::Cell::get) > before,
            "inject attempted"
        );
        assert!(!home.path().join(".task-state").exists(), "no file written");
        deleg.caller_tmux = None;
        let err = send_delegation_callback_if(true, &deleg, None, "DONE", "x")
            .expect_err("no root and no tmux: not delivered");
        assert!(err.contains("no verified task-state root"), "{err}");
        assert!(!home.path().join(".task-state").exists());
    }

    /// chela#131 A3: `~` is not expanded (that would read `$HOME`); senders send absolute
    /// paths, so a `~` path is refused as not absolute, naming why.
    #[test]
    fn tilde_reply_path_is_refused() {
        let _env = crate::test_env_lock();
        let home = TempHome::new("tilde");
        let root = home.root();
        let err = validate_reply_path("~/.task-state/ping-reply/psak/t", &root)
            .expect_err("a ~ path is refused");
        assert!(err.contains("must be absolute"), "{err}");
        assert!(err.contains("not expanded"), "{err}");
        let deleg = delegation_with_reply("~/.task-state/ping-reply/psak/t");
        assert!(send_delegation_callback(&deleg, Some(&root), "DONE", "").is_err());
        assert!(!home.path().join(".task-state").exists());
    }

    #[test]
    fn send_callback_rejects_dotdot_traversal() {
        let _env = crate::test_env_lock();
        let home = TempHome::new("dotdot");
        let root = home.root();
        let err = validate_reply_path(&under(&root, "ping-reply/../../.ssh/evil"), &root)
            .expect_err("must reject ..");
        assert!(err.contains(".."), "error should name the reason: {err}");
        // And the callback refuses to write anything for such a path.
        let deleg = delegation_with_reply(&under(&root, "x/../evil"));
        assert!(send_delegation_callback(&deleg, Some(&root), "DONE", "").is_err());
    }

    #[test]
    fn send_callback_rejects_absolute_traversal() {
        let _env = crate::test_env_lock();
        let home = TempHome::new("abs");
        let root = home.root();
        let absolute = format!("{}/../evil", root.display());
        let err = validate_reply_path(&absolute, &root).expect_err("must reject absolute ..");
        assert!(err.contains(".."), "error should name the reason: {err}");
    }

    /// Outside the stored root is refused — including `$HOME/.task-state` when the stored
    /// root is elsewhere (chela#131 A3-B3).
    #[test]
    fn send_callback_rejects_outside_the_root() {
        let _env = crate::test_env_lock();
        let home = TempHome::new("outside");
        let root = home.root();
        // Absolute path that exists but is not under the root.
        let err = validate_reply_path("/tmp/evil", &root).expect_err("must reject outside paths");
        assert!(err.contains("outside"), "error should say why: {err}");
        // Relative path rejected by the absolute requirement first.
        let err2 = validate_reply_path("relative/path", &root).expect_err("relative rejected");
        assert!(err2.contains("absolute"));
        // A3-B3: under HOME/.task-state while the stored root is elsewhere.
        let home_reply = under(&home.path().join(".task-state"), "ping-reply/psak/h");
        let err3 = validate_reply_path(&home_reply, &root).expect_err("HOME is not the root");
        assert!(err3.contains("outside the task-state root"), "{err3}");
        let deleg = delegation_with_reply(&home_reply);
        assert!(send_delegation_callback(&deleg, Some(&root), "DONE", "").is_err());
        assert!(!home.path().join(".task-state").exists());
    }

    #[test]
    fn send_callback_rejects_symlink_dir_escape() {
        let _env = crate::test_env_lock();
        let home = TempHome::new("symlink");
        let ts = home.root();
        let outside = home.path().join("outside-target");
        std::fs::create_dir_all(&outside).expect("create outside target");
        let evil = ts.join("evil");
        #[cfg(unix)]
        std::os::unix::fs::symlink(&outside, &evil).expect("plant symlink");
        let via_symlink = under(&ts, "evil/reply.md");
        let err =
            validate_reply_path(&via_symlink, &ts).expect_err("symlink component must be rejected");
        assert!(err.contains("symlink"), "error should name it: {err}");
    }

    #[test]
    fn send_callback_allows_new_normal_descendants() {
        let _env = crate::test_env_lock();
        let home = TempHome::new("newdirs");
        let root = home.root();
        // None of these exist yet — the writer must be allowed to make them.
        let deep = under(&root, "ping-reply/newcaller/deep/nested");
        let validated =
            validate_reply_path(&deep, &root).expect("non-existing descendants are fine");
        std::fs::create_dir_all(&validated).expect("create_dir_all works on validated path");
        assert!(root.join("ping-reply/newcaller/deep/nested").is_dir());
    }

    /// Review R1 (security High): a pre-existing reply.md SYMLINK inside a
    /// fully-valid directory must be refused — validate_reply_path only sees
    /// the directory, so the leaf check in write_reply_file is what stops the
    /// write from following the symlink and clobbering its target.
    #[test]
    fn send_callback_rejects_symlink_reply_file() {
        let _env = crate::test_env_lock();
        let home = TempHome::new("leafsym");
        let root = home.root();
        let dir = root.join("ping-reply/psak/leaf");
        std::fs::create_dir_all(&dir).expect("create reply dir");
        let victim = home.path().join("leaf-victim.txt");
        std::fs::write(&victim, "original").expect("create victim");
        #[cfg(unix)]
        std::os::unix::fs::symlink(&victim, dir.join("reply.md")).expect("plant leaf symlink");
        let deleg = delegation_with_reply(&dir.display().to_string());
        let err = send_delegation_callback(&deleg, Some(&root), "DONE", "")
            .expect_err("leaf symlink must be rejected");
        assert!(err.contains("symlink"), "error should name it: {err}");
        // The victim was NOT clobbered.
        assert_eq!(
            std::fs::read_to_string(&victim).expect("victim readable"),
            "original"
        );
    }

    /// Review R1 (TOCTOU): validation-time-missing, creation-time-symlinked
    /// component. validate_reply_path passes (component did not exist), the
    /// re-walk in write_reply_file must catch the plant.
    #[test]
    fn send_callback_rewalk_catches_planted_component() {
        let _env = crate::test_env_lock();
        let home = TempHome::new("rewalk");
        let ts = home.root();
        let outside = home.path().join("rewalk-outside");
        std::fs::create_dir_all(&outside).expect("create outside");
        // "planted" does not exist yet -> validate_reply_path stops early.
        let reply = under(&ts, "planted/inner");
        let _validated = validate_reply_path(&reply, &ts).expect("pre-plant validation passes");
        // Now plant the symlink at the previously-missing component.
        #[cfg(unix)]
        std::os::unix::fs::symlink(&outside, ts.join("planted")).expect("plant mid component");
        let deleg = delegation_with_reply(&reply);
        let err = send_delegation_callback(&deleg, Some(&ts), "DONE", "")
            .expect_err("plant must be caught");
        assert!(err.contains("symlink"), "error should name it: {err}");
    }

    /// Review R2 (High): a HARDLINK at the leaf must be refused — the write
    /// must never truncate an entry sharing an inode with a file outside
    /// the tree.
    #[test]
    fn send_callback_rejects_hardlink_reply_file() {
        let _env = crate::test_env_lock();
        let home = TempHome::new("hardlink");
        let root = home.root();
        let dir = root.join("ping-reply/psak/hard");
        std::fs::create_dir_all(&dir).expect("create reply dir");
        let victim = home.path().join("hardlink-victim.txt");
        std::fs::write(&victim, "original").expect("create victim");
        #[cfg(unix)]
        std::fs::hard_link(&victim, dir.join("reply.md")).expect("plant hardlink");
        let deleg = delegation_with_reply(&dir.display().to_string());
        let err = send_delegation_callback(&deleg, Some(&root), "DONE", "")
            .expect_err("hardlink leaf must be rejected");
        assert!(err.contains("hard links"), "error should name it: {err}");
        // The victim was NOT clobbered.
        assert_eq!(
            std::fs::read_to_string(&victim).expect("victim readable"),
            "original"
        );
    }

    /// Review R2 (Medium): a mid-path symlink must cause rejection WITHOUT
    /// having created anything through it — the outside tree stays absent.
    #[test]
    fn send_callback_planted_component_creates_nothing_outside() {
        let _env = crate::test_env_lock();
        let home = TempHome::new("noside");
        let ts = home.root();
        let outside = home.path().join("noside-outside");
        std::fs::create_dir_all(&outside).expect("create outside root");
        #[cfg(unix)]
        std::os::unix::fs::symlink(&outside, ts.join("planted")).expect("plant mid symlink");
        let deleg = delegation_with_reply(&under(&ts, "planted/inner"));
        let err =
            send_delegation_callback(&deleg, Some(&ts), "DONE", "").expect_err("must be rejected");
        assert!(err.contains("symlink"), "error should name it: {err}");
        // The critical assertion: NOTHING was created through the symlink.
        assert!(
            !outside.join("inner").exists(),
            "no directory may be created outside the tree via a planted symlink"
        );
    }

    /// Review R2: a legitimate prior reply is REPLACED (the re-reply case)
    /// rather than rejected.
    #[test]
    fn send_callback_preserves_first_reply() {
        let _env = crate::test_env_lock();
        let home = TempHome::new("rereply");
        let root = home.root();
        let deleg = delegation_with_reply(&under(&root, "ping-reply/psak/again"));
        let first = send_delegation_callback(&deleg, Some(&root), "BLOCKED", "phase=executing")
            .expect("first callback ok");
        assert_eq!(first, CallbackWriteOutcome::Wrote);
        let second = send_delegation_callback(&deleg, Some(&root), "DONE", "pr=x review=0")
            .expect("second callback ok");
        assert_eq!(
            second,
            CallbackWriteOutcome::PreservedExisting,
            "second write must report preserved, not wrote"
        );
        let written = std::fs::read_to_string(root.join("ping-reply/psak/again/reply.md"))
            .expect("reply exists");
        assert!(
            written.contains("[DELEGATE-BLOCKED]"),
            "first-writer-wins: safety net must not overwrite model's reply: {written}"
        );
    }

    #[test]
    fn send_callback_file_only_when_no_tmux() {
        let _env = crate::test_env_lock();
        let home = TempHome::new("notmux");
        let root = home.root();
        // caller_tmux: None → file written, no tmux attempt, no error.
        let deleg = delegation_with_reply(&under(&root, "ping-reply/psak/x1"));
        send_delegation_callback(&deleg, Some(&root), "BLOCKED", "phase=executing")
            .expect("no tmux target is not an error");
        assert!(root.join("ping-reply/psak/x1/reply.md").is_file());
    }

    /// `TMUX_TMPDIR` -> a short private empty dir and `TMUX`/`TMUX_PANE` removed, so a real
    /// `tmux has-session` can never reach an ambient server (chela#1025). Restored on drop;
    /// serialised by `test_env_lock` at the call site.
    struct PrivateTmux(
        std::path::PathBuf,
        [(&'static str, Option<std::ffi::OsString>); 3],
    );

    impl PrivateTmux {
        fn new() -> Self {
            // Short: <dir>/tmux-<uid>/default must fit sun_path (104 bytes on macOS).
            let dir = std::env::temp_dir().join(format!("ccb-{}", std::process::id()));
            let _ = std::fs::remove_dir_all(&dir);
            std::fs::create_dir_all(&dir).expect("private TMUX_TMPDIR");
            let saved = ["TMUX_TMPDIR", "TMUX", "TMUX_PANE"].map(|k| (k, std::env::var_os(k)));
            std::env::set_var("TMUX_TMPDIR", &dir);
            std::env::remove_var("TMUX");
            std::env::remove_var("TMUX_PANE");
            Self(dir, saved)
        }
    }

    impl Drop for PrivateTmux {
        fn drop(&mut self) {
            for (key, value) in &self.1 {
                match value {
                    Some(v) => std::env::set_var(key, v),
                    None => std::env::remove_var(key),
                }
            }
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    /// chela#1223 M1: a callback with neither a reply file nor a tmux target went nowhere,
    /// so it is an `Err` on every OS and spawns no tmux process.
    #[test]
    fn callback_with_no_channel_is_not_sent() {
        let _env = crate::test_env_lock();
        let home = TempHome::new("no-channel");
        let mut deleg = delegation_with_reply("unused");
        deleg.reply_path = None;
        deleg.caller_tmux = None;
        let before = TMUX_SPAWNS.with(std::cell::Cell::get);
        for supported in [true, false] {
            assert_eq!(
                send_delegation_callback_if(supported, &deleg, None, "DONE", "x"),
                Err("callback not delivered: no reply_path or caller_tmux configured".to_string())
            );
        }
        assert_eq!(TMUX_SPAWNS.with(std::cell::Cell::get), before);
        drop(home);
    }

    /// chela#1223 M2 (+ chela#1214): with no reply file, a failed tmux inject is an `Err` on
    /// every OS. Unsupported refuses before any spawn; supported spawns and still fails.
    #[test]
    fn tmux_only_callback_failure_is_an_error_on_every_os() {
        let _env = crate::test_env_lock();
        let home = TempHome::new("tmux-only-fail");
        let _tmux = PrivateTmux::new();
        let mut deleg = delegation_with_reply("unused");
        deleg.reply_path = None;
        deleg.caller_tmux = Some("chela-no-such-session".to_string());
        let before = TMUX_SPAWNS.with(std::cell::Cell::get);
        assert_eq!(
            send_delegation_callback_if(false, &deleg, None, "DONE", "x"),
            Err(
                "callback not delivered: no reply file configured and tmux inject refused: \
                 process-tree supervision is unsupported on this OS"
                    .to_string()
            )
        );
        assert_eq!(TMUX_SPAWNS.with(std::cell::Cell::get), before);
        assert_eq!(
            send_delegation_callback_if(true, &deleg, None, "DONE", "x"),
            Err(
                "callback not delivered: no reply file configured and unknown session: \
                 chela-no-such-session"
                    .to_string()
            )
        );
        assert!(TMUX_SPAWNS.with(std::cell::Cell::get) > before);
        // a reply file keeps the callback durable even when tmux is refused
        let root = home.root();
        let mut with_file = delegation_with_reply(&under(&root, "ping-reply/psak/u1"));
        with_file.caller_tmux = Some("chela-no-such-session".to_string());
        assert_eq!(
            send_delegation_callback_if(false, &with_file, Some(&root), "DONE", "x"),
            Ok(CallbackWriteOutcome::Wrote)
        );
        drop(home);
    }

    /// chela#1223: `TmuxOnly` is returned only after a delivered inject — the positive
    /// control, against a private tmux server (`PrivateTmux`), never an ambient one.
    #[test]
    fn tmux_only_callback_is_sent_when_the_inject_is_delivered() {
        let _env = crate::test_env_lock();
        let home = TempHome::new("tmux-only-ok");
        let _tmux = PrivateTmux::new();
        let tmux = |args: &[&str]| {
            std::process::Command::new("tmux")
                .args(args)
                .stdout(std::process::Stdio::null())
                .stderr(std::process::Stdio::null())
                .status()
                .is_ok_and(|s| s.success())
        };
        if !tmux(&["-V"]) {
            eprintln!("skipped: tmux is not installed");
            return;
        }
        assert!(
            tmux(&["new-session", "-d", "-s", "chela-cb-ok"]),
            "private tmux server"
        );
        let mut deleg = delegation_with_reply("unused");
        deleg.reply_path = None;
        deleg.caller_tmux = Some("chela-cb-ok".to_string());
        let sent = send_delegation_callback_if(true, &deleg, None, "DONE", "x");
        let _ = tmux(&["kill-server"]);
        assert_eq!(sent, Ok(CallbackWriteOutcome::TmuxOnly));
        drop(home);
    }

    /// Points this thread's tmux at a fake script for the guard's life (chela#1223 M2).
    struct FakeTmux;
    impl FakeTmux {
        fn new(script: &std::path::Path) -> Self {
            FAKE_TMUX.with(|f| *f.borrow_mut() = Some(script.to_path_buf()));
            Self
        }
    }
    impl Drop for FakeTmux {
        fn drop(&mut self) {
            FAKE_TMUX.with(|f| *f.borrow_mut() = None);
        }
    }

    /// chela#1223 M2: when the final Enter fails (the pane went away during the delay), the
    /// tmux-only callback was not delivered, so it is an `Err`, never `Ok(TmuxOnly)`. The fake
    /// tmux accepts every step except `send-keys`.
    #[cfg(unix)]
    #[test]
    fn tmux_only_callback_with_a_failed_enter_is_an_error() {
        use std::os::unix::fs::PermissionsExt as _;
        let _env = crate::test_env_lock();
        let home = TempHome::new("tmux-enter-fail");
        let script = home.path().join("fake-tmux");
        std::fs::write(
            &script,
            "#!/bin/sh\ncase \"$1\" in\n  send-keys) exit 1 ;;\n  load-buffer) cat >/dev/null ;;\nesac\nexit 0\n",
        )
        .expect("fake tmux");
        std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o755)).expect("chmod");
        let _fake = FakeTmux::new(&script);
        let mut deleg = delegation_with_reply("unused");
        deleg.reply_path = None;
        deleg.caller_tmux = Some("chela-fake-pane".to_string());
        assert_eq!(
            send_delegation_callback_if(true, &deleg, None, "DONE", "x"),
            Err(
                "callback not delivered: no reply file configured and tmux send-keys Enter failed"
                    .to_string()
            )
        );
        // a reply file keeps the callback durable: the failed Enter is only reported
        let root = home.root();
        let mut with_file = delegation_with_reply(&under(&root, "ping-reply/psak/e1"));
        with_file.caller_tmux = Some("chela-fake-pane".to_string());
        assert_eq!(
            send_delegation_callback_if(true, &with_file, Some(&root), "DONE", "x"),
            Ok(CallbackWriteOutcome::Wrote)
        );
        drop(home);
    }

    #[test]
    fn tmux_inject_refuses_before_spawn_when_unsupported() {
        let before = TMUX_SPAWNS.with(std::cell::Cell::get);
        let refused = inject_tmux_message_if(false, "chela-no-such-session", "x");
        assert!(refused.is_err_and(|e| e.contains("unsupported on this OS")));
        assert_eq!(TMUX_SPAWNS.with(std::cell::Cell::get), before);
        let _ = inject_tmux_message_if(true, "chela-no-such-session", "x");
        assert!(TMUX_SPAWNS.with(std::cell::Cell::get) > before);
    }
}
