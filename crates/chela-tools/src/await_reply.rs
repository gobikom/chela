//! chela#517 A1: delegation await primitive.
//!
//! The observed anti-pattern: an agent sent `agent_send`, then burned 15+
//! rounds of `sleep N; cat reply-file` polling — ~15K tokens and 28 minutes
//! of busy-wait for one message. `await_reply` collapses that to ONE tool
//! call: the poll loop waits (5s interval, bounded timeout) for
//! `{reply_dir}/reply.md` to appear, reads it, and returns the content.
//!
//! Idempotency: on success a `.consumed` marker is written next to
//! `reply.md`. A re-call with the same dir returns the SAME content from
//! `reply.md` immediately (no re-poll) — `await_reply`'s own guard against
//! the model calling it twice.
//!
//! Duplicate suppression of the tmux-paste replay (the ping-reply skill
//! pastes the reply into the pane AND writes the file as insurance) is
//! handled by the kernel's A3 content-hash dedup, which seeds its seen-set
//! from this tool's result — see `conversation.rs`.
//!
//! chela#827 PR-C: the poll sleep is cancellation-aware
//! ([`chela_kernel::interrupt::sleep_unless_cancelled`]), so a turn interrupt
//! does not have to wait out the rest of `timeout_secs` (default 300s, and
//! callers may pass a larger value — pre-PR there was no cap at all) — the
//! loop wakes within one poll tick of cancellation and returns an
//! `interrupted` result instead.
//!
//! chela#131 (security; fix round 1, Amendment A1): reads and writes only inside this
//! agent's own reply root, `<stored task-state root>/ping-reply/<agent id>`, built from
//! the task-state root the file tools already verify and never resolved again
//! ([`crate::agents::reply_scope`] is the `agent_send` side). `ping-reply` and `<agent id>`
//! must be real directories (a symlinked one is refused). A path outside the root
//! (absolute, `..`, or a symlink that points outside it) is refused before any read or
//! write; only a symlink pointing outside the root is refused (a link that resolves inside
//! it follows the usual per-access rule), and the dir is re-resolved on every poll. A
//! non-regular `reply.md` or `.consumed` (a FIFO, a directory) is refused at once and never
//! blocks on open. A relative `reply_dir` (a bare uuid) resolves under the root.

use std::path::{Path, PathBuf};
use std::time::Duration;

use serde::Deserialize;
use serde_json::Value;

use chela_context::RenderedOutput;

use crate::file_ops::ConfinementContext;

/// Poll interval for the reply file.
const POLL_INTERVAL_SECS: u64 = 5;
/// Default timeout: 5 minutes (matches agent_send reply conventions).
const DEFAULT_TIMEOUT_SECS: u64 = 300;

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct AwaitReplyInput {
    /// Reply directory returned by `agent_send` (`reply_dir` field). Must resolve inside
    /// the agent's own reply root; a relative value (a bare uuid) resolves under it.
    reply_dir: String,
    /// Max seconds to wait before giving up. Default 300.
    timeout_secs: Option<u64>,
}

/// Run the `await_reply` tool. `task_state_root` is the stored canonical task-state root
/// the executor's confinement holds (`ConfinementContext::task_state_root`); the reply
/// root is derived from it and nothing else — HOME is not read.
///
/// # Errors
/// Returns a message string (caller renders it as an error tool_result) when the
/// session has no stored task-state root, `CHELA_AGENT_ID` is invalid, the dir is
/// outside the agent's reply root, does not exist, the timeout expires, or the files
/// are unreadable or not regular files.
pub(crate) fn run_await_reply(
    input_value: &Value,
    max_chars: usize,
    task_state_root: Option<&Path>,
) -> Result<RenderedOutput, String> {
    let Some(task_state_root) = task_state_root else {
        return Err(
            "await_reply is unavailable: this session has no verified task-state root".to_string(),
        );
    };
    let agent_id = crate::agents::agent_id_from_env()?;
    run_await_reply_in(input_value, max_chars, task_state_root, &agent_id)
}

/// [`run_await_reply`] against an explicit task-state root and agent id (the unit-test
/// seam: production takes both from the executor's stored root and `CHELA_AGENT_ID`).
fn run_await_reply_in(
    input_value: &Value,
    max_chars: usize,
    task_state_root: &Path,
    agent_id: &str,
) -> Result<RenderedOutput, String> {
    let input: AwaitReplyInput =
        serde_json::from_value(input_value.clone()).map_err(|error| error.to_string())?;
    let dir = input.reply_dir.trim();
    if dir.is_empty() {
        return Err("reply_dir must not be empty".to_string());
    }
    crate::agents::validate_agent_id(agent_id)?;
    let ctx = crate::file_ops::single_root_context(task_state_root, agent_id)
        .map_err(|e| e.to_string())?;
    let dir_path = confined_dir(dir, &ctx)?;
    let timeout = Duration::from_secs(input.timeout_secs.unwrap_or(DEFAULT_TIMEOUT_SECS));

    // Already-consumed: return the same content immediately — the model
    // re-calling await_reply must not re-poll or error.
    let marker = dir_path.join(".consumed");
    if crate::file_ops::is_file_in_single_root(&marker.to_string_lossy(), &ctx)
        .map_err(|error| error.to_string())?
    {
        return match read_in_reply_dir(&dir_path, "reply.md", &ctx)? {
            Some(content) => render_envelope("consumed", &content, max_chars, None),
            None => Err(format!(
                "reply dir `{}` was already consumed but reply.md is gone",
                shown(&ctx, &dir_path)
            )),
        };
    }

    let deadline = std::time::Instant::now() + timeout;
    loop {
        // chela#131: re-resolve the model-supplied dir on every poll, so a reply
        // directory swapped to a symlink out of the root is refused on this access.
        let dir_now = confined_dir(dir, &ctx)?;
        if let Some(content) = read_in_reply_dir(&dir_now, "reply.md", &ctx)? {
            // Marker AFTER the read. A failed marker write never discards the reply:
            // it is returned with a warning (chela#131 fix, Amendment A1).
            let warning = write_consumed_marker(&dir_now, &ctx).err();
            return render_envelope("delivered", &content, max_chars, warning.as_deref());
        }
        // chela#827 PR-C: this deadline check only
        // runs at the TOP of the loop, before the poll sleep — cancellation
        // is checked right after that sleep, every iteration, before the
        // loop ever gets back here. So once a sleep is underway, a
        // cancellation observed during it wins and reports "interrupted",
        // even if the deadline has ALSO already elapsed by the time the
        // sleep ends. See
        // chela-tools/tests/interrupt.rs::cancellation_wins_over_an_already_elapsed_timeout.
        if std::time::Instant::now() >= deadline {
            return Err(format!(
                "timed out after {}s waiting for {}/reply.md — the target has not \
                 replied yet; call agent_send again or continue other work",
                timeout.as_secs(),
                shown(&ctx, &dir_path)
            ));
        }
        let token = chela_kernel::interrupt::session_token();
        chela_kernel::interrupt::sleep_unless_cancelled(
            token,
            Duration::from_secs(POLL_INTERVAL_SECS),
        );
        if token.is_some_and(chela_kernel::interrupt::CancellationToken::is_cancelled) {
            return render_envelope(
                "interrupted",
                "cancelled before a reply arrived — call await_reply again to keep \
                 waiting, or continue other work",
                max_chars,
                None,
            );
        }
    }
}

/// chela#131 fix: a path as the model sees it — relative to the reply root when it is
/// under it, else the spelling as given. Error strings never carry the absolute root.
fn shown(ctx: &ConfinementContext, path: &Path) -> String {
    match path.strip_prefix(&ctx.root) {
        Ok(rel) if rel.as_os_str().is_empty() => ".".to_string(),
        Ok(rel) => rel.display().to_string(),
        Err(_) => path.display().to_string(),
    }
}

/// Resolve the reply dir inside the fixed root and require an existing real directory.
fn confined_dir(dir: &str, ctx: &ConfinementContext) -> Result<PathBuf, String> {
    let relative = shown(ctx, Path::new(dir));
    let missing =
        || format!("reply dir `{relative}` does not exist — use the reply_dir agent_send returned");
    let resolved = match crate::file_ops::resolve_in_single_root(dir, ctx) {
        Ok(resolved) => resolved,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Err(missing()),
        Err(error) if error.to_string().contains("outside the allowed reply root") => {
            return Err(error.to_string())
        }
        Err(error) => return Err(format!("reply dir `{relative}`: {error}")),
    };
    match std::fs::symlink_metadata(&resolved) {
        Ok(meta) if meta.is_dir() => Ok(resolved),
        Ok(_) => Err(format!(
            "reply dir `{}` is not a directory — refused",
            shown(ctx, &resolved)
        )),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Err(missing()),
        Err(error) => Err(format!("stat {}: {error}", shown(ctx, &resolved))),
    }
}

/// Read regular file `name` in `dir`; `None` = not there yet. A non-regular file (a FIFO,
/// a directory) or an outside swap is an error naming the relative path.
fn read_in_reply_dir(
    dir: &Path,
    name: &str,
    ctx: &ConfinementContext,
) -> Result<Option<String>, String> {
    crate::file_ops::read_file_in_single_root(&dir.join(name).to_string_lossy(), ctx)
        .map_err(|error| error.to_string())
}

/// Write the `.consumed` marker inside the resolved reply dir, as `write_file` would.
fn write_consumed_marker(dir: &Path, ctx: &ConfinementContext) -> Result<(), String> {
    let path = dir.join(".consumed");
    let relative = shown(ctx, &path);
    crate::file_ops::write_in_single_root(&path.to_string_lossy(), b"await_reply consumed\n", ctx)
        .map_err(|error| format!("could not write {relative}: {error}"))
}

fn render_envelope(
    status: &str,
    content: &str,
    max_chars: usize,
    warning: Option<&str>,
) -> Result<RenderedOutput, String> {
    let mut value = serde_json::json!({
        "status": status,
        "content": content,
    });
    if let Some(warning) = warning {
        value["warning"] = serde_json::Value::String(warning.to_string());
    }
    crate::render(&value, max_chars)
}

#[cfg(test)]
mod tests {
    use super::*;
    use chela_context::NO_TRUNCATION;
    use std::fs;

    const AGENT: &str = "await-test-agent";

    /// A scratch parent (`<temp>/chela-await-<pid>-<name>`); the task-state root and the
    /// "outside" trees both live under it.
    fn scratch(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("chela-await-{}-{name}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    /// `<scratch>/task-state` with `ping-reply/<agent>` present; returns both.
    fn task_state(scratch: &Path) -> (PathBuf, PathBuf) {
        let ts = scratch.join("task-state");
        let root = ts.join("ping-reply").join(AGENT);
        fs::create_dir_all(&root).unwrap();
        (ts, root)
    }

    /// A task-state root plus a reply dir `<root>/<name>` holding `reply.md` = `body`.
    fn reply_in(scratch: &Path, name: &str, body: &str) -> (PathBuf, PathBuf) {
        let (ts, root) = task_state(scratch);
        let dir = root.join(name);
        fs::create_dir_all(&dir).unwrap();
        fs::write(dir.join("reply.md"), body).unwrap();
        (ts, dir)
    }

    fn input(dir: &Path, timeout: Option<u64>) -> Value {
        serde_json::json!({
            "reply_dir": dir.to_string_lossy(),
            "timeout_secs": timeout,
        })
    }

    fn run(input: &Value, ts: &Path) -> Result<RenderedOutput, String> {
        run_await_reply_in(input, NO_TRUNCATION, ts, AGENT)
    }

    #[test]
    fn file_found_returns_content_and_marks_consumed() {
        let scratch = scratch("found");
        let (ts, dir) = reply_in(&scratch, "u1", "[Reply from psak | re: me] DONE pr=1");
        let out = run(&input(&dir, Some(10)), &ts).unwrap();
        assert!(out.text.contains("DONE pr=1"));
        assert!(out.text.contains("\"delivered\""));
        assert!(
            !out.text.contains("\"warning\""),
            "a clean write has no warning: {}",
            out.text
        );
        assert!(
            dir.join(".consumed").is_file(),
            "marker must exist after read"
        );
        let _ = fs::remove_dir_all(&scratch);
    }

    #[test]
    fn consumed_marker_short_circuits_second_call() {
        let scratch = scratch("consumed");
        let (ts, dir) = reply_in(&scratch, "u2", "BODY");
        fs::write(dir.join(".consumed"), b"x").unwrap();
        // timeout 0 would expire instantly if it polled — the short-circuit
        // must return before any waiting.
        let out = run(&input(&dir, Some(0)), &ts).unwrap();
        assert!(out.text.contains("BODY"));
        assert!(out.text.contains("\"consumed\""));
        let _ = fs::remove_dir_all(&scratch);
    }

    #[test]
    fn missing_dir_is_immediate_error() {
        let scratch = scratch("missing");
        let (ts, root) = task_state(&scratch);
        let missing = root.join("not-there");
        let err = run(&input(&missing, Some(0)), &ts).unwrap_err();
        assert!(err.contains("does not exist"), "got: {err}");
        assert!(
            err.contains("not-there"),
            "names the path relative to the root: {err}"
        );
        let _ = fs::remove_dir_all(&scratch);
    }

    #[test]
    fn timeout_expires_with_clear_error() {
        let scratch = scratch("timeout");
        let (ts, root) = task_state(&scratch);
        let dir = root.join("idle");
        fs::create_dir_all(&dir).unwrap();
        let start = std::time::Instant::now();
        let err = run(&input(&dir, Some(1)), &ts).unwrap_err();
        assert!(err.contains("timed out"), "got: {err}");
        assert!(err.contains("idle/reply.md"), "relative path: {err}");
        // Must NOT have waited the full 5s poll interval past the deadline.
        assert!(start.elapsed().as_secs() < 10);
        let _ = fs::remove_dir_all(&scratch);
    }

    #[test]
    fn empty_reply_dir_rejected() {
        let scratch = scratch("empty");
        let (ts, _root) = task_state(&scratch);
        let err = run(&serde_json::json!({"reply_dir": "  "}), &ts).unwrap_err();
        assert!(err.contains("must not be empty"));
        let _ = fs::remove_dir_all(&scratch);
    }

    /// chela#131: absolute, `..` and symlink paths outside the root are refused before
    /// any read or write. (Mutation: drop the confinement check -> this test turns red.)
    #[test]
    fn await_reply_outside_root_refused() {
        let scratch = scratch("outside");
        let (ts, root) = task_state(&scratch);
        let victim = ts.join("victim");
        fs::create_dir_all(&victim).unwrap();
        fs::write(victim.join("reply.md"), "SECRET OUTSIDE").unwrap();

        let mut cases = vec![
            ("absolute", victim.to_string_lossy().into_owned()),
            ("dotdot", format!("{}/../victim", root.display())),
        ];
        #[cfg(unix)]
        {
            std::os::unix::fs::symlink(&victim, root.join("link")).unwrap();
            cases.push(("symlink", root.join("link").to_string_lossy().into_owned()));
        }
        for (name, dir) in cases {
            let err = run(&input(Path::new(&dir), Some(0)), &ts).expect_err(name);
            assert!(
                err.contains("outside the allowed reply root"),
                "{name}: {err}"
            );
            assert!(
                !victim.join(".consumed").exists(),
                "{name}: no marker outside"
            );
        }
        let _ = fs::remove_dir_all(&scratch);
    }

    /// chela#131: another agent's scope is outside this agent's root — absolute and
    /// relative spellings both refused.
    #[test]
    fn await_reply_other_agent_scope_refused() {
        let scratch = scratch("other-agent");
        let (ts, _root) = task_state(&scratch);
        let other = ts.join("ping-reply").join("other-agent").join("u9");
        fs::create_dir_all(&other).unwrap();
        fs::write(other.join("reply.md"), "OTHER AGENT").unwrap();
        for dir in [
            other.to_string_lossy().into_owned(),
            "../other-agent/u9".to_string(),
        ] {
            let err = run(&input(Path::new(&dir), Some(0)), &ts).expect_err(&dir);
            assert!(
                err.contains("outside the allowed reply root"),
                "{dir}: {err}"
            );
        }
        assert!(!other.join(".consumed").exists());
        let _ = fs::remove_dir_all(&scratch);
    }

    /// chela#131: a reply dir under the root works — the absolute path `agent_send`
    /// returns, and a bare id (relative value) under the same root.
    #[test]
    fn await_reply_inside_root_works() {
        let scratch = scratch("inside");
        let (ts, root) = task_state(&scratch);
        let dir = root.join("abs");
        fs::create_dir_all(&dir).unwrap();
        fs::write(dir.join("reply.md"), "INSIDE REPLY").unwrap();
        let out = run(&input(&dir, Some(0)), &ts).unwrap();
        assert!(
            out.text.contains("INSIDE REPLY") && out.text.contains("\"delivered\""),
            "{}",
            out.text
        );
        assert!(dir.join(".consumed").is_file());

        let rel = root.join("rel");
        fs::create_dir_all(&rel).unwrap();
        fs::write(rel.join("reply.md"), "RELATIVE REPLY").unwrap();
        let out2 = run(
            &serde_json::json!({"reply_dir": "rel", "timeout_secs": 0}),
            &ts,
        )
        .unwrap();
        assert!(out2.text.contains("RELATIVE REPLY"), "{}", out2.text);
        let _ = fs::remove_dir_all(&scratch);
    }

    /// chela#131: a reply dir swapped to a symlink outside mid-poll is refused on the
    /// next access, nothing written outside. Every read and the marker write resolve the
    /// full path through the confinement afresh, which is what refuses the swapped dir.
    #[cfg(unix)]
    #[test]
    fn await_reply_swapped_dir_refused() {
        let scratch = scratch("swapped");
        let (ts, root) = task_state(&scratch);
        let dir = root.join("swap");
        fs::create_dir_all(&dir).unwrap();
        let outside = scratch.join("outside");
        fs::create_dir_all(&outside).unwrap();
        fs::write(outside.join("reply.md"), "LEAKED").unwrap();

        let (call_ts, call_dir) = (ts.clone(), dir.clone());
        let waiting = std::thread::spawn(move || run(&input(&call_dir, Some(30)), &call_ts));
        // Well inside the loop's first 5s poll sleep: swap the dir for a symlink outside.
        std::thread::sleep(Duration::from_millis(500));
        fs::remove_dir(&dir).unwrap();
        std::os::unix::fs::symlink(&outside, &dir).unwrap();

        let err = waiting
            .join()
            .expect("waiting thread")
            .expect_err("a swapped dir must be refused");
        assert!(err.contains("outside the allowed reply root"), "got: {err}");
        assert!(
            !outside.join(".consumed").exists(),
            "no marker outside the root"
        );
        let _ = fs::remove_dir_all(&scratch);
    }

    /// chela#131 fix (Amendment A1): a symlinked `ping-reply` or `<agent id>` under the
    /// task-state root is refused before any read, even when its target holds a reply.
    /// (Mutation: re-canonicalize the root per call -> the target becomes the root and
    /// this test turns red.)
    #[cfg(unix)]
    #[test]
    fn await_reply_symlinked_scope_component_refused() {
        for component in ["ping-reply", "agent"] {
            let scratch = scratch(&format!("symlinked-{component}"));
            let ts = scratch.join("task-state");
            fs::create_dir_all(&ts).unwrap();
            let outside = scratch.join("outside");
            let (link, target, leaked) = if component == "ping-reply" {
                let target = outside.join("scope");
                let leaked = target.join(AGENT).join("u1");
                fs::create_dir_all(&leaked).unwrap();
                fs::write(leaked.join("reply.md"), "LEAKED").unwrap();
                (ts.join("ping-reply"), target, leaked)
            } else {
                fs::create_dir_all(ts.join("ping-reply")).unwrap();
                let target = outside.join("agent-scope");
                let leaked = target.join("u1");
                fs::create_dir_all(&leaked).unwrap();
                fs::write(leaked.join("reply.md"), "LEAKED").unwrap();
                (ts.join("ping-reply").join(AGENT), target, leaked)
            };
            std::os::unix::fs::symlink(&target, &link).unwrap();
            let dir = ts.join("ping-reply").join(AGENT).join("u1");
            let err = run(&input(&dir, Some(30)), &ts).expect_err(component);
            assert!(err.contains("is a symlink"), "{component}: {err}");
            assert!(
                !err.contains("LEAKED"),
                "the outside reply must never be read: {err}"
            );
            assert!(
                !leaked.join(".consumed").exists(),
                "{component}: no marker outside"
            );
            let _ = fs::remove_dir_all(&scratch);
        }
    }

    /// chela#131 fix: a `reply.md` symlinked to an outside file is refused, naming the
    /// relative path; nothing is consumed and the outside file is untouched.
    #[cfg(unix)]
    #[test]
    fn await_reply_symlinked_reply_md_refused() {
        let scratch = scratch("symlinked-reply-md");
        let (ts, root) = task_state(&scratch);
        let outside = scratch.join("secret.md");
        fs::write(&outside, "SECRET").unwrap();
        let dir = root.join("u1");
        fs::create_dir_all(&dir).unwrap();
        std::os::unix::fs::symlink(&outside, dir.join("reply.md")).unwrap();
        let err = run(&input(&dir, Some(0)), &ts).expect_err("symlinked reply.md");
        assert!(err.contains("outside the allowed reply root"), "{err}");
        assert!(err.contains("u1/reply.md"), "relative path: {err}");
        assert!(!dir.join(".consumed").exists());
        assert_eq!(fs::read_to_string(&outside).unwrap(), "SECRET");
        let _ = fs::remove_dir_all(&scratch);
    }

    /// chela#131 fix: `..` paths and an intermediate symlink followed by `..` are refused.
    #[cfg(unix)]
    #[test]
    fn await_reply_dotdot_and_intermediate_symlink_refused() {
        let scratch = scratch("dotdot-link");
        let (ts, root) = task_state(&scratch);
        let outside = scratch.join("esc");
        let victim = outside.join("victim");
        fs::create_dir_all(&victim).unwrap();
        fs::write(victim.join("reply.md"), "VICTIM").unwrap();
        std::os::unix::fs::symlink(outside.join("inner"), root.join("link")).unwrap();
        for dir in ["../outside", "../../victim", "link/../victim"] {
            let err = run(&input(Path::new(dir), Some(0)), &ts).expect_err(dir);
            assert!(
                err.contains("outside the allowed reply root"),
                "{dir}: {err}"
            );
        }
        assert!(!victim.join(".consumed").exists());
        let _ = fs::remove_dir_all(&scratch);
    }

    /// chela#131 fix: a FIFO `reply.md` is refused at once, naming it — the open never
    /// blocks (O_NONBLOCK + the lstat type check before it).
    #[cfg(unix)]
    #[test]
    fn await_reply_fifo_reply_md_refused_immediately() {
        use std::os::unix::ffi::OsStrExt;
        let scratch = scratch("fifo");
        let (ts, root) = task_state(&scratch);
        let dir = root.join("u1");
        fs::create_dir_all(&dir).unwrap();
        let fifo = dir.join("reply.md");
        let c_path = std::ffi::CString::new(fifo.as_os_str().as_bytes()).unwrap();
        assert_eq!(unsafe { libc::mkfifo(c_path.as_ptr(), 0o600) }, 0, "mkfifo");
        let start = std::time::Instant::now();
        let err = run(&input(&dir, Some(30)), &ts).expect_err("a FIFO reply.md");
        assert!(
            start.elapsed() < Duration::from_secs(2),
            "the poll blocked on a FIFO: {:?}",
            start.elapsed()
        );
        assert!(err.contains("u1/reply.md"), "names it: {err}");
        assert!(err.contains("not a regular file"), "{err}");
        assert!(!dir.join(".consumed").exists());
        let _ = fs::remove_dir_all(&scratch);
    }

    /// chela#131 fix: a bad `CHELA_AGENT_ID` is refused with a clear message — in the
    /// seam and on the real environment path.
    #[test]
    fn await_reply_bad_agent_id_refused() {
        let scratch = scratch("bad-id");
        let (ts, root) = task_state(&scratch);
        let dir = root.join("x");
        fs::create_dir_all(&dir).unwrap();
        let long = "x".repeat(65);
        for id in ["", "..", ".", "a/b", "has space", "café", long.as_str()] {
            let err =
                run_await_reply_in(&input(&dir, Some(0)), NO_TRUNCATION, &ts, id).expect_err(id);
            assert!(err.contains("CHELA_AGENT_ID"), "{id:?}: {err}");
        }
        let _lock = crate::test_env_lock();
        let _env = crate::TestEnvVar::set("CHELA_AGENT_ID", "../escape");
        let err = run_await_reply(&input(&dir, Some(0)), NO_TRUNCATION, Some(&ts))
            .expect_err("bad env id");
        assert!(err.contains("CHELA_AGENT_ID"), "{err}");
        let _ = fs::remove_dir_all(&scratch);
    }

    /// chela#131 fix: when the `.consumed` write fails after the reply was read, the
    /// reply is still returned, with a warning naming the marker (read-only reply dir).
    #[cfg(unix)]
    #[test]
    fn consumed_marker_write_failure_still_returns_the_reply() {
        use std::os::unix::fs::PermissionsExt;
        if unsafe { libc::geteuid() } == 0 {
            eprintln!("skip: root ignores the directory mode");
            return;
        }
        let scratch = scratch("write-fail");
        let (ts, dir) = reply_in(&scratch, "u1", "BODY");
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o555)).unwrap();
        let out = run(&input(&dir, Some(0)), &ts).expect("the reply is kept");
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o755)).unwrap();
        assert!(out.text.contains("BODY"), "{}", out.text);
        assert!(out.text.contains("\"delivered\""), "{}", out.text);
        assert!(out.text.contains("\"warning\""), "{}", out.text);
        assert!(
            out.text.contains("could not write") && out.text.contains("u1/.consumed"),
            "{}",
            out.text
        );
        assert!(!dir.join(".consumed").exists());
        let _ = fs::remove_dir_all(&scratch);
    }

    /// chela#131 fix: the `.consumed` marker is written inside the reply dir only; the
    /// write path itself refuses a symlinked `.consumed` leaf and the pre-check refuses
    /// a symlinked marker before any read.
    #[test]
    fn consumed_marker_written_inside_only() {
        let scratch = scratch("marker");
        let (ts, root) = task_state(&scratch);
        let dir = root.join("m1");
        fs::create_dir_all(&dir).unwrap();
        fs::write(dir.join("reply.md"), "BODY").unwrap();
        let out = run(&input(&dir, Some(0)), &ts).unwrap();
        assert!(out.text.contains("BODY"), "{}", out.text);
        let marker = dir.join(".consumed");
        assert!(marker.is_file(), "the marker must land in the reply dir");
        assert!(
            marker
                .canonicalize()
                .unwrap()
                .starts_with(root.canonicalize().unwrap()),
            "the marker must be inside the reply root"
        );
        assert_eq!(
            fs::read_to_string(&marker).unwrap(),
            "await_reply consumed\n"
        );

        #[cfg(unix)]
        {
            let outside = scratch.join("outside-target");
            fs::write(&outside, "untouched").unwrap();
            // The write helper itself refuses to follow a `.consumed` symlink outside.
            let dir2 = root.join("m2");
            fs::create_dir_all(&dir2).unwrap();
            let ctx = crate::file_ops::single_root_context(&ts, AGENT).unwrap();
            let leaf = dir2.join(".consumed");
            std::os::unix::fs::symlink(&outside, &leaf).unwrap();
            let err = crate::file_ops::write_in_single_root(&leaf.to_string_lossy(), b"x", &ctx)
                .expect_err("a symlinked .consumed must not be written through");
            assert!(
                err.to_string().contains("outside the allowed reply root"),
                "{err}"
            );
            assert!(err.to_string().contains("m2/.consumed"), "{err}");
            assert_eq!(fs::read_to_string(&outside).unwrap(), "untouched");
            // And the tool's own pre-check refuses the planted marker, naming it.
            let dir3 = root.join("m3");
            fs::create_dir_all(&dir3).unwrap();
            fs::write(dir3.join("reply.md"), "BODY3").unwrap();
            std::os::unix::fs::symlink(&outside, dir3.join(".consumed")).unwrap();
            let err = run(&input(&dir3, Some(0)), &ts).expect_err("symlinked .consumed");
            assert!(err.contains("outside the allowed reply root"), "{err}");
            assert!(err.contains("m3/.consumed"), "{err}");
            assert_eq!(fs::read_to_string(&outside).unwrap(), "untouched");
        }
        let _ = fs::remove_dir_all(&scratch);
    }
}
