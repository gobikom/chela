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
//! chela#131 (security; Amendments A1/A2, v3): reads and writes only inside this agent's own
//! reply root, `<stored mailbox root>/<agent id>`. The stored mailbox root
//! (`<HOME>/.task-state/ping-reply`, fixed once at startup) is the one the executor's
//! confinement holds (the same source `agent_send`, `ping_reply` and the delegation callback
//! use, `crate::agents::reply_scope`); it is never resolved again and HOME is never read
//! here. `ping-reply` and `<agent id>` must be real directories (a symlinked one is
//! refused). A path outside the root (absolute, `..`, or a symlink that points outside it)
//! is refused before any read or write; a directory link that resolves inside the root
//! follows the usual per-access rule. `reply.md` and `.consumed` themselves are never
//! followed (chela#131 A3): only their dir is resolved, opened `O_DIRECTORY|O_NONBLOCK|
//! O_NOFOLLOW`, and the leaf is looked at through that handle, so a symlinked leaf (even
//! one pointing inside the root) is refused, and a non-regular one (a FIFO, a directory)
//! is refused at once without blocking. A relative `reply_dir` (a bare uuid) resolves
//! under the root. The `.consumed` marker is written to a fresh temp file beside it and
//! renamed into place, so a failed write never leaves a truncated marker; a `.consumed`
//! that is not a regular file is refused with the recovery step (remove it).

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

/// Run the `await_reply` tool. `mailbox_root` is the stored ping-reply mailbox root the
/// executor's confinement holds, shape-checked (`ConfinementContext::mailbox_checked`,
/// chela#166 P29 M1); the reply root is derived from it and nothing else — HOME is not read.
///
/// # Errors
/// Returns a message string (caller renders it as an error tool_result) when the
/// session has no stored mailbox root, `CHELA_AGENT_ID` is invalid, the dir is
/// outside the agent's reply root, does not exist, the timeout expires, or the files
/// are unreadable or not regular files.
pub(crate) fn run_await_reply(
    input_value: &Value,
    max_chars: usize,
    mailbox_root: Option<&chela_kernel::MailboxRoot>,
) -> Result<RenderedOutput, String> {
    let Some(mailbox_root) = mailbox_root.map(chela_kernel::MailboxRoot::as_path) else {
        return Err(format!(
            "await_reply is unavailable: {}",
            crate::NO_MAILBOX_ROOT
        ));
    };
    let agent_id = crate::agents::agent_id_from_env()?;
    run_await_reply_in(input_value, max_chars, mailbox_root, &agent_id)
}

/// [`run_await_reply`] against an explicit mailbox root and agent id (the unit-test seam:
/// production takes both from the executor's stored root and `CHELA_AGENT_ID`).
fn run_await_reply_in(
    input_value: &Value,
    max_chars: usize,
    mailbox_root: &Path,
    agent_id: &str,
) -> Result<RenderedOutput, String> {
    let input: AwaitReplyInput =
        serde_json::from_value(input_value.clone()).map_err(|error| error.to_string())?;
    let dir = input.reply_dir.trim();
    if dir.is_empty() {
        return Err("reply_dir must not be empty".to_string());
    }
    crate::agents::validate_agent_id(agent_id)?;
    // chela#131 A1 (M7): a root deleted mid-session is named at once (no wait, nothing made).
    if let Some(missing) = chela_kernel::mailbox_root_missing(mailbox_root) {
        return Err(format!("await_reply is unavailable: {missing}"));
    }
    let ctx =
        crate::file_ops::single_root_context(mailbox_root, agent_id).map_err(|e| e.to_string())?;
    let dir_path = confined_dir(dir, &ctx)?;
    let timeout = Duration::from_secs(input.timeout_secs.unwrap_or(DEFAULT_TIMEOUT_SECS));

    // Already-consumed: return the same content immediately — the model
    // re-calling await_reply must not re-poll or error.
    // chela#131 A3 (M3): a `.consumed` that is not a regular file (a symlink, a dir, a FIFO)
    // stays a refusal — fail-closed — but says how to recover.
    let marker = dir_path.join(".consumed");
    let consumed = crate::file_ops::is_file_in_single_root(&marker.to_string_lossy(), &ctx)
        .map_err(|error| {
            format!(
                "{error} — remove `{}/.consumed` to receive the reply",
                shown(&ctx, &dir_path)
            )
        })?;
    if consumed {
        return match read_in_reply_dir(&dir_path, "reply.md", &ctx)? {
            Some(content) if !content.is_empty() => {
                render_envelope("consumed", &content, max_chars, None)
            }
            // chela#166 155.2: a zero-length reply.md is not a reply (as in the poll loop).
            Some(_) => Err(format!(
                "reply dir `{}` was already consumed and reply.md is empty — re-send the ping",
                shown(&ctx, &dir_path)
            )),
            None => Err(format!(
                "reply dir `{}` was already consumed and reply.md is gone — re-send the ping; \
                 the earlier reply was already read",
                shown(&ctx, &dir_path)
            )),
        };
    }

    let deadline = std::time::Instant::now() + timeout;
    loop {
        // chela#131: re-resolve the model-supplied dir on every poll, so a reply
        // directory swapped to a symlink out of the root is refused on this access.
        // chela#131 A2: a failure here while the mailbox root itself has gone (deleted
        // mid-wait) names the root, not the reply dir.
        let (reply, empty_now, dir_now) = poll_reply(dir, &ctx, mailbox_root)?;
        if let Some(content) = reply {
            // Marker AFTER the read. A failed marker write never discards the reply: the
            // reply is returned with a warning naming the error kind (no path), and one
            // `[await_reply] warning` line is logged (chela#131 A1/A2).
            let warning = match write_consumed_marker(&dir_now, &ctx) {
                Ok(()) => None,
                Err(error) => {
                    log_marker_failure(&error);
                    Some(format!(
                        "could not write .consumed ({:?}); the reply is returned — a re-call may deliver it again",
                        error.kind()
                    ))
                }
            };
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
            let state = if empty_now {
                "reply.md exists but is empty (a writer may have failed); nothing was delivered"
            } else {
                "the target has not replied yet"
            };
            return Err(format!(
                "timed out after {}s waiting for {}/reply.md — {state}; call agent_send \
                 again or continue other work",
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

/// One poll step: re-resolve `dir`, read `reply.md`. Returns `(reply, empty_now)`: `reply` is
/// `Some` only for non-empty content; the third item is the re-resolved dir (chela#131 A2: a zero-length `reply.md` is not a reply
/// yet — a non-atomic writer has made it and not written it); `empty_now` records a
/// zero-length file so a timeout names it (chela#131 R1). Split out so the mid-wait root
/// deletion is testable without threads or sleeps (chela#166 155.161.5).
fn poll_reply(
    dir: &str,
    ctx: &ConfinementContext,
    mailbox_root: &Path,
) -> Result<(Option<String>, bool, PathBuf), String> {
    let dir_now = confined_dir(dir, ctx).map_err(|e| root_gone_or(mailbox_root, e))?;
    let reply =
        read_in_reply_dir(&dir_now, "reply.md", ctx).map_err(|e| root_gone_or(mailbox_root, e))?;
    let empty_now = reply.as_deref() == Some("");
    Ok((
        reply.filter(|content| !content.is_empty()),
        empty_now,
        dir_now,
    ))
}

/// chela#131 A2: an error met while polling — replaced by the M7 "mailbox root is missing"
/// message when the root itself is gone, so the model is pointed at the real cause.
fn root_gone_or(mailbox_root: &Path, error: String) -> String {
    match chela_kernel::mailbox_root_missing(mailbox_root) {
        Some(missing) => format!("await_reply is unavailable: {missing}"),
        None => error,
    }
}

/// A path relative to the reply root (or as spelled when outside it); the one form the
/// error strings and warnings use (`file_ops::shown_path`, shared with the write helper).
fn shown(ctx: &ConfinementContext, path: &Path) -> String {
    crate::file_ops::shown_path(ctx, path)
}

/// Resolve the reply dir inside the fixed root and require an existing real directory.
fn confined_dir(dir: &str, ctx: &ConfinementContext) -> Result<PathBuf, String> {
    let relative = shown(ctx, Path::new(dir));
    let missing =
        || format!("reply dir `{relative}` does not exist — use the reply_dir agent_send returned");
    let resolved = match crate::file_ops::resolve_in_single_root(dir, ctx) {
        Ok(resolved) => resolved,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Err(missing()),
        Err(error) if crate::file_ops::outside_reply_root(&error) => return Err(error.to_string()),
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

/// Write the `.consumed` marker inside the resolved reply dir: a fresh temp file beside
/// it, then a rename into place (no truncate window; chela#131 A2).
fn write_consumed_marker(dir: &Path, ctx: &ConfinementContext) -> std::io::Result<()> {
    let path = dir.join(".consumed");
    crate::file_ops::write_in_single_root(&path.to_string_lossy(), b"await_reply consumed\n", ctx)
}

/// One `[await_reply] warning` line when the marker write fails (chela#131 A2): the error
/// kind only, never a path; once per process.
fn log_marker_failure(error: &std::io::Error) {
    use std::sync::atomic::{AtomicBool, Ordering};
    static LOGGED: AtomicBool = AtomicBool::new(false);
    if !LOGGED.swap(true, Ordering::Relaxed) {
        chela_transport::feprintln!(
            "[await_reply] warning: could not write the .consumed marker ({:?})",
            error.kind()
        );
    }
}

/// The envelope: `status`, then the optional `warning` BEFORE `content`, so a truncated
/// large reply cannot drop the warning (chela#131 A2 review).
#[derive(serde::Serialize)]
struct Envelope<'a> {
    status: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    warning: Option<&'a str>,
    content: &'a str,
}

fn render_envelope(
    status: &str,
    content: &str,
    max_chars: usize,
    warning: Option<&str>,
) -> Result<RenderedOutput, String> {
    crate::render(
        &Envelope {
            status,
            warning,
            content,
        },
        max_chars,
    )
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

    /// The mailbox root under a fixture's task-state dir (`<ts>/ping-reply`, chela#131 v3).
    fn mb(ts: &Path) -> PathBuf {
        ts.join(crate::agents::PING_REPLY_DIR)
    }

    fn run(input: &Value, ts: &Path) -> Result<RenderedOutput, String> {
        run_await_reply_in(input, NO_TRUNCATION, &mb(ts), AGENT)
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

    /// chela#131 A2: a zero-length `reply.md` (a non-atomic writer has made it, not written
    /// it) is not a reply: the wait goes on to the timeout and no `.consumed` is written;
    /// once the bytes land, the next poll delivers them. Mutation: drop the length check and
    /// the first call returns `delivered` with empty content.
    #[test]
    fn a2_zero_length_reply_md_is_not_ready() {
        let scratch = scratch("zero-length");
        let (ts, dir) = reply_in(&scratch, "u0", "");
        let err = run(&input(&dir, Some(0)), &ts).unwrap_err();
        assert!(err.contains("timed out"), "got: {err}");
        // chela#131 R1: the timeout names the empty file, not "has not replied yet".
        assert!(
            err.contains("reply.md exists but is empty (a writer may have failed)"),
            "got: {err}"
        );
        assert!(!err.contains("has not replied yet"), "got: {err}");
        assert!(!dir.join(".consumed").exists(), "nothing was consumed");
        fs::write(dir.join("reply.md"), "[Reply from psak | re: me] late").unwrap();
        let out = run(&input(&dir, Some(0)), &ts).unwrap();
        assert!(out.text.contains("\"delivered\""), "{}", out.text);
        assert!(out.text.contains("late"), "{}", out.text);
        let _ = fs::remove_dir_all(&scratch);
    }

    /// chela#131 A2 (chela#166 155.161.5): the mailbox root deleted AFTER the wait began is
    /// named (the M7 "mailbox root is missing" text), not reported as a missing reply dir,
    /// and nothing is re-created. Deterministic: one poll step is driven directly with the
    /// context built while the root still existed, then the root is removed — no thread, no
    /// sleep. Mutation: make `root_gone_or` return the raw error and the "reply dir" text
    /// appears instead of the root name.
    #[test]
    fn a2_mailbox_root_deleted_mid_wait_names_the_root() {
        let scratch = scratch("root-gone-mid-wait");
        let (ts, root) = task_state(&scratch);
        let dir = root.join("waiting");
        fs::create_dir_all(&dir).unwrap();
        let mailbox = mb(&ts);
        let ctx = crate::file_ops::single_root_context(&mailbox, AGENT).unwrap();
        let dir_str = dir.to_string_lossy().to_string();
        // Before the deletion the poll step is fine and finds no reply.
        assert!(matches!(
            poll_reply(&dir_str, &ctx, &mailbox),
            Ok((None, false, _))
        ));
        fs::remove_dir_all(&mailbox).unwrap();
        let err = poll_reply(&dir_str, &ctx, &mailbox).unwrap_err();
        assert!(
            err.contains("the ping-reply mailbox root is missing"),
            "names the root: {err}"
        );
        assert!(!err.contains("reply dir"), "not the reply dir: {err}");
        assert!(!mailbox.exists(), "never re-created");
        let _ = fs::remove_dir_all(&scratch);
    }

    /// chela#166 155.2: a `.consumed` marker beside a zero-length `reply.md` must not be
    /// returned as a consumed (empty) reply — the poll loop already refuses empty content,
    /// so the short-circuit does too, with a recovery hint.
    #[test]
    fn consumed_with_empty_reply_md_is_not_a_reply() {
        let scratch = scratch("consumed-empty");
        let (ts, dir) = reply_in(&scratch, "u3", "");
        fs::write(dir.join(".consumed"), b"x").unwrap();
        let err = run(&input(&dir, Some(0)), &ts).expect_err("empty is not a reply");
        assert!(err.contains("reply.md is empty"), "{err}");
        assert!(err.contains("re-send the ping"), "{err}");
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

    /// chela#131 fix (Amendment A1) / v3: a symlinked mailbox root (`ping-reply`) or
    /// `<agent id>` is refused before any read, even when its target holds a reply.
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
        // chela#131 A3: the leaf is never followed, so it is refused as a symlink.
        assert!(err.contains("is a symlink — refused"), "{err}");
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
            let err = run_await_reply_in(&input(&dir, Some(0)), NO_TRUNCATION, &mb(&ts), id)
                .expect_err(id);
            assert!(err.contains("CHELA_AGENT_ID"), "{id:?}: {err}");
        }
        let _lock = crate::test_env_lock();
        let _env = crate::TestEnvVar::set("CHELA_AGENT_ID", "../escape");
        let err = run_await_reply(
            &input(&dir, Some(0)),
            NO_TRUNCATION,
            Some(&crate::test_mailbox_root(&mb(&ts))),
        )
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
            out.text
                .contains("could not write .consumed (PermissionDenied)"),
            "the warning names the error kind only: {}",
            out.text
        );
        assert!(
            !out.text.contains(&scratch.to_string_lossy().to_string()),
            "no absolute path in the warning: {}",
            out.text
        );
        assert!(!dir.join(".consumed").exists());
        // The atomic write leaves no temp file behind on failure.
        let leftovers: Vec<_> = fs::read_dir(&dir)
            .unwrap()
            .flatten()
            .map(|e| e.file_name().to_string_lossy().into_owned())
            .filter(|n| n != "reply.md")
            .collect();
        assert!(leftovers.is_empty(), "leftover files: {leftovers:?}");
        let _ = fs::remove_dir_all(&scratch);
    }

    /// chela#131 A2: a `.consumed` marker that exists while reply.md is gone gives a
    /// next step instead of a bare error.
    #[test]
    fn consumed_without_reply_md_gives_the_recovery_hint() {
        let scratch = scratch("consumed-gone");
        let (ts, root) = task_state(&scratch);
        let dir = root.join("u1");
        fs::create_dir_all(&dir).unwrap();
        fs::write(dir.join(".consumed"), b"x").unwrap();
        let err = run(&input(&dir, Some(0)), &ts).expect_err("reply.md is gone");
        assert!(err.contains("re-send the ping"), "{err}");
        assert!(err.contains("the earlier reply was already read"), "{err}");
        let _ = fs::remove_dir_all(&scratch);
    }

    /// chela#131 A2: the marker write leaves no truncate window — a successful write is
    /// the whole `await_reply consumed\n` in one rename, and nothing else is left beside it.
    #[test]
    fn consumed_marker_is_written_atomically() {
        let scratch = scratch("atomic-marker");
        let (ts, dir) = reply_in(&scratch, "u1", "BODY");
        let out = run(&input(&dir, Some(0)), &ts).unwrap();
        assert!(out.text.contains("BODY"), "{}", out.text);
        let names: Vec<_> = fs::read_dir(&dir)
            .unwrap()
            .flatten()
            .map(|e| e.file_name().to_string_lossy().into_owned())
            .collect();
        assert!(names.contains(&".consumed".to_string()), "{names:?}");
        assert!(names.contains(&"reply.md".to_string()), "{names:?}");
        assert_eq!(names.len(), 2, "only reply.md and .consumed: {names:?}");
        assert_eq!(
            fs::read_to_string(dir.join(".consumed")).unwrap(),
            "await_reply consumed\n"
        );
        // An existing marker is replaced whole (still one file, the same text).
        fs::write(dir.join(".consumed"), b"old").unwrap();
        let ctx = crate::file_ops::single_root_context(&mb(&ts), AGENT).unwrap();
        crate::file_ops::write_in_single_root(
            &dir.join(".consumed").to_string_lossy(),
            b"await_reply consumed\n",
            &ctx,
        )
        .unwrap();
        assert_eq!(
            fs::read_to_string(dir.join(".consumed")).unwrap(),
            "await_reply consumed\n"
        );
        let names: Vec<_> = fs::read_dir(&dir)
            .unwrap()
            .flatten()
            .map(|e| e.file_name().to_string_lossy().into_owned())
            .collect();
        assert_eq!(names.len(), 2, "no temp file left: {names:?}");
        let _ = fs::remove_dir_all(&scratch);
    }

    /// chela#131 A2/A3: a dangling `reply.md` symlink is named as an error (a symlink leaf,
    /// never followed), not polled to the timeout as "not yet".
    #[cfg(unix)]
    #[test]
    fn await_reply_dangling_reply_md_symlink_named() {
        let scratch = scratch("dangling");
        let (ts, root) = task_state(&scratch);
        let dir = root.join("u1");
        fs::create_dir_all(&dir).unwrap();
        // The target is inside the reply root (an outside target is the escape refusal).
        std::os::unix::fs::symlink(dir.join("missing-target"), dir.join("reply.md")).unwrap();
        let err = run(&input(&dir, Some(30)), &ts).expect_err("a dangling symlink");
        assert!(err.contains("is a symlink — refused"), "{err}");
        assert!(err.contains("u1/reply.md"), "{err}");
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
            let ctx = crate::file_ops::single_root_context(&mb(&ts), AGENT).unwrap();
            let leaf = dir2.join(".consumed");
            std::os::unix::fs::symlink(&outside, &leaf).unwrap();
            let err = crate::file_ops::write_in_single_root(&leaf.to_string_lossy(), b"x", &ctx)
                .expect_err("a symlinked .consumed must not be written through");
            assert!(err.to_string().contains("is a symlink — refused"), "{err}");
            assert!(err.to_string().contains("m2/.consumed"), "{err}");
            assert_eq!(fs::read_to_string(&outside).unwrap(), "untouched");
            // And the tool's own pre-check refuses the planted marker, naming it.
            let dir3 = root.join("m3");
            fs::create_dir_all(&dir3).unwrap();
            fs::write(dir3.join("reply.md"), "BODY3").unwrap();
            std::os::unix::fs::symlink(&outside, dir3.join(".consumed")).unwrap();
            let err = run(&input(&dir3, Some(0)), &ts).expect_err("symlinked .consumed");
            assert!(err.contains("is a symlink — refused"), "{err}");
            assert!(err.contains("m3/.consumed"), "{err}");
            assert_eq!(fs::read_to_string(&outside).unwrap(), "untouched");
        }
        let _ = fs::remove_dir_all(&scratch);
    }

    fn mkfifo(path: &Path) {
        use std::os::unix::ffi::OsStrExt;
        let c_path = std::ffi::CString::new(path.as_os_str().as_bytes()).unwrap();
        // SAFETY: a NUL-terminated path.
        assert_eq!(unsafe { libc::mkfifo(c_path.as_ptr(), 0o600) }, 0, "mkfifo");
    }

    /// Runs `f` on a thread and fails if it takes longer than 5 s (a blocked open).
    fn fast<T: Send + 'static>(f: impl FnOnce() -> T + Send + 'static) -> T {
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let _ = tx.send(f());
        });
        rx.recv_timeout(Duration::from_secs(5))
            .expect("returned at once, never blocked")
    }

    /// chela#131 A3-B4 (M1): `.consumed` symlinked to a sibling `reply.md` INSIDE the root.
    /// The pre-check refuses it with the recovery step, and the marker write itself (the
    /// path a plant after the pre-check reaches) refuses it too; the sibling is unchanged.
    #[cfg(unix)]
    #[test]
    fn a3_b4_consumed_symlink_to_a_sibling_reply_is_refused() {
        let scratch = scratch("a3b4");
        let (ts, root) = task_state(&scratch);
        let sibling = root.join("other");
        fs::create_dir_all(&sibling).unwrap();
        fs::write(sibling.join("reply.md"), "SIBLING").unwrap();
        let dir = root.join("u1");
        fs::create_dir_all(&dir).unwrap();
        fs::write(dir.join("reply.md"), "MINE").unwrap();
        std::os::unix::fs::symlink(sibling.join("reply.md"), dir.join(".consumed")).unwrap();
        let err = run(&input(&dir, Some(0)), &ts).expect_err("a symlinked .consumed");
        assert!(err.contains("u1/.consumed is a symlink"), "{err}");
        assert!(err.contains("remove `u1/.consumed`"), "{err}");
        let ctx = crate::file_ops::single_root_context(&mb(&ts), AGENT).unwrap();
        let write = write_consumed_marker(&dir, &ctx).expect_err("the write never follows it");
        assert!(write.to_string().contains("is a symlink"), "{write}");
        assert_eq!(
            fs::read_to_string(sibling.join("reply.md")).unwrap(),
            "SIBLING"
        );
        assert!(fs::symlink_metadata(dir.join(".consumed"))
            .unwrap()
            .file_type()
            .is_symlink());
        let _ = fs::remove_dir_all(&scratch);
    }

    /// chela#131 A3-B5 (M3): `.consumed` is a directory or a FIFO while `reply.md` is
    /// present: a clear refusal with the recovery step, at once (no hang).
    #[cfg(unix)]
    #[test]
    fn a3_b5_broken_consumed_with_a_reply_is_a_clear_refusal() {
        let scratch = scratch("a3b5");
        let (ts, root) = task_state(&scratch);
        for (name, make) in [
            (
                "as-dir",
                (|p: &Path| fs::create_dir(p).unwrap()) as fn(&Path),
            ),
            ("as-fifo", mkfifo as fn(&Path)),
        ] {
            let dir = root.join(name);
            fs::create_dir_all(&dir).unwrap();
            fs::write(dir.join("reply.md"), "BODY").unwrap();
            make(&dir.join(".consumed"));
            let (ts2, dir2) = (ts.clone(), dir.clone());
            let err = fast(move || run(&input(&dir2, Some(30)), &ts2)).expect_err("refused");
            assert!(err.contains("not a regular file"), "{name}: {err}");
            assert!(err.contains(&format!("remove `{name}/.consumed`")), "{err}");
            assert_eq!(fs::read_to_string(dir.join("reply.md")).unwrap(), "BODY");
        }
        let _ = fs::remove_dir_all(&scratch);
    }

    /// chela#131 A3-B6: the reply dir swapped for a FIFO after the check — the read and
    /// the marker write open the dir `O_DIRECTORY|O_NONBLOCK` and fail fast.
    #[cfg(unix)]
    #[test]
    fn a3_b6_reply_dir_swapped_for_a_fifo_fails_fast() {
        let scratch = scratch("a3b6");
        let (ts, root) = task_state(&scratch);
        let dir = root.join("u1");
        mkfifo(&dir);
        let (ts2, dir2) = (ts.clone(), dir.clone());
        let read = fast(move || {
            let ctx = crate::file_ops::single_root_context(&mb(&ts2), AGENT).unwrap();
            read_in_reply_dir(&dir2, "reply.md", &ctx)
        });
        assert!(read.is_err(), "{read:?}");
        let (ts3, dir3) = (ts.clone(), dir.clone());
        let write = fast(move || {
            let ctx = crate::file_ops::single_root_context(&mb(&ts3), AGENT).unwrap();
            write_consumed_marker(&dir3, &ctx)
        });
        assert!(write.is_err(), "{write:?}");
        let _ = fs::remove_dir_all(&scratch);
    }
}
