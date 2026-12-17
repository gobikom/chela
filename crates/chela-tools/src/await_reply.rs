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
//! chela#131 (security): reads and writes only inside this agent's own reply root
//! `<HOME>/.task-state/ping-reply/<agent id>` ([`crate::agents::reply_scope`]), through
//! the file tools' confined helpers, re-resolved every poll. An outside path (absolute,
//! `..`, a symlink) or a dir swapped out is refused before any read or write; a relative
//! `reply_dir` (a bare uuid) resolves under the root.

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

/// Run the `await_reply` tool.
///
/// # Errors
/// Returns a message string (caller renders it as an error tool_result) when
/// the dir is outside the agent's reply root, does not exist, the timeout
/// expires, or the files are unreadable.
pub(crate) fn run_await_reply(
    input_value: &Value,
    max_chars: usize,
) -> Result<RenderedOutput, String> {
    let home = std::env::var("HOME")
        .map_err(|_| "HOME not set — cannot resolve the reply root".to_string())?;
    run_await_reply_in(input_value, max_chars, &crate::agents::reply_scope(&home))
}

/// [`run_await_reply`] with an explicit reply root (the unit-test seam).
fn run_await_reply_in(
    input_value: &Value,
    max_chars: usize,
    reply_root: &Path,
) -> Result<RenderedOutput, String> {
    let input: AwaitReplyInput =
        serde_json::from_value(input_value.clone()).map_err(|error| error.to_string())?;
    let dir = input.reply_dir.trim();
    if dir.is_empty() {
        return Err("reply_dir must not be empty".to_string());
    }
    let ctx = crate::file_ops::single_root_context(reply_root).map_err(|error| {
        format!(
            "cannot resolve the reply root {}: {error}",
            reply_root.display()
        )
    })?;
    let dir_path = confined_dir(dir, &ctx)?;
    let timeout = Duration::from_secs(input.timeout_secs.unwrap_or(DEFAULT_TIMEOUT_SECS));

    // Already-consumed: return the same content immediately — the model
    // re-calling await_reply must not re-poll or error.
    let marker = dir_path.join(".consumed");
    if crate::file_ops::is_file_in_single_root(&marker.to_string_lossy(), &ctx)
        .map_err(|error| error.to_string())?
    {
        if let Some(content) = read_in_reply_dir(&dir_path, "reply.md", &ctx)? {
            return render_envelope("consumed", &content, max_chars);
        }
    }

    let deadline = std::time::Instant::now() + timeout;
    loop {
        // chela#131: re-resolve the model-supplied dir on every poll, so a reply
        // directory swapped to a symlink out of the root is refused on this access.
        let dir_now = confined_dir(dir, &ctx)?;
        if let Some(content) = read_in_reply_dir(&dir_now, "reply.md", &ctx)? {
            // Marker AFTER the read: a failed write leaves the pair
            // re-readable rather than marking an unread reply consumed.
            write_consumed_marker(&dir_now, &ctx)?;
            return render_envelope("delivered", &content, max_chars);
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
                dir_path.display()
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
            );
        }
    }
}

/// Resolve the reply dir inside the fixed root and require an existing directory.
fn confined_dir(dir: &str, ctx: &ConfinementContext) -> Result<PathBuf, String> {
    let missing =
        || format!("reply dir `{dir}` does not exist — use the reply_dir agent_send returned");
    let resolved = match crate::file_ops::resolve_in_single_root(dir, ctx) {
        Ok(resolved) => resolved,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Err(missing()),
        Err(error) => return Err(error.to_string()),
    };
    // symlink_metadata: a dir swapped for a symlink after resolution is not a dir.
    if !std::fs::symlink_metadata(&resolved).is_ok_and(|meta| meta.is_dir()) {
        return Err(missing());
    }
    Ok(resolved)
}

/// Read regular file `name` in `dir`; `None` = not there yet, an outside swap is an error.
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
    crate::file_ops::write_in_single_root(&path.to_string_lossy(), b"await_reply consumed\n", ctx)
        .map_err(|error| format!("write consumed marker: {error}"))
}

fn render_envelope(
    status: &str,
    content: &str,
    max_chars: usize,
) -> Result<RenderedOutput, String> {
    let value = serde_json::json!({
        "status": status,
        "content": content,
    });
    crate::render(&value, max_chars)
}

#[cfg(test)]
mod tests {
    use super::*;
    use chela_context::NO_TRUNCATION;
    use std::fs;

    /// A scratch parent (`<temp>/chela-await-<pid>-<name>`) for one test; the reply root
    /// lives inside it so "outside the root" is a sibling in the same scratch tree.
    fn scratch(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("chela-await-{}-{name}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    /// Create `root/<name>/reply.md` with `body` and return the dir.
    fn reply_dir(root: &Path, name: &str, body: &str) -> PathBuf {
        let dir = root.join(name);
        fs::create_dir_all(&dir).unwrap();
        fs::write(dir.join("reply.md"), body).unwrap();
        dir
    }

    fn input(dir: &Path, timeout: Option<u64>) -> Value {
        serde_json::json!({
            "reply_dir": dir.to_string_lossy(),
            "timeout_secs": timeout,
        })
    }

    #[test]
    fn file_found_returns_content_and_marks_consumed() {
        let dir = std::env::temp_dir().join(format!("chela-await-{}-found", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        fs::write(dir.join("reply.md"), "[Reply from psak | re: me] DONE pr=1").unwrap();

        // The reply dir is itself the reply root here; both spellings resolve inside.
        let out = run_await_reply_in(&input(&dir, Some(10)), NO_TRUNCATION, &dir).unwrap();
        assert!(out.text.contains("DONE pr=1"));
        assert!(out.text.contains("\"delivered\""));
        assert!(
            dir.join(".consumed").is_file(),
            "marker must exist after read"
        );
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn consumed_marker_short_circuits_second_call() {
        let dir = std::env::temp_dir().join(format!("chela-await-{}-consumed", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        fs::write(dir.join("reply.md"), "BODY").unwrap();
        fs::write(dir.join(".consumed"), b"x").unwrap();

        // timeout 0 would expire instantly if it polled — the short-circuit
        // must return before any waiting.
        let out = run_await_reply_in(&input(&dir, Some(0)), NO_TRUNCATION, &dir).unwrap();
        assert!(out.text.contains("BODY"));
        assert!(out.text.contains("\"consumed\""));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn missing_dir_is_immediate_error() {
        let dir = std::env::temp_dir().join(format!("chela-await-{}-missing", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let err = run_await_reply_in(&input(&dir, Some(0)), NO_TRUNCATION, &dir).unwrap_err();
        assert!(err.contains("does not exist"), "got: {err}");
    }

    #[test]
    fn timeout_expires_with_clear_error() {
        let dir = std::env::temp_dir().join(format!("chela-await-{}-timeout", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let start = std::time::Instant::now();
        let err = run_await_reply_in(&input(&dir, Some(1)), NO_TRUNCATION, &dir).unwrap_err();
        assert!(err.contains("timed out"), "got: {err}");
        // Must NOT have waited the full 5s poll interval past the deadline.
        assert!(start.elapsed().as_secs() < 10);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn empty_reply_dir_rejected() {
        let err = run_await_reply_in(
            &serde_json::json!({"reply_dir": "  "}),
            NO_TRUNCATION,
            Path::new("/unused-reply-root"),
        )
        .unwrap_err();
        assert!(err.contains("must not be empty"));
    }

    /// chela#131: absolute, `..` and symlink paths outside the root are refused before
    /// any read or write. (Mutation: drop the confinement check -> this test turns red.)
    #[test]
    fn await_reply_outside_root_refused() {
        let scratch = scratch("outside");
        let root = scratch.join("root");
        fs::create_dir_all(&root).unwrap();
        let victim = scratch.join("victim");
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
            let err = run_await_reply_in(&input(Path::new(&dir), Some(0)), NO_TRUNCATION, &root)
                .expect_err(name);
            assert!(
                err.contains("outside the allowed reply root"),
                "{name}: {err}"
            );
            assert!(
                !victim.join(".consumed").exists(),
                "{name}: no marker may be written outside the root"
            );
        }
        let _ = fs::remove_dir_all(&scratch);
    }

    /// chela#131: a reply dir under the root works, absolute path or bare id.
    #[test]
    fn await_reply_inside_root_works() {
        let scratch = scratch("inside");
        let root = scratch.join("root");
        let dir = reply_dir(&root, "abs", "INSIDE REPLY");
        let out = run_await_reply_in(&input(&dir, Some(0)), NO_TRUNCATION, &root).unwrap();
        assert!(
            out.text.contains("INSIDE REPLY") && out.text.contains("\"delivered\""),
            "{}",
            out.text
        );
        assert!(dir.join(".consumed").is_file());

        reply_dir(&root, "rel", "RELATIVE REPLY");
        let out2 = run_await_reply_in(
            &serde_json::json!({"reply_dir": "rel", "timeout_secs": 0}),
            NO_TRUNCATION,
            &root,
        )
        .unwrap();
        assert!(out2.text.contains("RELATIVE REPLY"), "{}", out2.text);
        let _ = fs::remove_dir_all(&scratch);
    }

    /// chela#131: a reply dir swapped to a symlink outside mid-poll is refused on the
    /// next access, nothing written outside. (Mutation: confine once -> this turns red.)
    #[cfg(unix)]
    #[test]
    fn await_reply_swapped_dir_refused() {
        let scratch = scratch("swapped");
        let root = scratch.join("root");
        fs::create_dir_all(&root).unwrap();
        let dir = root.join("swap");
        fs::create_dir_all(&dir).unwrap();
        let outside = scratch.join("outside");
        fs::create_dir_all(&outside).unwrap();
        fs::write(outside.join("reply.md"), "LEAKED").unwrap();

        let (call_root, call_dir) = (root.clone(), dir.clone());
        let waiting = std::thread::spawn(move || {
            run_await_reply_in(&input(&call_dir, Some(30)), NO_TRUNCATION, &call_root)
        });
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
            "no marker may be written outside the root"
        );
        let _ = fs::remove_dir_all(&scratch);
    }

    /// chela#131: the `.consumed` marker lands inside the reply dir only; a symlink to an
    /// outside file is refused and the outside file untouched.
    #[test]
    fn consumed_marker_written_inside_only() {
        let scratch = scratch("marker");
        let root = scratch.join("root");
        let dir = reply_dir(&root, "m1", "BODY");
        let out = run_await_reply_in(&input(&dir, Some(0)), NO_TRUNCATION, &root).unwrap();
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
            let dir2 = reply_dir(&root, "m2", "BODY2");
            std::os::unix::fs::symlink(&outside, dir2.join(".consumed")).unwrap();
            let err = run_await_reply_in(&input(&dir2, Some(0)), NO_TRUNCATION, &root).unwrap_err();
            assert!(err.contains("outside the allowed reply root"), "got: {err}");
            assert_eq!(fs::read_to_string(&outside).unwrap(), "untouched");
        }
        let _ = fs::remove_dir_all(&scratch);
    }
}
