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

use std::fs;
use std::path::Path;
use std::time::Duration;

use serde::Deserialize;
use serde_json::Value;

use chela_context::RenderedOutput;

/// Poll interval for the reply file.
const POLL_INTERVAL_SECS: u64 = 5;
/// Default timeout: 5 minutes (matches agent_send reply conventions).
const DEFAULT_TIMEOUT_SECS: u64 = 300;

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct AwaitReplyInput {
    /// Reply directory returned by `agent_send` (`reply_dir` field).
    reply_dir: String,
    /// Max seconds to wait before giving up. Default 300.
    timeout_secs: Option<u64>,
}

/// Run the `await_reply` tool.
///
/// # Errors
/// Returns a message string (caller renders it as an error tool_result) when
/// the dir does not exist, the timeout expires, or the files are unreadable.
pub(crate) fn run_await_reply(
    input_value: &Value,
    max_chars: usize,
) -> Result<RenderedOutput, String> {
    let input: AwaitReplyInput =
        serde_json::from_value(input_value.clone()).map_err(|error| error.to_string())?;
    let dir = input.reply_dir.trim();
    if dir.is_empty() {
        return Err("reply_dir must not be empty".to_string());
    }
    let dir_path = Path::new(dir);
    if !dir_path.is_dir() {
        return Err(format!(
            "reply dir `{dir}` does not exist — use the reply_dir agent_send returned"
        ));
    }
    let reply_file = dir_path.join("reply.md");
    let consumed_marker = dir_path.join(".consumed");
    let timeout = Duration::from_secs(input.timeout_secs.unwrap_or(DEFAULT_TIMEOUT_SECS));

    // Already-consumed: return the same content immediately — the model
    // re-calling await_reply must not re-poll or error.
    if consumed_marker.is_file() && reply_file.is_file() {
        let content = fs::read_to_string(&reply_file).map_err(|e| e.to_string())?;
        return render_envelope("consumed", &content, max_chars);
    }

    let deadline = std::time::Instant::now() + timeout;
    loop {
        if reply_file.is_file() {
            let content = fs::read_to_string(&reply_file).map_err(|e| e.to_string())?;
            // Marker AFTER the read: a failed write leaves the pair
            // re-readable rather than marking an unread reply consumed.
            fs::write(&consumed_marker, b"await_reply consumed\n")
                .map_err(|e| format!("write consumed marker: {e}"))?;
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

        let out = run_await_reply(&input(&dir, Some(10)), NO_TRUNCATION).unwrap();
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
        let out = run_await_reply(&input(&dir, Some(0)), NO_TRUNCATION).unwrap();
        assert!(out.text.contains("BODY"));
        assert!(out.text.contains("\"consumed\""));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn missing_dir_is_immediate_error() {
        let err = run_await_reply(
            &serde_json::json!({"reply_dir": "/nonexistent/await-test-dir"}),
            NO_TRUNCATION,
        )
        .unwrap_err();
        assert!(err.contains("does not exist"));
    }

    #[test]
    fn timeout_expires_with_clear_error() {
        let dir = std::env::temp_dir().join(format!("chela-await-{}-timeout", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let start = std::time::Instant::now();
        let err = run_await_reply(&input(&dir, Some(1)), NO_TRUNCATION).unwrap_err();
        assert!(err.contains("timed out"), "got: {err}");
        // Must NOT have waited the full 5s poll interval past the deadline.
        assert!(start.elapsed().as_secs() < 10);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn empty_reply_dir_rejected() {
        let err =
            run_await_reply(&serde_json::json!({"reply_dir": "  "}), NO_TRUNCATION).unwrap_err();
        assert!(err.contains("must not be empty"));
    }
}
