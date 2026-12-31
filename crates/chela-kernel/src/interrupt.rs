//! chela#651: the kernel-side, turn-scoped cancellation token and the
//! per-operation-class interrupt table (P1a, then P1a-int).
//!
//! The token is polled at the top of every turn-loop iteration and between
//! tool calls (P1a). P1a-int adds pre-emption for the operation classes that
//! can be stopped, and an honest report for the ones that cannot:
//!
//! | Operation class | On interrupt | Bound |
//! |---|---|---|
//! | Provider HTTP stream (direct API) | the `block_on` around the request races a 100 ms token tick and drops the request future, which closes the connection; the turn ends `interrupted` | ≤ 6 s (normally < 0.2 s) |
//! | `agent/` subprocess provider | process-group SIGTERM → 5 s → SIGKILL, then the leader is reaped | ≤ 6 s |
//! | Bash tool (and its whole process tree) | process-group SIGTERM → 5 s → SIGKILL, then reaped | ≤ 6 s |
//! | Kernel verification commands (`verify_commands` on `done`, `test_after_edit`) | own process group; the token is polled in the command's wait loop; on cancel: group SIGTERM → 5 s → SIGKILL (only if the group still exists), then reaped within 500 ms, and the result reports `cancelled` and — when the leader survived SIGKILL — a teardown-incomplete note (chela#675); the output pipes are each collected with a 2 s deadline and a 10 MiB capture cap (chunk deltas, linear memory, decoded whole so UTF-8 survives chunk seams), and the poll-driven drain re-checks its stop flag every 100 ms so an abandoned thread exits bounded even when a `setsid` escapee holds a pipe end — the turn cannot hang, every marker reaches the model on every result arm that presents output (a passing command's caveats ride along as `[verify passed with caveats]` without flipping the pass), and partial or capped output says so | ≤ 10 s + the 100 ms poll |
//! | `agent` sub-agent | The turn token stops waiting children, including running background children that observe it. Each child sweeps its command groups before exiting. | ≤ 6 s for the foreground turn |
//! | Every other tool: MCP stdio calls, file Read/Write/Edit, fetch, tmux/agent control | not pre-empted. `interrupt_pending {tool}` is emitted at once; the turn ends `interrupted` when the call returns (an MCP call is still bounded by chela-rpc's request timeout) | the tool's own bound; none for a blocked syscall |
//!
//! An uninterruptible blocked syscall (hung NFS, a D-state process) has no
//! bound: the turn ends only when the syscall returns. A second terminal
//! signal ends the process (session mode, and — chela#827 PR-A — plain
//! `--interactive`'s second SIGINT within its window, or its first
//! SIGHUP/SIGTERM), but a D-state syscall delays even that until it returns.
//!
//! ## Error-path precedence (one rule, `ConversationRuntime::interrupt_ends_turn`)
//!
//! An interrupt observed on a `run_turn` error path ends the turn
//! `interrupted` ONLY when that path's own outcome is not terminal. It never
//! drops or truncates history, never leaves a `tool_use` without a
//! `tool_result`, and never masks a terminal outcome.
//!
//! | Arm | Under an interrupt | Boundary test |
//! |---|---|---|
//! | Provider error (dropped request) | `Interrupted` | `a_provider_error_during_an_interrupt_ends_the_turn_interrupted` |
//! | Provider error that is a terminal policy block (agent/ bridge) | stays `Err` (exit code kept) | `precedence_a_terminal_policy_error_from_the_provider_is_not_an_interrupt` |
//! | In-loop `DenyTerminal` | stays `Err` (never re-read) | `precedence_a_deny_terminal_keeps_its_exit_code_under_an_interrupt` |
//! | Transient retry backoff | backoff cut short, or an interrupt before the retry's first loop-top check keeps the failed attempt; `Interrupted`, no second request | `precedence_an_interrupt_during_a_retry_backoff_ends_the_turn_at_once`, `interrupt_before_retry_keeps_work_and_steer_and_acks_mail_once` |
//! | Context overflow → compaction completed, exhausted | stays `Err` (exhaustion kept) | `precedence_a_completed_exhausting_compaction_wins_over_an_interrupt` |
//! | Context overflow → summariser dropped by the interrupt | `Interrupted`, no retry, history untouched | `an_interrupt_during_overflow_compaction_ends_the_turn_without_a_retry` |
//! | Proactive compaction, summariser dropped (`SummariserFailed`) | no drop-oldest fallback; history untouched; `Interrupted` | `an_interrupted_summariser_never_rewrites_history` |
//! | Tool returns an error | error `tool_result` (data); the next tool never runs; every `tool_use` answered; `Interrupted` | `precedence_a_failing_tool_under_an_interrupt_ends_the_turn_answered` |
//! | Between tools / loop top (P1a) | `Interrupted`; unrun `tool_use`s answered | `interrupt_between_tools_ends_turn_and_keeps_every_tool_use_answered` |
//! | Overflow → second consecutive decline (`compact declined 2 times`) | deliberately DEFERRED: an interrupted compaction is not a decline, so the turn ends `Interrupted` and the next turn re-detects a real mismatch after two more overflows | covered by the overflow rows |
//! | Skill bash steps | stop before the next step; the running step's bash tree is torn down | bash teardown tests (no dedicated skill test) |
//! | Iteration backstop, `build_assistant_message`, non-retryable / retries-exhausted | never read the token; the loop-top poll precedes them, and a dropped request returns `Err` before assembly | — (no interrupt branch to test) |
//! | Session spool latch (session-level) | exit 10 regardless of the turn outcome (`final_exit_code` reads the latch first) | `spool_write_failure_latches_fail_closed`, `ci/test-session-dir.sh` full-disk case |
//!
//! The token is an `Arc<AtomicBool>` meaning "cancel was requested for the
//! CURRENT turn", plus the name of the non-pre-emptible operation running
//! now (for `interrupt_pending`). The supervisor owns set/clear (it re-arms
//! the token before each turn); operation sites only ever POLL it. Session
//! mode and plain `--interactive` (chela#827 PR-A) both install it as the
//! process-wide [`session_token`] so tools and providers reach it without a
//! new trait method on every executor and client wrapper. A one-shot (`-p`)
//! uses a process-group sweep on terminal signals rather than turn cancellation.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;

/// How often an async operation site re-checks the token.
pub const POLL_INTERVAL: Duration = Duration::from_millis(100);
/// Grace between the process-group SIGTERM and SIGKILL (plan: 5 s).
pub const TERM_GRACE: Duration = Duration::from_secs(5);

/// A turn-scoped cancellation flag, shared between the supervisor (which sets
/// it on `interrupt`/`end`/terminal SIGTERM) and the turn loop and operation
/// sites (which poll it).
#[derive(Clone, Default)]
pub struct CancellationToken {
    cancelled: Arc<AtomicBool>,
    /// The non-pre-emptible operation running now, if any.
    pending_op: Arc<Mutex<Option<String>>>,
}

impl CancellationToken {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Request cancellation of the current turn. Idempotent — a second trigger
    /// is a no-op (plan, control-class demux).
    pub fn cancel(&self) {
        self.cancelled.store(true, Ordering::SeqCst);
    }

    /// True once cancelled. Clearing happens ONLY via [`Self::reset`] on the
    /// supervisor side at a turn boundary, never at an operation site.
    #[must_use]
    pub fn is_cancelled(&self) -> bool {
        self.cancelled.load(Ordering::SeqCst)
    }

    /// Re-arm for the next turn (supervisor-only).
    pub fn reset(&self) {
        self.cancelled.store(false, Ordering::SeqCst);
    }

    /// Mark `tool` as running. A tool the interrupt cannot pre-empt is
    /// recorded so the interrupt can report `interrupt_pending {tool}`; the
    /// record is cleared when the guard drops (also on unwind).
    #[must_use]
    pub fn enter_tool(&self, tool: &str) -> OperationGuard {
        let pending = (!is_preemptible_tool(tool)).then(|| tool.to_string());
        *lock(&self.pending_op) = pending;
        OperationGuard {
            slot: Arc::clone(&self.pending_op),
        }
    }

    /// The non-pre-emptible tool running now, if any.
    #[must_use]
    pub fn pending_tool(&self) -> Option<String> {
        lock(&self.pending_op).clone()
    }

    /// A live, dependency-free handle onto the same pending-tool slot
    /// `pending_tool()` reads. chela#827 PR-C: lets chela-transport show the
    /// pending tool in its spinner via plain data
    /// (`Arc<Mutex<Option<String>>>`, same pattern as
    /// `TextRenderer::last_context_pct`) instead of depending on this crate.
    #[must_use]
    pub fn pending_op_handle(&self) -> Arc<Mutex<Option<String>>> {
        Arc::clone(&self.pending_op)
    }

    /// Resolves once the token is cancelled (polled every [`POLL_INTERVAL`]).
    pub async fn cancelled_wait(&self) {
        while !self.is_cancelled() {
            tokio::time::sleep(POLL_INTERVAL).await;
        }
    }
}

/// Clears the running-operation record on drop.
pub struct OperationGuard {
    slot: Arc<Mutex<Option<String>>>,
}

impl Drop for OperationGuard {
    fn drop(&mut self) {
        *lock(&self.slot) = None;
    }
}

fn lock(slot: &Mutex<Option<String>>) -> std::sync::MutexGuard<'_, Option<String>> {
    // A poisoned slot only ever holds a tool name, so the data is still
    // valid to recover — but poisoning means a panic happened somewhere,
    // which is a real bug. Log once rather than recover silently, matching
    // the established convention for the identical failure mode on the
    // renderer mutex (crates/chela/src/main.rs's lock_renderer).
    slot.lock().unwrap_or_else(|e| {
        static WARNED: AtomicBool = AtomicBool::new(false);
        if !WARNED.swap(true, Ordering::Relaxed) {
            eprintln!("chela: pending-op mutex poisoned — recovering (a panic occurred elsewhere)");
        }
        e.into_inner()
    })
}

/// Sleep up to `duration`, waking within [`POLL_INTERVAL`] once `token` is
/// cancelled — so a retry or auth backoff never outlasts an interrupt.
pub fn sleep_unless_cancelled(token: Option<&CancellationToken>, duration: Duration) {
    let deadline = std::time::Instant::now() + duration;
    loop {
        let now = std::time::Instant::now();
        if now >= deadline || token.is_some_and(CancellationToken::is_cancelled) {
            return;
        }
        std::thread::sleep((deadline - now).min(POLL_INTERVAL));
    }
}

/// The tools an interrupt pre-empts (process-group teardown). Everything
/// else runs to completion and gets `interrupt_pending`.
///
/// chela#827 PR-C: `await_reply` stays OUT of this list on purpose. It has
/// no process group to tear down — it cancels cooperatively, polling this
/// same token inside its own sleep loop and returning an `interrupted`
/// result within one poll tick. Pre-emptible here would mean "the
/// supervisor kills it", which is the wrong mechanism for a plain poll loop
/// and would also stop it being reported `interrupt_pending`/`pending_tool`
/// while it waits.
#[must_use]
pub fn is_preemptible_tool(tool: &str) -> bool {
    // chela#750: `agent` too: its runner kills the child's process group on this token.
    matches!(tool, "bash" | "agent")
}

static SESSION_TOKEN: OnceLock<CancellationToken> = OnceLock::new();

/// Session mode and plain `--interactive` (chela#827 PR-A) both call this:
/// make `token` the process-wide turn token that tools and providers poll.
/// The first install wins; returns false if a different token was already
/// installed.
pub fn install_session_token(token: &CancellationToken) -> bool {
    let installed = SESSION_TOKEN.get_or_init(|| token.clone());
    Arc::ptr_eq(&installed.cancelled, &token.cancelled)
}

/// The process-wide turn token, if session mode or plain `--interactive`
/// installed one.
#[must_use]
pub fn session_token() -> Option<&'static CancellationToken> {
    SESSION_TOKEN.get()
}

impl std::fmt::Debug for CancellationToken {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CancellationToken")
            .field("cancelled", &self.is_cancelled())
            .field("pending_tool", &self.pending_tool())
            .finish()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn token_cancel_is_idempotent_and_reset_rearms() {
        let token = CancellationToken::new();
        assert!(!token.is_cancelled());
        token.cancel();
        token.cancel(); // idempotent
        assert!(token.is_cancelled());
        token.reset();
        assert!(!token.is_cancelled());
    }

    #[test]
    fn clones_share_the_flag() {
        let token = CancellationToken::new();
        let twin = token.clone();
        twin.cancel();
        assert!(token.is_cancelled());
    }

    #[test]
    fn only_a_non_preemptible_tool_is_reported_pending_and_only_while_it_runs() {
        let token = CancellationToken::new();
        {
            let _bash = token.enter_tool("bash");
            assert_eq!(
                token.pending_tool(),
                None,
                "bash is pre-empted, not pending"
            );
        }
        {
            let _read = token.enter_tool("read_file");
            assert_eq!(token.clone().pending_tool().as_deref(), Some("read_file"));
        }
        assert_eq!(token.pending_tool(), None, "cleared when the tool returns");
    }

    #[test]
    fn pending_op_handle_reflects_live_enter_tool_mutations() {
        let token = CancellationToken::new();
        let handle = token.pending_op_handle();
        assert_eq!(*handle.lock().unwrap(), None);
        let _guard = token.enter_tool("await_reply");
        assert_eq!(*handle.lock().unwrap(), Some("await_reply".to_string()));
        drop(_guard);
        assert_eq!(*handle.lock().unwrap(), None);
    }

    #[test]
    fn cancelled_wait_resolves_after_cancel() {
        let token = CancellationToken::new();
        let twin = token.clone();
        std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(150));
            twin.cancel();
        });
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_time()
            .build()
            .expect("runtime");
        let start = std::time::Instant::now();
        runtime.block_on(token.cancelled_wait());
        assert!(start.elapsed() < Duration::from_secs(2));
    }
}
