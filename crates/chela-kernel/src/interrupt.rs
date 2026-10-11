//! chela#651 P1a: the kernel-side, turn-scoped cancellation token.
//!
//! What P1a delivers: the token is polled at the top of every turn-loop
//! iteration and between tool calls. An interrupt therefore ends the turn
//! as `turn_end {stop_reason: interrupted}` at the next poll point; an
//! in-flight provider call or a running tool runs to completion first (no
//! pre-emption, no time bound).
//!
//! Target, delivered by sub-PR P1a-int (PSak L2 2026-10-10, H11 split,
//! recorded on #651) — NOT implemented here:
//!
//! | Operation class | On interrupt | Bound |
//! |---|---|---|
//! | Provider HTTP stream | read loop polls the token between chunks, 1 s socket read timeout, drops the stream | ≤ 6 s |
//! | `agent/` subprocess, Bash, child-spawning tools | process-group SIGTERM → 5 s → SIGKILL, then reaped | ≤ 6 s |
//! | MCP stdio calls, sync file syscalls | not pre-empted; `interrupt_pending {tool}` is emitted | chela-rpc timeout / none |
//!
//! The token is deliberately tiny: an `Arc<AtomicBool>` meaning "cancel was
//! requested for the CURRENT turn". The supervisor owns set/clear (it
//! re-arms the token before each turn); operation sites only ever POLL it.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

/// A turn-scoped cancellation flag, shared between the supervisor (which sets
/// it on `interrupt`/`end`/terminal SIGTERM) and the turn loop (which polls it
/// before each provider request and between tool calls).
#[derive(Clone, Default)]
pub struct CancellationToken {
    cancelled: Arc<AtomicBool>,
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
}

impl std::fmt::Debug for CancellationToken {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CancellationToken")
            .field("cancelled", &self.is_cancelled())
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
}
