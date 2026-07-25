//! Context compaction — **v0 STUB: no-op.**
//!
//! claw-code's `runtime/compact.rs` (485 LOC) summarises and rewrites the
//! session when it grows. Compaction is v1 scope (Plan C), so v0 does not
//! compact: [`compact_session`] reports that the context is exhausted and
//! changes nothing. The exit-4 "context exhausted" path arrives with real
//! compaction in v1 — v0 surfaces the condition and lets the caller decide.
//! See PATCHES.md for the STUB verdict.

use chela_context::Session;

/// What the v1 compactor will be configured with. Unused in v0 beyond the
/// threshold check.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CompactionConfig {
    pub preserve_recent_messages: usize,
    pub max_estimated_tokens: usize,
}

impl Default for CompactionConfig {
    fn default() -> Self {
        Self {
            preserve_recent_messages: 4,
            max_estimated_tokens: 10_000,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CompactionResult {
    /// Always empty in v0 — no summary is produced.
    pub summary: String,
    pub compacted_session: Session,
    /// Always 0 in v0.
    pub removed_message_count: usize,
    /// True when the session is over threshold and v1 compaction *would* have
    /// run. Callers use this to report exhaustion instead of silently growing.
    pub context_exhausted: bool,
}

/// Rough token estimate: 4 chars per token over the plain-text projection.
///
/// Kept from upstream's heuristic so v1 can compare like for like.
#[must_use]
pub fn estimate_session_tokens(session: &Session) -> usize {
    session
        .messages
        .iter()
        .map(|message| message.plain_text().chars().count() / 4 + 1)
        .sum()
}

#[must_use]
pub fn should_compact(session: &Session, config: CompactionConfig) -> bool {
    session.messages.len() > config.preserve_recent_messages
        && estimate_session_tokens(session) >= config.max_estimated_tokens
}

/// v0: returns the session unchanged, flagging exhaustion when over threshold.
#[must_use]
pub fn compact_session(session: &Session, config: CompactionConfig) -> CompactionResult {
    CompactionResult {
        summary: String::new(),
        compacted_session: session.clone(),
        removed_message_count: 0,
        context_exhausted: should_compact(session, config),
    }
}

#[cfg(test)]
mod tests {
    use super::{compact_session, estimate_session_tokens, should_compact, CompactionConfig};
    use chela_context::{ConversationMessage, Session};

    fn session_with(messages: usize, text_len: usize) -> Session {
        let mut session = Session::new();
        for _ in 0..messages {
            session.push(ConversationMessage::user_text("x".repeat(text_len)));
        }
        session
    }

    #[test]
    fn stub_never_removes_messages() {
        let session = session_with(40, 4_000);
        let result = compact_session(&session, CompactionConfig::default());

        assert_eq!(result.removed_message_count, 0);
        assert_eq!(result.compacted_session, session);
        assert!(result.summary.is_empty());
    }

    #[test]
    fn flags_exhaustion_once_over_threshold() {
        let small = session_with(2, 10);
        assert!(!compact_session(&small, CompactionConfig::default()).context_exhausted);

        let large = session_with(40, 4_000);
        assert!(compact_session(&large, CompactionConfig::default()).context_exhausted);
        assert!(should_compact(&large, CompactionConfig::default()));
    }

    #[test]
    fn estimates_tokens_from_plain_text() {
        let session = session_with(1, 400);
        assert_eq!(estimate_session_tokens(&session), 101);
    }
}
