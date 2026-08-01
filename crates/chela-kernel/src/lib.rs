//! chela-kernel — the agentic loop, system-prompt assembly, and configuration.
//!
//! Depends on `chela-context` for the session store, usage accounting, and
//! tool-output rendering, and re-exports the pieces its own API surfaces so
//! downstream crates need only one `use`.
//!
//! v0 stubs live here rather than in `chela-policy`/a compaction crate because
//! the loop is their only consumer: `permissions` is allow-all and `compact` is
//! a no-op until v1. See PATCHES.md for both verdicts.

pub mod compact;
pub mod config;
pub mod conversation;
pub mod permissions;
pub mod prompt;

pub use compact::{
    compact_session, estimate_session_tokens, should_compact, CompactionConfig, CompactionResult,
};
pub use config::{default_home, ChelaConfig, ConfigError, LoopConfig, OAuthConfig, CHELA_HOME_ENV};
pub use conversation::{
    ApiClient, ApiRequest, AssistantEvent, ConversationRuntime, NoopObserver, RuntimeError,
    StaticToolExecutor, ToolError, ToolExecutor, TurnEnd, TurnObserver, TurnSummary, DONE_TOOL,
};
pub use permissions::{PermissionMode, PermissionOutcome, PermissionPolicy};
pub use prompt::{
    load_system_prompt, prepend_bullets, ContextFile, ProjectContext, PromptBuildError,
    SystemPromptBuilder, SYSTEM_PROMPT_DYNAMIC_BOUNDARY,
};

// Re-exported so `chela-tools` / `chela-providers` can depend on the kernel
// alone for the shared context types.
pub use chela_context::{
    ContentBlock, ConversationMessage, MessageRole, Session, SessionError, TokenBudget, TokenUsage,
    UsageTracker,
};

/// Serialises tests that mutate process-wide environment variables.
///
/// Copied from claw-code `runtime/lib.rs`: `HOME`/`CHELA_HOME` are global, so
/// two tests swapping them concurrently corrupt each other.
#[cfg(test)]
pub(crate) fn test_env_lock() -> std::sync::MutexGuard<'static, ()> {
    static LOCK: std::sync::OnceLock<std::sync::Mutex<()>> = std::sync::OnceLock::new();
    LOCK.get_or_init(|| std::sync::Mutex::new(()))
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}
