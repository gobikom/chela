//! chela-kernel — the agentic loop, system-prompt assembly, and configuration.
//!
//! Depends on `chela-context` for the session store, usage accounting, and
//! tool-output rendering, and re-exports the pieces its own API surfaces so
//! downstream crates need only one `use`.
//!
//! `compact` holds compaction's orchestration half — the trigger, the provider
//! summarisation round-trip and the exhaustion verdict — and lives here rather
//! than in a dedicated crate because the loop is its only consumer. The pure
//! algorithm it drives is `chela_context::compaction`. `permissions` was the v0
//! allow-all policy `ConversationRuntime` enforced directly; as of chela#103 M1a
//! it is superseded by `chela-policy`'s `PolicyEngine` (see that module's docs)
//! and kept only so existing `PermissionPolicy::allow_all()` call sites keep
//! compiling. See PATCHES.md for both verdicts.

pub mod approval;
pub mod builtin_skills;
pub mod callback;
pub mod capability;
pub mod compact;
pub mod compact_transcript;
pub mod config;
pub mod conversation;
pub mod gate;
pub mod gate_rules;
pub mod interrupt;
pub mod irreversible;
pub mod permissions;
pub mod plan;
pub mod prompt;
pub mod secrets;
pub mod skill_engine;
pub mod skills;
pub mod steering;
pub mod supervisor;
pub mod wake;
pub mod worker;

pub use builtin_skills::{has_builtins, resolve_builtin, BUILTIN_NAMES};
pub use callback::{
    mailbox_root_missing, no_mailbox_root, one_line, refusal_word, refused_io_kind,
    send_delegation_callback, shown_caller, shown_untrusted, validate_reply_path, write_ping_reply,
    CallbackWriteOutcome, MailboxRoot, RefusalKind, NO_MAILBOX_ROOT,
};
pub use compact::{
    compact_session, estimate_session_tokens, is_context_exhausted, CompactionConfig,
    CompactionResult, COMPACT_SUMMARY_SYSTEM,
};
pub use config::{
    agent_config, default_home, event_log_config_if_enabled, event_log_path, hooks_fingerprint,
    ChelaConfig, ConfigError, EventLogConfig, LoopConfig, MemoryConfig, MemoryServerConfig,
    ModelSource, OAuthConfig, VerifyConfig, CHELA_HOME_ENV,
};
pub use conversation::{
    apply_task_tool_call, attachment_placeholder, done_reported_success, evaluate_policy,
    evaluate_with_approval, is_goal_tool, is_task_state_tool, parse_ping_prefix, typed_prompt,
    ApiClient, ApiRequest, ApprovedOutcome, AssistantEvent, AttachmentBlock, AttachmentDenial,
    AttachmentRefusal, BridgeCallResult, BridgeTool, BridgeToolHandler, ConversationRuntime,
    FailedCall, LiveSink, NoLiveSink, NoopObserver, PingContext, RuntimeError, SkillExecution,
    SkillPreparer, StaticToolExecutor, StreamOutcome, TaskBudgetReset, TaskOutcome, ToolError,
    ToolExecutor, TurnEnd, TurnObserver, TurnSkill, TurnSummary, UserFileRead, UserReadRefusal,
    UserShellLedger, UserShellOutcome, UserShellRun, ATTACHMENT_GATE_IDS, DONE_TOOL,
    READ_FILE_BLOCK_IDS, USER_SHELL_OUTPUT_MAX_BYTES, USER_SHELL_SHAREABLE,
};
pub use gate::{
    Composed, Gate, GateCtx, GateDecision, GateError, GatePoint, Verdict, REASON_MAX_BYTES,
};
pub use permissions::{PermissionMode, PermissionOutcome, PermissionPolicy};
pub use prompt::{
    load_system_prompt, model_guidance_sections, place_spawn_policy, prepend_bullets,
    rebuild_model_guidance, rebuild_model_sections, render_goal, render_task_state,
    strip_boundary_marker, wrap_task_state, ContextFile, InstructionScope, ProjectContext,
    PromptBuildError, SystemPromptBuilder, PLANNING_GUIDANCE, SPAWN_POLICY,
    SYSTEM_PROMPT_DYNAMIC_BOUNDARY,
};
pub use skills::{SkillDef, SkillRegistry};
pub use supervisor::{
    NudgeKind, NudgePolicy, Supervisor, SupervisorConfig, SupervisorError, TickOutcome,
};
pub use worker::{
    CadenceClock, Collected, DispatchId, InstantClock, Job, Liveness, NudgeCtx, NudgeOutcome,
    Worker, WorkerError, LEDGER_CALL_ID_PREFIX,
};

// Re-exported so `chela-tools` / `chela-providers` can depend on the kernel
// alone for the shared context types.
pub use chela_context::{
    AcStatus, AcceptanceCriterion, ContentBlock, ConversationMessage, MessageRole, Session,
    SessionError, TaskPhase, TaskState, TokenBudget, TokenUsage, UsageTracker,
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

/// Restores the process cwd on drop (also when the test panics). Take [`test_env_lock`] first and
/// keep it for as long as this guard lives.
#[cfg(test)]
pub(crate) struct CwdGuard(std::path::PathBuf);

#[cfg(test)]
impl CwdGuard {
    pub(crate) fn new() -> Self {
        Self(std::env::current_dir().expect("the test starts in a live cwd"))
    }
}

#[cfg(test)]
impl Drop for CwdGuard {
    fn drop(&mut self) {
        // A drop must not panic (chela#134 Low): if the directory is gone or the restore fails,
        // leaving the cwd as it is is better than aborting the test mid-unwind.
        let _ = std::env::set_current_dir(&self.0);
    }
}

#[cfg(test)]
#[allow(dead_code)]
mod exec_support {
    include!("../../../test-support/write_executable.rs");
}
