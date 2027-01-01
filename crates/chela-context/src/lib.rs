//! chela-context — session store, JSON plumbing, usage accounting, the single
//! home for tool-output rendering, and the pure half of context compaction.
//!
//! This is the base layer of the workspace: it depends on no other chela crate.
//! `session` and `usage` are mutually recursive upstream (a message carries
//! `TokenUsage`, a tracker is rebuilt from a `Session`) and `session` renders
//! through `json`, so all three live here together — see PATCHES.md for the
//! placement deviation from the extraction map (PSak ruling 2026-07-25).

pub mod compaction;
pub mod delegation;
pub mod git_cmd;
pub mod json;
pub mod ledger;
pub mod mailbox;
pub mod paid_budget;
pub mod redactor;
pub mod render;
#[cfg(test)]
#[path = "../../chela-transport/src/scale_budget.rs"]
mod scale_budget;
pub mod session;
pub mod store;
pub mod tool_cache;
pub mod usage;
pub mod worker_result;

pub use git_cmd::{
    attr_source_supported, diff_lines_since, hardened_git, hardened_git_diff,
    hardened_git_unprobed, head_commit, repo_top_level,
};
#[cfg(unix)]
pub use worker_result::ParentDirGuard;
pub use worker_result::{truncate_at_char_boundary, WorkerResult, WorkerStatus};

pub use chela_transport::text::{Milestone, Preview, ResultStatus, ToolDisplay};
pub use compaction::{
    compact, drop_unmatched_results, echoed_reasoning_start, estimate_message_tokens,
    estimate_messages_tokens, first_paired_index, rebuild_session, render_for_summary,
    SUMMARY_PREFIX,
};
pub use delegation::{extract_prefix_field, parse_delegation, DelegationInfo};
pub use json::{JsonError, JsonValue};
pub use render::{
    render_tool_output, render_tool_output_with_limit, truncate_output, truncate_output_masked,
    RenderedOutput, ToolOutputBudgets, DEFAULT_MAX_OUTPUT_CHARS, HALVE_AT_PCT, HEAD_PERCENT,
    NO_TRUNCATION, QUARTER_ABOVE_PCT,
};
pub use session::{
    task_state_from_json, AcStatus, AcceptanceCriterion, ContentBlock, ConversationMessage,
    MessageOrigin, MessageRole, Session, SessionError, TaskPhase, TaskState,
    BRIDGE_CALL_NOT_RECORDED, UNASSIGNED_MESSAGE_ID,
};
pub use store::{
    fts_quote, open_read_only, search, session_messages, ArchivedTaskRecord, CanonicalCwd,
    ContinueContext, GoalRow, LedgerProbe, OwnCwdError, ReadOnlyDb, ResumedState, SearchError,
    SearchResult, Selected, SessionHit, SessionMessage, SessionMessagesError, SessionStore,
    SessionSummary, SessionTranscript, SkippedHits, StoreError,
};
pub use tool_cache::{
    cache_policy_for, CachePolicy, CacheStats, ContentWitness, FileFingerprint, HitKind,
    ToolResultCache,
};
pub use usage::{
    call_cost_usd, context_window_for, context_window_for_model, format_usd,
    is_context_overflow_text, pricing_for, pricing_for_model, ModelEntry, ModelPricing, ModelTable,
    PricingSource, Spend, TokenBudget, TokenUsage, UsageCostEstimate, UsageTracker,
    CONTEXT_OVERFLOW_PHRASES, DEFAULT_CONTEXT_WINDOW,
};
