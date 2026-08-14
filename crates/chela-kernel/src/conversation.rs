//! The agentic loop: user input → assistant turn → tool dispatch → repeat.
//!
//! Derived from claw-code `runtime/conversation.rs` (972 LOC). Slimmed for v0:
//! the `HookRunner` pre/post-tool machinery is DELETED (hooks are v2). As of M3
//! the loop compacts for real, on the provider's own token counts rather than a
//! character estimate — see [`crate::compact`]. See PATCHES.md.

use std::collections::BTreeMap;
use std::fmt::{Display, Formatter};

use chela_context::{
    ContentBlock, ConversationMessage, Session, TokenBudget, TokenUsage, UsageTracker,
};

use chela_policy::{PolicyContext, PolicyDecision, PolicyEngine};

use crate::compact::{compact_session, is_context_exhausted, CompactionConfig};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ApiRequest {
    pub system_prompt: Vec<String>,
    pub messages: Vec<ConversationMessage>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AssistantEvent {
    TextDelta(String),
    ToolUse {
        id: String,
        name: String,
        input: String,
    },
    Usage(TokenUsage),
    /// Tokens spent in earlier subprocess turns that `Usage` does not cover.
    /// Folded into cumulative cost via `record_side_call`, not into occupancy.
    CostTail(TokenUsage),
    MessageStop,
    /// Tool call already executed by a subprocess (agent/ mode).
    /// Telemetry only — must NOT become ContentBlock::ToolUse.
    SubprocessToolCall {
        name: String,
        input: String,
    },
    /// A tool call was denied by the bridge's policy engine (agent/ mode).
    /// Mapped to `TurnObserver::on_policy_block` in the subprocess branch
    /// of `run_turn`, same as `SubprocessToolCall` maps to `on_tool_call`.
    SubprocessPolicyBlock {
        policy_id: String,
        reason: String,
    },
}

#[derive(Clone, Debug)]
pub struct StreamOutcome {
    pub events: Vec<AssistantEvent>,
    pub provider_finished: bool,
}

pub trait ApiClient {
    fn stream(&mut self, request: ApiRequest) -> Result<StreamOutcome, RuntimeError>;

    /// Drop any server-side conversation state (subprocess session, response ID, etc.)
    /// so the next `stream()` starts a fresh conversation.
    ///
    /// Default `Ok(())`: direct-API clients (Responses API with no server state) need
    /// not implement this. Subprocess-based clients (agent/ mode) MUST override to
    /// drop the subprocess session, preventing Claude-side context from leaking
    /// across tasks.
    fn reset_conversation(&mut self) -> Result<(), RuntimeError> {
        Ok(())
    }
}

impl ApiClient for Box<dyn ApiClient> {
    fn stream(&mut self, request: ApiRequest) -> Result<StreamOutcome, RuntimeError> {
        (**self).stream(request)
    }

    fn reset_conversation(&mut self) -> Result<(), RuntimeError> {
        (**self).reset_conversation()
    }
}

pub trait ToolExecutor {
    fn execute(&mut self, tool_name: &str, input: &str) -> Result<String, ToolError>;

    /// Context occupancy, in whole percent, at the start of this turn.
    ///
    /// Additive with a default body on purpose: many `ToolExecutor` impls exist
    /// across the workspace's tests, and a required method would break every one
    /// of them to tell most of them something they do not use. Ignoring occupancy
    /// is a valid implementation — it means "never tighten".
    ///
    /// The value is floored to a whole percent by the caller. Sub-percent
    /// precision is not meaningful here: nothing terminates on this number, it
    /// only selects a wider or narrower ceiling for one tool result.
    fn set_context_pct(&mut self, _pct: u8) {}

    /// Drop any cached tool results, because the session has been rewritten
    /// beneath the executor.
    ///
    /// A cache entry stands for a result the model can still see in its history.
    /// Compaction can summarise that message away, drop it, or — subtler — leave
    /// it in place with its body cut down by `truncate_oversized_message`. In
    /// every one of those cases a stub served afterwards would point at content
    /// that is no longer there.
    ///
    /// This stops NEW stubs being served. It cannot reach a stub already written
    /// into the history — that one carries its own caveat instead, telling the
    /// model to re-read if the earlier result "is no longer visible above"
    /// (`chela_context::tool_cache`). The two are complementary: this prevents the
    /// dangling pointer, the caveat handles the one that already exists.
    ///
    /// Additive with a default body, for the same reason as
    /// [`Self::set_context_pct`]: the workspace is full of `ToolExecutor` impls
    /// in tests, and an executor with no cache has nothing to drop.
    fn invalidate_tool_cache(&mut self) {}
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ToolError {
    message: String,
}

impl ToolError {
    #[must_use]
    pub fn new(message: impl Into<String>) -> Self {
        Self {
            message: message.into(),
        }
    }
}

impl Display for ToolError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.message)
    }
}

impl std::error::Error for ToolError {}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RuntimeError {
    message: String,
    /// `Some` only for a terminal L1 policy-capability denial. See [`Self::policy_blocked`].
    policy_id: Option<String>,
    /// Mid-run authentication/authorization failure (chela#116 item 1).
    auth_failure: bool,
}

impl RuntimeError {
    #[must_use]
    pub fn new(message: impl Into<String>) -> Self {
        Self {
            message: message.into(),
            policy_id: None,
            auth_failure: false,
        }
    }

    /// A mid-run authentication failure (401/403 during a turn, not at startup).
    #[must_use]
    pub fn auth(message: impl Into<String>) -> Self {
        Self {
            message: message.into(),
            policy_id: None,
            auth_failure: true,
        }
    }

    /// A terminal L1 policy-capability denial (chela#103 M1b), distinct from every other
    /// `RuntimeError`: a caller uses [`Self::policy_id`] to map this specifically onto
    /// `ExitCode::PolicyBlock` rather than the generic failure code every other variant of
    /// this error maps to.
    ///
    /// `pub` (not `pub(crate)`) so a downstream crate's own tests — e.g. `chela`'s exit-code
    /// mapping — can construct one directly rather than driving a whole `run_turn` to
    /// produce it.
    #[must_use]
    pub fn policy_blocked(policy_id: &str, reason: &str) -> Self {
        Self {
            message: reason.to_string(),
            policy_id: Some(policy_id.to_string()),
            auth_failure: false,
        }
    }

    /// `Some` only for a terminal L1 policy-capability denial. Every other `RuntimeError`
    /// (a stream fault, an iteration ceiling, a provider error) is `None`.
    #[must_use]
    pub fn policy_id(&self) -> Option<&str> {
        self.policy_id.as_deref()
    }

    #[must_use]
    pub fn is_auth_failure(&self) -> bool {
        self.auth_failure
    }
}

impl Display for RuntimeError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.message)
    }
}

impl std::error::Error for RuntimeError {}

/// Occupancy above which a compaction that freed nothing ends the turn.
///
/// Well above the 80% compaction TRIGGER on purpose. Between the two the loop keeps
/// working: it has real room left, each iteration grows the session and moves the local
/// estimate toward its target, and a compaction that declines today becomes an effective
/// one a turn or two later. Stopping at the trigger instead would end healthy runs with a
/// fifth of the window unused, which is what an earlier version of this did.
const CRITICAL_OCCUPANCY_PCT: f32 = 95.0;

/// Name of the tool whose successful call ends the turn.
///
/// Defined here rather than in `chela-tools` because the loop is what gives it meaning;
/// `chela-tools` re-exports this one so the name cannot drift between the crate that
/// declares the tool and the crate that acts on it.
pub const DONE_TOOL: &str = "done";

/// Whether a [`DONE_TOOL`] call claims the task SUCCEEDED, given the `success` field that
/// call carried (`None` when the field was absent).
///
/// This is the ONLY place the absent-means-success default is defined. Two crates need the
/// same answer — the loop, to decide how the turn ended, and `chela-tools`, to echo the
/// resolved value back to the model — and a second `unwrap_or` in either of them would be
/// free to drift from this one silently, so both call this instead.
///
/// Absent means success because `done` shipped without the field: a caller written against
/// that schema says "I finished" by omitting it, and reading omission as failure would
/// retroactively fail every run made before the field existed.
#[must_use]
pub fn done_reported_success(success: Option<bool>) -> bool {
    success.unwrap_or(true)
}

/// The `success` value a [`DONE_TOOL`] call's raw input JSON carries. `None` ONLY when the
/// field is genuinely absent — never when it is present and unreadable.
///
/// That distinction is the whole point. `None` resolves to success via
/// [`done_reported_success`], so folding "present but not a boolean" into it would report a
/// claim we could not read as a claim of success, and exit 0 on a run the model may have been
/// trying to fail. A present-but-unreadable value is therefore NOT a success claim, and the
/// exit code says so.
///
/// This holds for every [`ToolExecutor`], which is why it is decided here. `chela-tools`
/// rejects such a call before the loop sees it, so on the shipped path this branch is
/// unreachable — but that is a property of one executor, not of the kernel, and a guarantee
/// that depends on which implementation happens to be wired in is not one the kernel can
/// state. An input that does not parse at all is different again: no `done` claim was
/// recoverable from it, so it is treated as absent rather than as a reported failure.
///
/// Read from the call's INPUT rather than from the tool's rendered output: that rendering is
/// a presentation format owned by `chela-tools`, and parsing it here would break the loop
/// every time the format changed.
fn reported_success_field(input: &str) -> Option<bool> {
    let input = serde_json::from_str::<serde_json::Value>(input).ok()?;
    input
        .get("success")
        .map(|value| value.as_bool().unwrap_or(false))
}

/// Why the loop stopped.
///
/// An enum rather than a `bool` because "the agent said it was finished" and "the agent
/// stopped talking" are different events that a caller must be able to tell apart, and a
/// boolean named for one of them invites reading the other as its negation plus a judgement.
/// Every variant describes an ORDERLY exit; a turn that fails returns `Err` and produces no
/// summary at all.
///
/// **No variant is evidence about the task.** [`Self::Done`] and [`Self::DoneFailed`] relay
/// what the model reported through `done`'s `success` field, and nothing checks that report —
/// the outcome was claimed, not measured. Grading a run against its actual result is future
/// work; see chela#28.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TurnEnd {
    /// A [`DONE_TOOL`] call succeeded and reported the task done.
    Done,
    /// A [`DONE_TOOL`] call succeeded and reported the task NOT done — the agent finished
    /// the turn cleanly having given up on the work.
    ///
    /// A third variant rather than a field on [`Self::Done`] so that every `match` on this
    /// enum stops compiling until it accounts for the case; a boolean would default the
    /// unconsidered reader into the success arm, which is the direction that misleads.
    DoneFailed,
    /// The assistant produced a turn with no tool calls, without ever calling `done`.
    AssistantStopped,
    /// The budget said the context was full and compaction could not give the loop room
    /// to continue (chela#108). The one ending that is a property of the harness rather
    /// than a report from the model.
    ///
    /// TWO conditions reach it. Either the compacted session is still over its local
    /// target ([`crate::compact::is_context_exhausted`]), or the window is past
    /// [`CRITICAL_OCCUPANCY_PCT`] and compaction freed nothing
    /// ([`crate::compact::CompactionResult::freed_room`]). The second is not a
    /// restatement of the first: it covers the case where the provider's count and the
    /// local estimate disagree, so the session looks small while the window is nearly
    /// gone. Merely freeing nothing is NOT enough — see `compact_now`.
    ///
    /// A variant rather than a bool for the same reason [`Self::DoneFailed`] is one:
    /// every `match` stops compiling until it accounts for the case, where a flag
    /// would let an unconsidered reader fall into the success arm.
    ContextExhausted,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TurnSummary {
    pub assistant_messages: Vec<ConversationMessage>,
    pub tool_results: Vec<ConversationMessage>,
    pub iterations: usize,
    pub usage: TokenUsage,
    /// [`crate::compact::is_context_exhausted`] measured against the session this turn
    /// left behind — the same one answer [`TurnEnd::ContextExhausted`] and exit 4 read.
    ///
    /// Still independent of [`Self::ended`], and still measured after the loop rather
    /// than being a reason the loop stopped: a turn can end on `done` with the session
    /// over target, and one that never crossed the compaction trigger can be over it
    /// too, because this is a local estimate and the trigger is the provider's count.
    ///
    /// The converse does NOT hold, and the direction matters: `ended ==
    /// ContextExhausted` does not imply this is true. That ending also covers the case
    /// where compaction freed nothing while the budget read full — the session is then
    /// UNDER its local target and this field is `false`, which is the honest answer to
    /// the question this field asks. Read [`TurnEnd::ContextExhausted`] for why the turn
    /// stopped; read this for whether the session measured over its target.
    pub context_exhausted: bool,
    /// Which terminal condition ended the loop.
    pub ended: TurnEnd,
}

/// Notified as a turn progresses, so a caller can stream events at the moment they happen
/// rather than reconstructing them from [`TurnSummary`] afterwards.
///
/// Deliberately expressed in kernel-native terms — ids, names, strings — and NOT in the
/// transport's event type. The kernel knows nothing about stream-json; the binary maps
/// these callbacks onto wire events. Inverting that would make the kernel depend on its
/// own outermost layer.
///
/// All methods default to no-ops so an existing caller is unaffected by additions.
pub trait TurnObserver {
    fn on_turn_start(&mut self, _turn: u32) {}
    fn on_assistant_text(&mut self, _text: &str) {}
    fn on_tool_call(&mut self, _id: &str, _name: &str, _input: &str) {}
    fn on_tool_result(&mut self, _id: &str, _output: &str, _is_error: bool) {}
    /// A tool call was denied by the active [`PolicyEngine`], alongside the
    /// `is_error` tool_result the model receives. This is the operator/stream
    /// signal; the tool_result is the model-facing one — both fire on a denial.
    fn on_policy_block(&mut self, _policy_id: &str, _reason: &str) {}
    fn on_context_usage(&mut self, _pct: u8) {}
    fn on_compact(&mut self, _before_tokens: usize, _after_tokens: usize) {}
}

/// Observer that discards everything, for callers that do not stream.
pub struct NoopObserver;
impl TurnObserver for NoopObserver {}

pub struct ConversationRuntime<C, T> {
    session: Session,
    api_client: C,
    tool_executor: T,
    policy_engine: Box<dyn PolicyEngine>,
    /// `None` means never measured — distinct from `Some(PolicyContext::default())`, which
    /// an explicit `.with_policy_context(..)` call chose. See the [`PolicyEngine::check`]
    /// trait doc for why a credential-aware engine must be able to tell the two apart.
    policy_context: Option<PolicyContext>,
    system_prompt: Vec<String>,
    max_iterations: usize,
    usage_tracker: UsageTracker,
    compaction_config: CompactionConfig,
    observer: Box<dyn TurnObserver>,
    turn_number: u32,
}

impl<C, T> ConversationRuntime<C, T>
where
    C: ApiClient,
    T: ToolExecutor,
{
    /// `policy_engine` accepts anything that converts into `Box<dyn PolicyEngine>` —
    /// a `Box<dyn PolicyEngine>` itself, or the legacy [`crate::permissions::PermissionPolicy`]
    /// stub, so existing call sites passing `PermissionPolicy::allow_all()` keep compiling
    /// unchanged. The policy context starts unmeasured (`None`); use
    /// [`Self::with_policy_context`] to supply one. A credential-aware engine (chela-policy's
    /// `HeadlessPolicy`) denies `bash` against `None` rather than guess it is safe — see
    /// that engine's doc for why this must not default to `PolicyContext::default()` here.
    #[must_use]
    pub fn new(
        session: Session,
        api_client: C,
        tool_executor: T,
        policy_engine: impl Into<Box<dyn PolicyEngine>>,
        system_prompt: Vec<String>,
    ) -> Self {
        let usage_tracker = UsageTracker::from_session(&session);
        Self {
            session,
            api_client,
            tool_executor,
            policy_engine: policy_engine.into(),
            policy_context: None,
            system_prompt,
            max_iterations: usize::MAX,
            usage_tracker,
            compaction_config: CompactionConfig::default(),
            observer: Box::new(NoopObserver),
            turn_number: 0,
        }
    }

    /// Replace the policy engine wholesale.
    #[must_use]
    pub fn with_policy_engine(mut self, policy_engine: Box<dyn PolicyEngine>) -> Self {
        self.policy_engine = policy_engine;
        self
    }

    /// Supply the [`PolicyContext`] the policy engine checks tool calls against. Marks it
    /// measured — see the `policy_context` field doc for what leaving this uncalled means.
    #[must_use]
    pub fn with_policy_context(mut self, policy_context: PolicyContext) -> Self {
        self.policy_context = Some(policy_context);
        self
    }

    /// Stream turn progress to `observer` as it happens.
    #[must_use]
    pub fn with_observer(mut self, observer: Box<dyn TurnObserver>) -> Self {
        self.observer = observer;
        self
    }

    #[must_use]
    pub fn with_max_iterations(mut self, max_iterations: usize) -> Self {
        self.max_iterations = max_iterations;
        self
    }

    #[must_use]
    pub fn with_compaction_config(mut self, compaction_config: CompactionConfig) -> Self {
        self.compaction_config = compaction_config;
        self
    }

    /// Replace the runtime's usage tracker (and thus its token budget) wholesale.
    #[must_use]
    pub fn with_token_budget(mut self, tracker: UsageTracker) -> Self {
        self.usage_tracker = tracker;
        self
    }

    /// Set the context window size on the runtime's existing usage tracker.
    #[must_use]
    pub fn with_context_window(mut self, window: u32) -> Self {
        self.usage_tracker.set_context_window(window);
        self
    }

    /// The runtime's current token budget — context occupancy and compaction signal.
    #[must_use]
    pub fn budget(&self) -> &dyn TokenBudget {
        &self.usage_tracker
    }

    /// Whether the context is full enough to compact — **the** compaction trigger.
    ///
    /// Reads the provider's reported token counts, not an estimate over the session
    /// text. chela#108 retired the character-count threshold rather than keeping both:
    /// two live signals disagreeing about the same question is how the old one came to
    /// fire on sessions the provider was perfectly happy with.
    #[must_use]
    pub fn should_compact_by_budget(&self) -> bool {
        self.usage_tracker.should_compact()
    }

    /// Reset conversation state for a new task in a persistent (interactive) session.
    ///
    /// Preserves the runtime infrastructure — the API client object itself (connections,
    /// auth), the tool executor (MCP connections), the policy engine, the system prompt,
    /// compaction config, and the observer — but clears the session, turn counter, usage
    /// tracker, tool cache, and any server-side conversation state held by the API client.
    ///
    /// The context window is captured and re-applied so a model-specific window (e.g. 1M
    /// for Opus) is not lost to the default (200K). Tool cache is invalidated so stubs from
    /// the prior task's history do not leak into the new conversation (same rationale as
    /// [`Self::compact_now`]). The API client's conversation state is dropped so
    /// subprocess-side context (a Claude `AgentSession`) does not carry across.
    pub fn reset(&mut self) -> Result<(), RuntimeError> {
        // Fail fast: the fallible call runs first so a failure leaves the
        // runtime in its pre-reset state rather than half-cleared.
        self.api_client.reset_conversation()?;
        let context_window = self.usage_tracker.context_window_size();
        self.session = Session::new();
        self.turn_number = 0;
        self.usage_tracker =
            UsageTracker::from_session(&self.session).with_context_window(context_window);
        self.tool_executor.invalidate_tool_cache();
        Ok(())
    }

    /// The estimated-token size a compacted session has to fit under.
    fn compaction_target_tokens(&self) -> usize {
        self.compaction_config
            .target_tokens(self.usage_tracker.context_window_size())
    }

    /// Compact the session in place. Returns whether compaction failed to free
    /// enough room, which is the loop's terminal exhaustion condition.
    ///
    /// Logs what it did on the way through. Compaction has no wire event and no
    /// observer callback, so without this line a run whose summariser fails on every
    /// call — losing all summarised context, every time — is indistinguishable from a
    /// healthy one on stdout, on the stream, and in the exit code.
    fn compact_now(&mut self) -> bool {
        let target = self.compaction_target_tokens();
        let result = compact_session(
            &self.session,
            self.compaction_config,
            target,
            &mut self.api_client,
        );
        if let Some(usage) = result.summariser_usage {
            // `record_side_call`, NOT `record`: see that method for why routing a
            // summarisation through `record` blinds the trigger above (chela#108).
            self.usage_tracker.record_side_call(usage);
        }
        // Reports the OUTCOME, not a guess derived from an empty summary string. The
        // string could not tell "declined, nothing was attempted" from "the provider is
        // failing" — opposite diagnoses — and the line built on it announced a mechanical
        // fallback on the one path where nothing fell back at all.
        eprintln!(
            "[compact] occupancy {:.0}%: {} — {} -> {} est. tokens, exhausted={}",
            self.usage_tracker.context_usage_pct(),
            result.outcome.label(),
            result.tokens_before,
            result.tokens_after,
            result.context_exhausted,
        );
        // NO PROGRESS is terminal only once the window is nearly gone.
        //
        // The naive rule — stop whenever compaction freed nothing — was a regression, and
        // the reason is worth stating because it is not obvious. Compaction DECLINES
        // whenever the local estimate reads under target while the provider reads over
        // 80%, which is the ordinary case for token-dense content (`chars/4` under-reads
        // source and JSON, and badly under-reads any non-Latin script). Stopping there
        // abandons a healthy run with a fifth of the window still free.
        //
        // And the loop is not stuck: `run_turn` pushes the assistant message and every
        // tool result into the session before iterating, so the next request is LARGER,
        // does real work, and can end on `done` like any other. Each iteration moves the
        // estimate toward the target, so a declining compaction becomes an effective one
        // by itself. The declines cost nothing — `compact_session` returns before any
        // provider call.
        //
        // What is genuinely terminal is being nearly out of room with compaction unable
        // to free any. That is what this checks, and it is the only condition under which
        // continuing is worse than stopping.
        let critically_full = self.usage_tracker.context_usage_pct() > CRITICAL_OCCUPANCY_PCT;
        let stop = result.context_exhausted || (!result.freed_room() && critically_full);
        if stop && !result.context_exhausted {
            eprintln!(
                "[compact] occupancy is past {CRITICAL_OCCUPANCY_PCT:.0}% and compaction freed \
                 nothing — ending the turn rather than sending a request that cannot fit"
            );
        }
        self.session = result.compacted_session;
        // Unconditional, and deliberately on the same statement as the rewrite it
        // guards rather than under a match on the outcome. Several outcomes remove
        // content — the summarise paths, the drop-oldest fallback, and the
        // in-place oversized-message rescue — and one (`Declined`) does not, but
        // telling them apart here means a second model of what compaction did,
        // kept in step by hand, drifting the first time an outcome is added.
        //
        // The asymmetry decides it: a needless flush costs one repeated read, a
        // missed flush costs correctness.
        self.observer
            .on_compact(result.tokens_before, result.tokens_after);
        self.tool_executor.invalidate_tool_cache();
        stop
    }

    pub fn run_turn_with_skill(
        &mut self,
        user_input: impl Into<String>,
        skill_context: &str,
    ) -> Result<TurnSummary, RuntimeError> {
        self.system_prompt.push(skill_context.to_string());
        let result = self.run_turn(user_input);
        self.system_prompt.pop();
        result
    }

    pub fn run_turn(&mut self, user_input: impl Into<String>) -> Result<TurnSummary, RuntimeError> {
        self.turn_number += 1;
        self.session
            .push(ConversationMessage::user_text(user_input.into()));

        let mut assistant_messages = Vec::new();
        let mut tool_results = Vec::new();
        let mut iterations = 0;
        // `Some(reported_success)` once a `done` call has succeeded; `None` while the loop is
        // still running. Not a `bool` plus a second flag: the two facts — that the turn ended
        // via `done` at all, and what that `done` reported — can never be read apart.
        let mut done_outcome: Option<bool> = None;
        // Set only by the compaction check below, which is unreachable once `done_outcome`
        // is set — so the two can never both describe the ending.
        let mut exhausted_ending = false;

        loop {
            iterations += 1;
            if iterations > self.max_iterations {
                return Err(RuntimeError::new(
                    "conversation loop exceeded the maximum number of iterations",
                ));
            }

            self.observer.on_turn_start(self.turn_number);

            let request = ApiRequest {
                system_prompt: self.system_prompt.clone(),
                messages: self.session.messages.clone(),
            };
            let outcome = self.api_client.stream(request)?;

            let has_subprocess_tools = outcome
                .events
                .iter()
                .any(|e| matches!(e, AssistantEvent::SubprocessToolCall { .. }));

            if has_subprocess_tools {
                // Agent SDK path: emit observer calls in event order,
                // build text-only session message, skip executor loop.
                let mut text_buf = String::new();
                let mut full_text = String::new();
                let mut usage = None;
                let mut cost_tail = None;

                for event in &outcome.events {
                    match event {
                        AssistantEvent::TextDelta(delta) => {
                            text_buf.push_str(delta);
                            full_text.push_str(delta);
                        }
                        AssistantEvent::SubprocessToolCall { name, input } => {
                            if !text_buf.is_empty() {
                                self.observer.on_assistant_text(&text_buf);
                                text_buf.clear();
                            }
                            self.observer.on_tool_call("subprocess", name, input);
                        }
                        AssistantEvent::SubprocessPolicyBlock { policy_id, reason } => {
                            self.observer.on_policy_block(policy_id, reason);
                        }
                        AssistantEvent::Usage(u) => usage = Some(*u),
                        AssistantEvent::CostTail(u) => cost_tail = Some(*u),
                        _ => {}
                    }
                }
                if !text_buf.is_empty() {
                    self.observer.on_assistant_text(&text_buf);
                }

                if let Some(usage) = usage {
                    self.usage_tracker.record(usage);
                    #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
                    self.observer
                        .on_context_usage(self.usage_tracker.context_usage_pct() as u8);
                }
                if let Some(tail) = cost_tail {
                    self.usage_tracker.record_side_call(tail);
                }

                let blocks = if full_text.is_empty() {
                    vec![ContentBlock::Text {
                        text: String::new(),
                    }]
                } else {
                    vec![ContentBlock::Text { text: full_text }]
                };
                if !outcome.provider_finished {
                    eprintln!(
                        "[run_turn] warning: subprocess stream ended without \
                         provider_finished — response may be truncated"
                    );
                }

                let assistant_message = ConversationMessage::assistant(blocks);
                self.session.push(assistant_message.clone());
                assistant_messages.push(assistant_message);
                break;
            }

            // Direct API path (unchanged)
            let (assistant_message, usage, cost_tail) = build_assistant_message(outcome.events)?;
            if let Some(usage) = usage {
                self.usage_tracker.record(usage);
                #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
                self.observer
                    .on_context_usage(self.usage_tracker.context_usage_pct() as u8);
            }
            if let Some(tail) = cost_tail {
                self.usage_tracker.record_side_call(tail);
            }
            let pending_tool_uses = assistant_message
                .blocks
                .iter()
                .filter_map(|block| match block {
                    ContentBlock::ToolUse { id, name, input } => {
                        Some((id.clone(), name.clone(), input.clone()))
                    }
                    _ => None,
                })
                .collect::<Vec<_>>();

            for block in &assistant_message.blocks {
                match block {
                    ContentBlock::Text { text } => self.observer.on_assistant_text(text),
                    ContentBlock::ToolUse { id, name, input } => {
                        self.observer.on_tool_call(id, name, input);
                    }
                    ContentBlock::ToolResult { .. } => {}
                }
            }

            self.session.push(assistant_message.clone());
            assistant_messages.push(assistant_message);

            if pending_tool_uses.is_empty() {
                break;
            }

            // ONCE per turn, before the loop — not once per tool. Occupancy is a
            // property of the turn: it comes from the provider's usage on the
            // response that requested these tools, and nothing between two tool
            // calls in the same turn can move it. Setting it per iteration would
            // be arithmetically identical and wrong as a claim, telling a reader
            // the number tracks each call when it cannot.
            //
            // `as u8` saturates (Rust 1.45+), which matters: occupancy can exceed
            // 100% and a wrapping cast would turn a full context into a low one.
            #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
            self.tool_executor
                .set_context_pct(self.usage_tracker.context_usage_pct() as u8);

            for (tool_use_id, tool_name, input) in pending_tool_uses {
                let is_done_tool = tool_name == DONE_TOOL;
                let decision = evaluate_policy(
                    self.policy_engine.as_ref(),
                    &tool_name,
                    &input,
                    self.policy_context.as_ref(),
                );
                let result_message = match decision {
                    PolicyDecision::Allow => {
                        let (output, is_error) =
                            match self.tool_executor.execute(&tool_name, &input) {
                                Ok(output) => (output, false),
                                // A failing tool is data for the model, not a
                                // crash: it comes back as an error result and
                                // the loop continues (AC5).
                                Err(error) => (error.to_string(), true),
                            };
                        ConversationMessage::tool_result(tool_use_id, tool_name, output, is_error)
                    }
                    PolicyDecision::Deny { policy_id, reason } => {
                        self.observer.on_policy_block(&policy_id, &reason);
                        ConversationMessage::tool_result(tool_use_id, tool_name, reason, true)
                    }
                    // The CAPABILITY is denied, not this one call — the turn cannot
                    // continue (design §7; chela#103 M1b). Unlike `Deny` above, no
                    // `tool_result` is pushed: the process is about to exit, and there is
                    // no next turn in which the model could read one.
                    PolicyDecision::DenyTerminal { policy_id, reason } => {
                        self.observer.on_policy_block(&policy_id, &reason);
                        return Err(RuntimeError::policy_blocked(&policy_id, &reason));
                    }
                };
                if let Some(ContentBlock::ToolResult {
                    tool_use_id,
                    output,
                    is_error,
                    ..
                }) = result_message.blocks.first()
                {
                    self.observer.on_tool_result(tool_use_id, output, *is_error);
                    // A FAILED `done` is not terminal: malformed input comes back as an
                    // error result, and the model must be able to see it and call again.
                    // Ending the turn on it would strand the task on a typo.
                    //
                    // The FIRST successful `done` in a batch decides. A second one cannot
                    // overwrite a reported failure with a success, which is the direction
                    // that would launder a bad run into exit 0.
                    if is_done_tool && !*is_error && done_outcome.is_none() {
                        done_outcome = Some(done_reported_success(reported_success_field(&input)));
                    }
                }

                self.session.push(result_message.clone());
                tool_results.push(result_message);
            }

            // Terminal `done`, checked after the whole batch so every tool the assistant
            // asked for still runs and still reports. Before this, the loop ended only when
            // an assistant turn happened to contain no tool call — which meant the PROVIDER
            // decided when the task was over, and a scripted one could end a test run by
            // cooperating rather than by the code doing anything.
            if done_outcome.is_some() {
                break;
            }

            // HERE, and not earlier: the loop is about to build the next request from
            // this session, and the trigger reads the usage the call above just
            // reported. Before the first provider call nothing has been measured, so
            // the trigger would be answering from a zeroed tracker.
            if self.should_compact_by_budget() && self.compact_now() {
                exhausted_ending = true;
                break;
            }
        }

        let context_exhausted =
            is_context_exhausted(&self.session, self.compaction_target_tokens());

        Ok(TurnSummary {
            assistant_messages,
            tool_results,
            iterations,
            usage: self.usage_tracker.cumulative_usage(),
            context_exhausted,
            // Exhaustion outranks nothing: the loop breaks on `done` first, so this
            // ending is only reached when the turn had not otherwise finished.
            ended: if exhausted_ending {
                TurnEnd::ContextExhausted
            } else {
                match done_outcome {
                    Some(true) => TurnEnd::Done,
                    Some(false) => TurnEnd::DoneFailed,
                    None => TurnEnd::AssistantStopped,
                }
            },
        })
    }

    /// The full concrete tracker. Prefer [`Self::budget`] for anything that
    /// only needs the [`TokenBudget`] contract, so callers stay decoupled
    /// from `UsageTracker` specifically.
    #[must_use]
    pub fn usage(&self) -> &UsageTracker {
        &self.usage_tracker
    }

    #[must_use]
    pub fn session(&self) -> &Session {
        &self.session
    }

    #[must_use]
    pub fn into_session(self) -> Session {
        self.session
    }
}

/// One tool the bridge exposes to the subprocess.
#[derive(Debug, Clone)]
pub struct BridgeTool {
    /// Name the subprocess sees (flat, no `mcp__` prefix).
    pub bridge_name: String,
    /// Name the executor knows (e.g. `mcp__oracle-v3__arra_search`).
    pub internal_name: String,
    pub description: String,
    pub input_schema: serde_json::Value,
}

/// What a bridge call returned.
#[derive(Debug)]
pub enum BridgeCallResult {
    Ok(String),
    ToolError(String),
    PolicyDenied {
        policy_id: String,
        reason: String,
    },
    /// The *capability* is denied for the rest of the run. The caller must
    /// terminate the subprocess rather than let the turn continue — mirrors
    /// [`PolicyDecision::DenyTerminal`] from the direct-API path.
    PolicyDeniedTerminal {
        policy_id: String,
        reason: String,
    },
}

/// Trait for the MCP bridge that sits between a Claude subprocess and chela's
/// tool executor + policy engine. Lives in the kernel to avoid a crate cycle
/// (the kernel defines the loop; the bridge plugs into it; chela-tools provides
/// the concrete impl).
pub trait BridgeToolHandler {
    fn list_tools(&self) -> Vec<BridgeTool>;
    fn call_tool(&mut self, name: &str, input: &str) -> BridgeCallResult;
}

/// Parse `input` and hand it to `engine`, denying rather than allowing or panicking
/// when it does not parse as a JSON object.
///
/// A policy engine's contract is to reason about the tool call's *structure*
/// (`&serde_json::Value`); input the runtime cannot even parse is input the engine
/// cannot see, and waving it through unseen would defeat every engine that checks
/// argument shape (e.g. a future headless engine inspecting `bash`'s `command`
/// field). Fail closed instead.
///
/// Requires a JSON *object* specifically, not merely valid JSON: `"null"`, `"[1,2]"` and
/// `"\"x\""` all parse, and an engine doing `input["command"].as_str()` against one of
/// those gets `None` — indistinguishable from "no `command` field to object to" — which
/// could read as nothing to deny. Every real tool call is an object (`ChelaToolExecutor`
/// deserialises into a typed struct and rejects anything else too), so this tightens the
/// gate to match what it already implicitly promised.
pub fn evaluate_policy(
    engine: &dyn PolicyEngine,
    tool_name: &str,
    input: &str,
    ctx: Option<&PolicyContext>,
) -> PolicyDecision {
    match serde_json::from_str::<serde_json::Value>(input) {
        Ok(parsed @ serde_json::Value::Object(_)) => engine.check(tool_name, &parsed, ctx),
        Ok(_) => PolicyDecision::Deny {
            policy_id: engine.policy_id().to_string(),
            reason: format!(
                "tool input for `{tool_name}` is not a JSON object, so policy `{}` cannot \
                 evaluate it structurally; denying rather than guessing",
                engine.policy_id()
            ),
        },
        Err(error) => PolicyDecision::Deny {
            policy_id: engine.policy_id().to_string(),
            reason: format!(
                "tool input for `{tool_name}` is not valid JSON, so policy `{}` cannot \
                 evaluate it; denying rather than guessing ({error})",
                engine.policy_id()
            ),
        },
    }
}

fn build_assistant_message(
    events: Vec<AssistantEvent>,
) -> Result<(ConversationMessage, Option<TokenUsage>, Option<TokenUsage>), RuntimeError> {
    let mut text = String::new();
    let mut blocks = Vec::new();
    let mut finished = false;
    let mut usage = None;
    let mut cost_tail = None;

    for event in events {
        match event {
            AssistantEvent::TextDelta(delta) => text.push_str(&delta),
            AssistantEvent::ToolUse { id, name, input } => {
                flush_text_block(&mut text, &mut blocks);
                blocks.push(ContentBlock::ToolUse { id, name, input });
            }
            AssistantEvent::Usage(value) => usage = Some(value),
            AssistantEvent::CostTail(value) => cost_tail = Some(value),
            AssistantEvent::MessageStop => {
                finished = true;
            }
            AssistantEvent::SubprocessToolCall { .. } => {}
            AssistantEvent::SubprocessPolicyBlock { .. } => {}
        }
    }

    flush_text_block(&mut text, &mut blocks);

    if !finished {
        return Err(RuntimeError::new(
            "assistant stream ended without a message stop event",
        ));
    }
    if blocks.is_empty() {
        return Err(RuntimeError::new("assistant stream produced no content"));
    }

    Ok((
        ConversationMessage::assistant_with_usage(blocks, usage),
        usage,
        cost_tail,
    ))
}

fn flush_text_block(text: &mut String, blocks: &mut Vec<ContentBlock>) {
    if !text.is_empty() {
        blocks.push(ContentBlock::Text {
            text: std::mem::take(text),
        });
    }
}

type ToolHandler = Box<dyn FnMut(&str) -> Result<String, ToolError>>;

#[derive(Default)]
pub struct StaticToolExecutor {
    handlers: BTreeMap<String, ToolHandler>,
}

impl StaticToolExecutor {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    #[must_use]
    pub fn register(
        mut self,
        tool_name: impl Into<String>,
        handler: impl FnMut(&str) -> Result<String, ToolError> + 'static,
    ) -> Self {
        self.handlers.insert(tool_name.into(), Box::new(handler));
        self
    }
}

impl ToolExecutor for StaticToolExecutor {
    fn execute(&mut self, tool_name: &str, input: &str) -> Result<String, ToolError> {
        self.handlers
            .get_mut(tool_name)
            .ok_or_else(|| ToolError::new(format!("unknown tool: {tool_name}")))?(input)
    }
}

#[cfg(test)]
mod tests {
    use super::{
        done_reported_success, reported_success_field, ApiClient, ApiRequest, AssistantEvent,
        ConversationRuntime, RuntimeError, StaticToolExecutor, StreamOutcome, ToolError,
        ToolExecutor, TurnEnd, TurnObserver, DONE_TOOL,
    };
    use crate::compact::CompactionConfig;
    use crate::permissions::PermissionPolicy;
    use crate::prompt::{ProjectContext, SystemPromptBuilder};
    use chela_context::{
        ContentBlock, ConversationMessage, MessageRole, Session, TokenUsage, UsageTracker,
        DEFAULT_CONTEXT_WINDOW,
    };
    use chela_policy::{PolicyContext, PolicyDecision, PolicyEngine};

    fn finished(events: Vec<AssistantEvent>) -> StreamOutcome {
        StreamOutcome {
            events,
            provider_finished: true,
        }
    }
    use std::path::PathBuf;

    struct ScriptedApiClient {
        call_count: usize,
    }

    impl ApiClient for ScriptedApiClient {
        fn stream(&mut self, request: ApiRequest) -> Result<StreamOutcome, RuntimeError> {
            self.call_count += 1;
            match self.call_count {
                1 => {
                    assert!(request
                        .messages
                        .iter()
                        .any(|message| message.role == MessageRole::User));
                    Ok(finished(vec![
                        AssistantEvent::TextDelta("Let me calculate that.".to_string()),
                        AssistantEvent::ToolUse {
                            id: "tool-1".to_string(),
                            name: "add".to_string(),
                            input: r#"{"a":2,"b":2}"#.to_string(),
                        },
                        AssistantEvent::Usage(TokenUsage {
                            input_tokens: 20,
                            output_tokens: 6,
                            cache_creation_input_tokens: 1,
                            cache_read_input_tokens: 2,
                        }),
                        AssistantEvent::MessageStop,
                    ]))
                }
                2 => {
                    let last_message = request
                        .messages
                        .last()
                        .expect("tool result should be present");
                    assert_eq!(last_message.role, MessageRole::Tool);
                    Ok(finished(vec![
                        AssistantEvent::TextDelta("The answer is 4.".to_string()),
                        AssistantEvent::Usage(TokenUsage {
                            input_tokens: 24,
                            output_tokens: 4,
                            cache_creation_input_tokens: 1,
                            cache_read_input_tokens: 3,
                        }),
                        AssistantEvent::MessageStop,
                    ]))
                }
                _ => Err(RuntimeError::new("unexpected extra API call")),
            }
        }
    }

    struct SimpleApi;
    impl ApiClient for SimpleApi {
        fn stream(&mut self, _request: ApiRequest) -> Result<StreamOutcome, RuntimeError> {
            Ok(finished(vec![
                AssistantEvent::TextDelta("done".to_string()),
                AssistantEvent::MessageStop,
            ]))
        }
    }

    #[test]
    fn runs_user_to_tool_to_result_loop_end_to_end_and_tracks_usage() {
        let api_client = ScriptedApiClient { call_count: 0 };
        let tool_executor = StaticToolExecutor::new().register("add", |input| {
            // JSON, not "2,2": the runtime now parses tool input as JSON before a policy
            // engine ever sees it, and denies anything that does not parse.
            let parsed: serde_json::Value = serde_json::from_str(input).expect("valid JSON");
            let total = parsed["a"].as_i64().expect("a") + parsed["b"].as_i64().expect("b");
            Ok(total.to_string())
        });
        let system_prompt = SystemPromptBuilder::new()
            .with_project_context(ProjectContext {
                cwd: PathBuf::from("/tmp/project"),
                current_date: "2026-07-25".to_string(),
                git_status: None,
                git_diff: None,
                instruction_files: Vec::new(),
            })
            .with_os("linux", "6.8")
            .build();
        let mut runtime = ConversationRuntime::new(
            Session::new(),
            api_client,
            tool_executor,
            PermissionPolicy::allow_all(),
            system_prompt,
        );

        let summary = runtime
            .run_turn("what is 2 + 2?")
            .expect("conversation loop should succeed");

        assert_eq!(summary.iterations, 2);
        assert_eq!(summary.assistant_messages.len(), 2);
        assert_eq!(summary.tool_results.len(), 1);
        assert_eq!(runtime.session().messages.len(), 4);
        assert_eq!(summary.usage.output_tokens, 10);
        assert!(!summary.context_exhausted);
        assert!(matches!(
            runtime.session().messages[1].blocks[1],
            ContentBlock::ToolUse { .. }
        ));
        assert!(matches!(
            runtime.session().messages[2].blocks[0],
            ContentBlock::ToolResult {
                is_error: false,
                ..
            }
        ));
    }

    #[test]
    fn every_message_gets_a_stable_id_through_the_loop() {
        let mut runtime = ConversationRuntime::new(
            Session::new(),
            SimpleApi,
            StaticToolExecutor::new(),
            PermissionPolicy::allow_all(),
            vec!["system".to_string()],
        );
        runtime.run_turn("a").expect("turn a");
        runtime.run_turn("b").expect("turn b");

        let ids = runtime
            .session()
            .messages
            .iter()
            .map(|message| message.id)
            .collect::<Vec<_>>();
        assert_eq!(
            ids,
            vec![1, 2, 3, 4],
            "loop must push through Session::push"
        );
    }

    #[test]
    fn failing_tool_becomes_an_error_result_and_the_loop_continues() {
        struct ToolThenText {
            calls: usize,
        }
        impl ApiClient for ToolThenText {
            fn stream(&mut self, _request: ApiRequest) -> Result<StreamOutcome, RuntimeError> {
                self.calls += 1;
                if self.calls == 1 {
                    return Ok(finished(vec![
                        AssistantEvent::ToolUse {
                            id: "tool-1".to_string(),
                            name: "boom".to_string(),
                            input: "{}".to_string(),
                        },
                        AssistantEvent::MessageStop,
                    ]));
                }
                Ok(finished(vec![
                    AssistantEvent::TextDelta("recovered".to_string()),
                    AssistantEvent::MessageStop,
                ]))
            }
        }

        let mut runtime = ConversationRuntime::new(
            Session::new(),
            ToolThenText { calls: 0 },
            StaticToolExecutor::new()
                .register("boom", |_input| Err(ToolError::new("no such file"))),
            PermissionPolicy::allow_all(),
            vec!["system".to_string()],
        );

        let summary = runtime.run_turn("use boom").expect("loop should continue");

        assert_eq!(summary.iterations, 2);
        assert!(matches!(
            &summary.tool_results[0].blocks[0],
            ContentBlock::ToolResult { is_error: true, output, .. } if output == "no such file"
        ));
    }

    /// Denies every tool call, for exercising the runtime's denial path.
    struct DenyAllPolicy;
    impl PolicyEngine for DenyAllPolicy {
        fn check(
            &self,
            tool_name: &str,
            _input: &serde_json::Value,
            _ctx: Option<&PolicyContext>,
        ) -> PolicyDecision {
            PolicyDecision::Deny {
                policy_id: "deny-all-test".to_string(),
                reason: format!("policy denies {tool_name}"),
            }
        }

        fn policy_id(&self) -> &'static str {
            "deny-all-test"
        }
    }

    #[test]
    fn a_denied_tool_becomes_an_is_error_tool_result_and_the_turn_continues() {
        struct ToolThenText {
            calls: usize,
        }
        impl ApiClient for ToolThenText {
            fn stream(&mut self, _request: ApiRequest) -> Result<StreamOutcome, RuntimeError> {
                self.calls += 1;
                if self.calls == 1 {
                    return Ok(finished(vec![
                        AssistantEvent::ToolUse {
                            id: "tool-1".to_string(),
                            name: "work".to_string(),
                            input: "{}".to_string(),
                        },
                        AssistantEvent::MessageStop,
                    ]));
                }
                Ok(finished(vec![
                    AssistantEvent::TextDelta("recovered".to_string()),
                    AssistantEvent::MessageStop,
                ]))
            }
        }

        let mut runtime = ConversationRuntime::new(
            Session::new(),
            ToolThenText { calls: 0 },
            StaticToolExecutor::new().register("work", |_input| {
                panic!("the tool executor must never run when the policy engine denies the call")
            }),
            Box::new(DenyAllPolicy) as Box<dyn PolicyEngine>,
            vec!["system".to_string()],
        );

        let summary = runtime
            .run_turn("use work")
            .expect("a denial must not abort the turn — the loop keeps going");

        assert_eq!(summary.iterations, 2, "denial is not terminal");
        assert!(matches!(
            &summary.tool_results[0].blocks[0],
            ContentBlock::ToolResult { is_error: true, output, .. }
                if output.contains("policy denies work")
        ));
    }

    #[test]
    fn non_json_tool_input_is_denied_not_allowed_and_never_panics() {
        struct GarbageInput {
            calls: usize,
        }
        impl ApiClient for GarbageInput {
            fn stream(&mut self, _request: ApiRequest) -> Result<StreamOutcome, RuntimeError> {
                self.calls += 1;
                if self.calls == 1 {
                    return Ok(finished(vec![
                        AssistantEvent::ToolUse {
                            id: "tool-1".to_string(),
                            name: "work".to_string(),
                            input: "not json at all".to_string(),
                        },
                        AssistantEvent::MessageStop,
                    ]));
                }
                // The denial is never terminal on its own — the loop asks again, and a
                // client script that never stops offering the same call would hang this
                // test forever rather than prove the denial happened.
                Ok(finished(vec![
                    AssistantEvent::TextDelta("giving up".to_string()),
                    AssistantEvent::MessageStop,
                ]))
            }
        }

        // Even the allow-all engine must not see this call: a policy engine that cannot
        // parse the input cannot be trusted to wave it through.
        let mut runtime = ConversationRuntime::new(
            Session::new(),
            GarbageInput { calls: 0 },
            StaticToolExecutor::new().register("work", |_input| {
                panic!("the tool executor must never run on unparsable input")
            }),
            PermissionPolicy::allow_all(),
            vec!["system".to_string()],
        );

        let summary = runtime
            .run_turn("use work")
            .expect("fail-closed denial must not abort the turn");

        assert!(matches!(
            &summary.tool_results[0].blocks[0],
            ContentBlock::ToolResult { is_error: true, output, .. }
                if output.contains("not valid JSON")
        ));
    }

    #[test]
    fn valid_json_that_is_not_an_object_is_also_denied() {
        // "null", "[1,2]", "\"x\"" all PARSE, but a policy engine doing
        // `input["command"].as_str()` against one of those gets None — indistinguishable
        // from "no command field to object to". The gate must reject the shape, not just
        // the syntax.
        struct NonObjectInput {
            calls: usize,
        }
        impl ApiClient for NonObjectInput {
            fn stream(&mut self, _request: ApiRequest) -> Result<StreamOutcome, RuntimeError> {
                self.calls += 1;
                if self.calls == 1 {
                    return Ok(finished(vec![
                        AssistantEvent::ToolUse {
                            id: "tool-1".to_string(),
                            name: "work".to_string(),
                            input: "[1,2,3]".to_string(),
                        },
                        AssistantEvent::MessageStop,
                    ]));
                }
                Ok(finished(vec![
                    AssistantEvent::TextDelta("giving up".to_string()),
                    AssistantEvent::MessageStop,
                ]))
            }
        }

        let mut runtime = ConversationRuntime::new(
            Session::new(),
            NonObjectInput { calls: 0 },
            StaticToolExecutor::new().register("work", |_input| {
                panic!("the tool executor must never run on a non-object JSON input")
            }),
            PermissionPolicy::allow_all(),
            vec!["system".to_string()],
        );

        let summary = runtime
            .run_turn("use work")
            .expect("fail-closed denial must not abort the turn");

        assert!(matches!(
            &summary.tool_results[0].blocks[0],
            ContentBlock::ToolResult { is_error: true, output, .. }
                if output.contains("not a JSON object")
        ));
    }

    #[test]
    fn a_denial_notifies_the_observer_with_the_policy_id_and_reason() {
        use std::cell::RefCell;
        use std::rc::Rc;

        // `with_observer` takes ownership, so the assertion below reads through a shared
        // handle rather than the (moved) observer itself.
        struct RecordingObserver(Rc<RefCell<Vec<(String, String)>>>);
        impl super::TurnObserver for RecordingObserver {
            fn on_policy_block(&mut self, policy_id: &str, reason: &str) {
                self.0
                    .borrow_mut()
                    .push((policy_id.to_string(), reason.to_string()));
            }
        }

        struct OneToolUse {
            calls: usize,
        }
        impl ApiClient for OneToolUse {
            fn stream(&mut self, _request: ApiRequest) -> Result<StreamOutcome, RuntimeError> {
                self.calls += 1;
                if self.calls == 1 {
                    return Ok(finished(vec![
                        AssistantEvent::ToolUse {
                            id: "tool-1".to_string(),
                            name: "work".to_string(),
                            input: "{}".to_string(),
                        },
                        AssistantEvent::MessageStop,
                    ]));
                }
                // A denial is not terminal — the loop asks again. Without this arm the
                // scripted client would offer the same call forever.
                Ok(finished(vec![
                    AssistantEvent::TextDelta("giving up".to_string()),
                    AssistantEvent::MessageStop,
                ]))
            }
        }

        let blocks = Rc::new(RefCell::new(Vec::new()));
        let mut runtime = ConversationRuntime::new(
            Session::new(),
            OneToolUse { calls: 0 },
            StaticToolExecutor::new().register("work", |_input| Ok(String::new())),
            Box::new(DenyAllPolicy) as Box<dyn PolicyEngine>,
            vec!["system".to_string()],
        )
        .with_observer(Box::new(RecordingObserver(blocks.clone())));

        runtime
            .run_turn("go")
            .expect("denial must not abort the turn");

        // The event is for the operator/stream consumer, the tool_result is for the model —
        // both fire on a denial; this checks the observer side of that pair.
        assert_eq!(
            blocks.borrow().as_slice(),
            [(
                "deny-all-test".to_string(),
                "policy denies work".to_string()
            )]
        );
    }

    /// Denies the capability outright — the M1b L1 shape, terminal rather than per-call.
    struct DenyTerminalPolicy;
    impl PolicyEngine for DenyTerminalPolicy {
        fn check(
            &self,
            tool_name: &str,
            _input: &serde_json::Value,
            _ctx: Option<&PolicyContext>,
        ) -> PolicyDecision {
            PolicyDecision::DenyTerminal {
                policy_id: "deny-terminal-test".to_string(),
                reason: format!("capability denied: {tool_name}"),
            }
        }

        fn policy_id(&self) -> &'static str {
            "deny-terminal-test"
        }
    }

    #[test]
    fn a_terminal_denial_aborts_the_turn_and_notifies_the_observer() {
        use std::cell::RefCell;
        use std::rc::Rc;

        struct RecordingObserver(Rc<RefCell<Vec<(String, String)>>>);
        impl super::TurnObserver for RecordingObserver {
            fn on_policy_block(&mut self, policy_id: &str, reason: &str) {
                self.0
                    .borrow_mut()
                    .push((policy_id.to_string(), reason.to_string()));
            }
        }

        struct OneToolUse;
        impl ApiClient for OneToolUse {
            fn stream(&mut self, _request: ApiRequest) -> Result<StreamOutcome, RuntimeError> {
                // The proof that the loop does not ask for a second turn is structural, not
                // behavioural: `DenyTerminalPolicy` denies this very call, and `run_turn`
                // returns `Err` from inside the SAME iteration, before it would ever loop
                // back to call `stream` again — so this mock has only one arm to begin with,
                // not a guard against a second call.
                Ok(finished(vec![
                    AssistantEvent::ToolUse {
                        id: "tool-1".to_string(),
                        name: "work".to_string(),
                        input: "{}".to_string(),
                    },
                    AssistantEvent::MessageStop,
                ]))
            }
        }

        let blocks = Rc::new(RefCell::new(Vec::new()));
        let mut runtime = ConversationRuntime::new(
            Session::new(),
            OneToolUse,
            StaticToolExecutor::new().register("work", |_input| {
                panic!(
                    "the tool executor must never run when the policy engine denies the capability"
                )
            }),
            Box::new(DenyTerminalPolicy) as Box<dyn PolicyEngine>,
            vec!["system".to_string()],
        )
        .with_observer(Box::new(RecordingObserver(blocks.clone())));

        let error = runtime
            .run_turn("go")
            .expect_err("a terminal denial must abort the turn, not continue it");

        assert_eq!(error.policy_id(), Some("deny-terminal-test"));
        assert_eq!(
            blocks.borrow().as_slice(),
            [(
                "deny-terminal-test".to_string(),
                "capability denied: work".to_string()
            )]
        );
    }

    #[test]
    fn a_generic_runtime_error_has_no_policy_id() {
        // The distinction main.rs keys `ExitCode::PolicyBlock` on: an ordinary failure
        // (e.g. the iteration ceiling) must not be mistaken for a policy denial.
        assert_eq!(RuntimeError::new("boom").policy_id(), None);
    }

    /// Allows every tool except `danger`, which it denies terminally — for proving the
    /// per-position behaviour of a terminal denial arriving alongside an already-allowed
    /// call in the same batch, not just as the sole or first call.
    struct DenyTerminalForDanger;
    impl PolicyEngine for DenyTerminalForDanger {
        fn check(
            &self,
            tool_name: &str,
            _input: &serde_json::Value,
            _ctx: Option<&PolicyContext>,
        ) -> PolicyDecision {
            if tool_name == "danger" {
                PolicyDecision::DenyTerminal {
                    policy_id: "deny-terminal-mid-batch-test".to_string(),
                    reason: "danger is denied".to_string(),
                }
            } else {
                PolicyDecision::Allow
            }
        }

        fn policy_id(&self) -> &'static str {
            "deny-terminal-mid-batch-test"
        }
    }

    #[test]
    fn a_terminal_denial_mid_batch_still_lets_the_prior_allowed_call_run_but_aborts_before_the_next(
    ) {
        use std::cell::RefCell;
        use std::rc::Rc;

        struct BatchOnce;
        impl ApiClient for BatchOnce {
            fn stream(&mut self, _request: ApiRequest) -> Result<StreamOutcome, RuntimeError> {
                Ok(finished(vec![
                    AssistantEvent::ToolUse {
                        id: "tool-1".to_string(),
                        name: "work".to_string(),
                        input: "{}".to_string(),
                    },
                    AssistantEvent::ToolUse {
                        id: "tool-2".to_string(),
                        name: "danger".to_string(),
                        input: "{}".to_string(),
                    },
                    AssistantEvent::MessageStop,
                ]))
            }
        }

        let executed = Rc::new(RefCell::new(Vec::new()));
        let executed_for_handler = Rc::clone(&executed);
        let mut runtime = ConversationRuntime::new(
            Session::new(),
            BatchOnce,
            StaticToolExecutor::new()
                .register("work", move |_input| {
                    executed_for_handler.borrow_mut().push("work".to_string());
                    Ok(String::new())
                })
                .register("danger", |_input| {
                    panic!("danger must never execute — it was denied before dispatch")
                }),
            Box::new(DenyTerminalForDanger) as Box<dyn PolicyEngine>,
            vec!["system".to_string()],
        );

        let error = runtime
            .run_turn("go")
            .expect_err("a terminal denial anywhere in the batch must abort the turn");

        assert_eq!(error.policy_id(), Some("deny-terminal-mid-batch-test"));
        assert_eq!(
            executed.borrow().as_slice(),
            ["work".to_string()],
            "the earlier allowed call in the same batch must still have run"
        );
    }

    /// Records the ORDER of `set_context_pct` and `execute` calls, so a test can
    /// assert not merely how often occupancy was read but where in the turn.
    #[derive(Default)]
    struct RecordingExecutor {
        events: std::rc::Rc<std::cell::RefCell<Vec<String>>>,
    }

    impl ToolExecutor for RecordingExecutor {
        fn execute(&mut self, tool_name: &str, _input: &str) -> Result<String, ToolError> {
            self.events
                .borrow_mut()
                .push(format!("execute:{tool_name}"));
            Ok(String::new())
        }

        fn set_context_pct(&mut self, pct: u8) {
            self.events.borrow_mut().push(format!("set_pct:{pct}"));
        }
    }

    #[test]
    fn occupancy_is_read_once_per_turn_before_the_tool_loop_not_once_per_tool() {
        // Two tool calls in ONE turn. Occupancy is a property of the turn — it comes
        // from the usage on the response that requested both of these — so reading
        // it per iteration would claim a precision the number does not have.
        struct TwoToolsOnce {
            calls: usize,
        }
        impl ApiClient for TwoToolsOnce {
            fn stream(&mut self, _request: ApiRequest) -> Result<StreamOutcome, RuntimeError> {
                self.calls += 1;
                if self.calls == 1 {
                    return Ok(finished(vec![
                        AssistantEvent::ToolUse {
                            id: "tool-1".to_string(),
                            name: "alpha".to_string(),
                            input: "{}".to_string(),
                        },
                        AssistantEvent::ToolUse {
                            id: "tool-2".to_string(),
                            name: "beta".to_string(),
                            input: "{}".to_string(),
                        },
                        AssistantEvent::MessageStop,
                    ]));
                }
                Ok(finished(vec![
                    AssistantEvent::TextDelta("done".to_string()),
                    AssistantEvent::MessageStop,
                ]))
            }
        }

        let events = std::rc::Rc::new(std::cell::RefCell::new(Vec::new()));
        let mut runtime = ConversationRuntime::new(
            Session::new(),
            TwoToolsOnce { calls: 0 },
            RecordingExecutor {
                events: std::rc::Rc::clone(&events),
            },
            PermissionPolicy::allow_all(),
            vec!["system".to_string()],
        );

        runtime.run_turn("go").expect("turn should complete");

        let events = events.borrow();
        let reads = events.iter().filter(|e| e.starts_with("set_pct:")).count();
        assert_eq!(
            reads, 1,
            "occupancy read {reads} times in one turn: {events:?}"
        );
        assert!(
            events[0].starts_with("set_pct:"),
            "occupancy must be set BEFORE the first tool runs: {events:?}"
        );
        assert_eq!(
            events[1..],
            ["execute:alpha".to_string(), "execute:beta".to_string()],
            "both tools should run after the single occupancy read: {events:?}"
        );
    }

    #[test]
    fn a_tool_executor_that_ignores_occupancy_still_runs_a_whole_turn() {
        // `StaticToolExecutor` does not override `set_context_pct`. That this test
        // compiles and passes IS the assertion: the trait method is additive with a
        // default body, so the many executor impls across the workspace keep
        // working without being taught about a signal they do not use.
        struct WorkThenText {
            calls: usize,
        }
        impl ApiClient for WorkThenText {
            fn stream(&mut self, _request: ApiRequest) -> Result<StreamOutcome, RuntimeError> {
                self.calls += 1;
                if self.calls == 1 {
                    return Ok(finished(vec![
                        AssistantEvent::ToolUse {
                            id: "tool-1".to_string(),
                            name: "work".to_string(),
                            input: "{}".to_string(),
                        },
                        AssistantEvent::MessageStop,
                    ]));
                }
                Ok(finished(vec![
                    AssistantEvent::TextDelta("done".to_string()),
                    AssistantEvent::MessageStop,
                ]))
            }
        }

        let mut runtime = ConversationRuntime::new(
            Session::new(),
            WorkThenText { calls: 0 },
            StaticToolExecutor::new().register("work", |_input| Ok("ok".to_string())),
            PermissionPolicy::allow_all(),
            vec!["system".to_string()],
        );

        runtime.run_turn("go").expect("turn should complete");
    }

    /// Records cache-invalidation calls alongside executions, so a test can assert
    /// that compaction reached the executor rather than merely that it ran.
    #[derive(Default)]
    struct CacheEventRecorder {
        events: std::rc::Rc<std::cell::RefCell<Vec<String>>>,
    }

    impl ToolExecutor for CacheEventRecorder {
        fn execute(&mut self, tool_name: &str, _input: &str) -> Result<String, ToolError> {
            self.events
                .borrow_mut()
                .push(format!("execute:{tool_name}"));
            Ok("ok".to_string())
        }

        fn invalidate_tool_cache(&mut self) {
            self.events.borrow_mut().push("invalidate".to_string());
        }
    }

    #[test]
    fn compaction_invalidates_the_tool_cache() {
        // THE correctness AC for M6. Compaction rewrites the session under the
        // executor: it summarises messages away, drops the oldest, and cuts oversized
        // bodies in place. A cache entry stands for a result the model can still SEE,
        // so every one of those makes a surviving stub a pointer to nothing — and a
        // model cannot tell that from a pointer to something. It will state
        // conclusions about a file it can no longer read as settled fact.
        let events = std::rc::Rc::new(std::cell::RefCell::new(Vec::new()));
        let mut session = Session::new();
        for _ in 0..20 {
            session.push(ConversationMessage::user_text("x".repeat(4_000)));
        }
        let mut runtime = ConversationRuntime::new(
            session,
            CompactingApi {
                turns: 0,
                turn_usage: TokenUsage {
                    input_tokens: 900,
                    output_tokens: 10,
                    ..TokenUsage::default()
                },
            },
            CacheEventRecorder {
                events: std::rc::Rc::clone(&events),
            },
            PermissionPolicy::allow_all(),
            vec!["system".to_string()],
        )
        .with_context_window(1_000);

        runtime.run_turn("go").expect("turn should complete");

        assert!(
            events.borrow().iter().any(|e| e == "invalidate"),
            "compaction ran without invalidating the tool cache: {:?}",
            events.borrow()
        );
    }

    #[test]
    fn a_tool_executor_that_ignores_cache_invalidation_still_runs_a_whole_turn() {
        // `StaticToolExecutor` does not override `invalidate_tool_cache`. That this
        // compiles and passes IS the assertion: the method is additive with a default
        // body, so the workspace's many executor impls keep working without being
        // taught about a cache they do not have.
        let mut runtime = runtime_over_budget(20, 4_000);
        runtime.run_turn("go").expect("turn should complete");
    }

    #[test]
    fn a_policy_denied_call_never_reaches_the_executor() {
        // A denial produces a `tool_result` without executing, so it can neither
        // populate the cache nor be satisfied by it. Pinned at the executor boundary
        // because that is where the property actually lives — the cache is only
        // reachable through `execute`.
        let events = std::rc::Rc::new(std::cell::RefCell::new(Vec::new()));
        let mut runtime = ConversationRuntime::new(
            Session::new(),
            OneDangerCall { calls: 0 },
            CacheEventRecorder {
                events: std::rc::Rc::clone(&events),
            },
            Box::new(DenyTerminalForDanger) as Box<dyn PolicyEngine>,
            vec!["system".to_string()],
        );

        let _ = runtime.run_turn("go");

        assert!(
            !events.borrow().iter().any(|e| e.starts_with("execute:")),
            "a denied call reached the executor: {:?}",
            events.borrow()
        );
    }

    /// Emits ONE `danger` call, then text — for driving the denial path.
    struct OneDangerCall {
        calls: usize,
    }

    impl ApiClient for OneDangerCall {
        fn stream(&mut self, _request: ApiRequest) -> Result<StreamOutcome, RuntimeError> {
            self.calls += 1;
            if self.calls == 1 {
                return Ok(finished(vec![
                    AssistantEvent::ToolUse {
                        id: "tool-1".to_string(),
                        name: "danger".to_string(),
                        input: "{}".to_string(),
                    },
                    AssistantEvent::MessageStop,
                ]));
            }
            Ok(finished(vec![
                AssistantEvent::TextDelta("done".to_string()),
                AssistantEvent::MessageStop,
            ]))
        }
    }

    /// Emits ONE `done` call carrying `input`, then text forever after — for driving the
    /// `success` flag through the real loop rather than through `reported_success_field` alone.
    struct DoneWithInput {
        input: &'static str,
        calls: usize,
    }

    impl ApiClient for DoneWithInput {
        fn stream(&mut self, _request: ApiRequest) -> Result<StreamOutcome, RuntimeError> {
            self.calls += 1;
            if self.calls == 1 {
                return Ok(finished(vec![
                    AssistantEvent::ToolUse {
                        id: "tool-done".to_string(),
                        name: DONE_TOOL.to_string(),
                        input: self.input.to_string(),
                    },
                    AssistantEvent::MessageStop,
                ]));
            }
            Ok(finished(vec![
                AssistantEvent::TextDelta("still going".to_string()),
                AssistantEvent::MessageStop,
            ]))
        }
    }

    /// Denies `done` per-call (L2). Allows everything else.
    struct DenyDone;
    impl PolicyEngine for DenyDone {
        fn check(
            &self,
            tool_name: &str,
            _input: &serde_json::Value,
            _ctx: Option<&PolicyContext>,
        ) -> PolicyDecision {
            if tool_name == DONE_TOOL {
                PolicyDecision::Deny {
                    policy_id: "deny-done-test".to_string(),
                    reason: "done is denied".to_string(),
                }
            } else {
                PolicyDecision::Allow
            }
        }

        fn policy_id(&self) -> &'static str {
            "deny-done-test"
        }
    }

    /// Denies `done` terminally (L1). Allows everything else.
    struct DenyDoneTerminally;
    impl PolicyEngine for DenyDoneTerminally {
        fn check(
            &self,
            tool_name: &str,
            _input: &serde_json::Value,
            _ctx: Option<&PolicyContext>,
        ) -> PolicyDecision {
            if tool_name == DONE_TOOL {
                PolicyDecision::DenyTerminal {
                    policy_id: "deny-done-terminal-test".to_string(),
                    reason: "done is denied".to_string(),
                }
            } else {
                PolicyDecision::Allow
            }
        }

        fn policy_id(&self) -> &'static str {
            "deny-done-terminal-test"
        }
    }

    #[test]
    fn a_policy_denied_done_reporting_failure_sets_no_outcome_at_all() {
        // The dangerous direction is not that the denial is ignored — it is that a DENIED
        // `done` carrying `success: false` might still be read, turning a call the policy
        // refused to run into a reported task failure and an exit 1. `Deny` hardcodes
        // `is_error: true` upstream of the outcome check, which is what prevents it; nothing
        // pinned that, so a refactor routing `Deny` differently would have been silent.
        let mut runtime = ConversationRuntime::new(
            Session::new(),
            DoneWithInput {
                input: r#"{"summary": "gave up", "success": false}"#,
                calls: 0,
            },
            StaticToolExecutor::new().register(DONE_TOOL, |_input| {
                panic!("done must never execute — it was denied before dispatch")
            }),
            Box::new(DenyDone) as Box<dyn PolicyEngine>,
            vec!["system".to_string()],
        );

        let summary = runtime
            .run_turn("go")
            .expect("an L2 denial continues the turn");

        assert_eq!(
            summary.ended,
            TurnEnd::AssistantStopped,
            "a denied done must leave NO outcome — not a reported failure, and not a success"
        );
        assert_eq!(summary.iterations, 2, "the loop must take another turn");
    }

    #[test]
    fn a_terminally_denied_done_produces_no_summary_to_read_an_outcome_from() {
        // The L1 counterpart: the turn aborts with `Err`, so there is no `TurnSummary` and no
        // `TurnEnd` at all. Exit 2 (policy) must win over any exit code the `success` flag in
        // the aborted call might otherwise have implied.
        let mut runtime = ConversationRuntime::new(
            Session::new(),
            DoneWithInput {
                input: r#"{"summary": "gave up", "success": false}"#,
                calls: 0,
            },
            StaticToolExecutor::new().register(DONE_TOOL, |_input| {
                panic!("done must never execute — it was denied before dispatch")
            }),
            Box::new(DenyDoneTerminally) as Box<dyn PolicyEngine>,
            vec!["system".to_string()],
        );

        let error = runtime
            .run_turn("go")
            .expect_err("a terminal denial must abort the turn");

        assert_eq!(error.policy_id(), Some("deny-done-terminal-test"));
    }

    #[test]
    fn the_success_flag_reaches_the_ending_through_the_real_loop() {
        // `reported_success_field` is unit-tested on strings; this proves the loop actually
        // WIRES it — that the input the model sent is the input that gets read, rather than
        // the flag being parsed correctly somewhere nothing consults.
        for (input, expected) in [
            (r#"{"summary": "s", "success": false}"#, TurnEnd::DoneFailed),
            (r#"{"summary": "s", "success": true}"#, TurnEnd::Done),
            (r#"{"summary": "s"}"#, TurnEnd::Done),
        ] {
            let mut runtime = ConversationRuntime::new(
                Session::new(),
                DoneWithInput { input, calls: 0 },
                StaticToolExecutor::new().register(DONE_TOOL, |_input| Ok("finished".to_string())),
                PermissionPolicy::allow_all(),
                vec!["system".to_string()],
            );

            let summary = runtime.run_turn("go").expect("turn should succeed");
            assert_eq!(summary.ended, expected, "input {input}");
        }
    }

    /// Emits every tool in `batch` as ONE assistant message, then text forever after.
    struct BatchThenText {
        batch: Vec<&'static str>,
        calls: usize,
    }

    impl ApiClient for BatchThenText {
        fn stream(&mut self, _request: ApiRequest) -> Result<StreamOutcome, RuntimeError> {
            self.calls += 1;
            if self.calls == 1 {
                let mut events = self
                    .batch
                    .iter()
                    .enumerate()
                    .map(|(index, name)| AssistantEvent::ToolUse {
                        id: format!("tool-{index}"),
                        name: (*name).to_string(),
                        input: "{}".to_string(),
                    })
                    .collect::<Vec<_>>();
                events.push(AssistantEvent::MessageStop);
                return Ok(finished(events));
            }
            Ok(finished(vec![
                AssistantEvent::TextDelta("still going".to_string()),
                AssistantEvent::MessageStop,
            ]))
        }
    }

    #[test]
    fn a_successful_done_ends_the_turn_after_the_rest_of_its_batch_runs() {
        // `done` arriving alongside other tool calls must not cancel them: the assistant
        // asked for all of them, and a result the model never receives is a result it will
        // ask for again. So the batch completes, THEN the turn ends.
        let mut runtime = ConversationRuntime::new(
            Session::new(),
            BatchThenText {
                batch: vec!["work", DONE_TOOL],
                calls: 0,
            },
            StaticToolExecutor::new()
                .register("work", |_input| Ok("worked".to_string()))
                .register(DONE_TOOL, |_input| Ok("finished".to_string())),
            PermissionPolicy::allow_all(),
            vec!["system".to_string()],
        );

        let summary = runtime.run_turn("go").expect("turn should succeed");

        assert_eq!(
            summary.iterations, 1,
            "the turn must not take a second pass"
        );
        assert_eq!(summary.ended, TurnEnd::Done);
        assert_eq!(
            summary.tool_results.len(),
            2,
            "the sibling tool still ran and still reported"
        );
    }

    #[test]
    fn an_absent_success_field_reads_as_success() {
        // The v0-compatibility rule, stated in ONE place so `chela-tools` can share it.
        // Reading omission as failure would retroactively fail every run made against the
        // schema that had no such field.
        assert!(done_reported_success(None));
        assert!(done_reported_success(Some(true)));
        assert!(!done_reported_success(Some(false)));
    }

    #[test]
    fn a_present_but_unreadable_success_is_never_read_as_absent() {
        // ABSENT is the only thing that may resolve to success, and this function is where the
        // kernel guarantees it for EVERY `ToolExecutor` rather than trusting one. A present
        // value we cannot read is a claim we cannot read — reporting it as success would exit 0
        // on a run the model may have been trying to fail, which is the inversion this whole
        // milestone exists to prevent.
        //
        // Deliberately NOT justified by "chela-tools rejects these first". It does, so on the
        // shipped path these rows are unreachable — but that is a property of one executor, and
        // a kernel guarantee resting on which implementation happens to be wired in is not a
        // guarantee. Round 3 of the PR #115 review caught exactly that claim being made here.
        assert_eq!(reported_success_field(r#"{"success": false}"#), Some(false));
        assert_eq!(reported_success_field(r#"{"success": true}"#), Some(true));
        assert_eq!(reported_success_field(r#"{"summary": "s"}"#), None);

        // Present, unreadable: not absent, and therefore not success.
        for input in [
            r#"{"success": "false"}"#,
            r#"{"success": "true"}"#,
            r#"{"success": 0}"#,
            r#"{"success": 1}"#,
            r#"{"success": null}"#,
            r#"{"success": []}"#,
            r#"{"success": {"value": true}}"#,
        ] {
            assert_eq!(
                reported_success_field(input),
                Some(false),
                "{input} carries a success field that cannot be read as a claim of success"
            );
        }

        // No recoverable `done` claim at all — absent, not a reported failure.
        assert_eq!(reported_success_field("not json at all"), None);
        assert_eq!(reported_success_field("[]"), None);
    }

    #[test]
    fn a_failed_done_is_not_terminal() {
        // Ending on a FAILED `done` would strand the task: the model gets no chance to see
        // the error and call again, and the summary would be indistinguishable from a real
        // completion.
        let mut runtime = ConversationRuntime::new(
            Session::new(),
            BatchThenText {
                batch: vec![DONE_TOOL],
                calls: 0,
            },
            StaticToolExecutor::new()
                .register(DONE_TOOL, |_input| Err(ToolError::new("malformed input"))),
            PermissionPolicy::allow_all(),
            vec!["system".to_string()],
        );

        let summary = runtime.run_turn("go").expect("turn should succeed");

        assert_eq!(summary.iterations, 2, "the loop must take another turn");
        assert_eq!(summary.ended, TurnEnd::AssistantStopped);
        assert!(matches!(
            &summary.tool_results[0].blocks[0],
            ContentBlock::ToolResult { is_error: true, .. }
        ));
    }

    #[test]
    fn reconstructs_usage_tracker_from_restored_session() {
        let session = Session::with_messages(
            1,
            vec![ConversationMessage {
                id: 1,
                role: MessageRole::Assistant,
                blocks: vec![ContentBlock::Text {
                    text: "earlier".to_string(),
                }],
                usage: Some(TokenUsage {
                    input_tokens: 11,
                    output_tokens: 7,
                    cache_creation_input_tokens: 2,
                    cache_read_input_tokens: 1,
                }),
            }],
        );

        let runtime = ConversationRuntime::new(
            session,
            SimpleApi,
            StaticToolExecutor::new(),
            PermissionPolicy::allow_all(),
            vec!["system".to_string()],
        );

        assert_eq!(runtime.usage().turns(), 1);
        assert_eq!(runtime.usage().cumulative_usage().total_tokens(), 21);
    }

    /// Answers a summarisation request with prose and every other request with a tool
    /// call, so a real compaction round-trip runs INSIDE the loop rather than being
    /// mocked out of it. Turn 2 goes quiet, which is what ends the turn.
    struct CompactingApi {
        turns: usize,
        turn_usage: TokenUsage,
    }

    impl ApiClient for CompactingApi {
        fn stream(&mut self, request: ApiRequest) -> Result<StreamOutcome, RuntimeError> {
            if request.messages[0]
                .plain_text()
                .starts_with("Summarise this conversation:")
            {
                return Ok(finished(vec![
                    AssistantEvent::TextDelta("they did some work".to_string()),
                    AssistantEvent::Usage(TokenUsage {
                        input_tokens: 5,
                        output_tokens: 3,
                        ..TokenUsage::default()
                    }),
                    AssistantEvent::MessageStop,
                ]));
            }
            self.turns += 1;
            if self.turns > 1 {
                return Ok(finished(vec![
                    AssistantEvent::TextDelta("nothing more to do".to_string()),
                    AssistantEvent::MessageStop,
                ]));
            }
            Ok(finished(vec![
                AssistantEvent::ToolUse {
                    id: "tool-1".to_string(),
                    name: "noop".to_string(),
                    input: "{}".to_string(),
                },
                AssistantEvent::Usage(self.turn_usage),
                AssistantEvent::MessageStop,
            ]))
        }
    }

    fn runtime_over_budget(
        message_count: usize,
        message_len: usize,
    ) -> ConversationRuntime<CompactingApi, StaticToolExecutor> {
        runtime_at_occupancy(message_count, message_len, 900)
    }

    /// `input_tokens` against a 1000-token window, so the number IS the occupancy percent.
    fn runtime_at_occupancy(
        message_count: usize,
        message_len: usize,
        input_tokens: u32,
    ) -> ConversationRuntime<CompactingApi, StaticToolExecutor> {
        let mut session = Session::new();
        for _ in 0..message_count {
            session.push(ConversationMessage::user_text("x".repeat(message_len)));
        }
        ConversationRuntime::new(
            session,
            CompactingApi {
                turns: 0,
                turn_usage: TokenUsage {
                    input_tokens,
                    output_tokens: 10,
                    ..TokenUsage::default()
                },
            },
            StaticToolExecutor::new().register("noop", |_| Ok("ok".to_string())),
            PermissionPolicy::allow_all(),
            vec!["system".to_string()],
        )
        .with_context_window(1_000)
    }

    #[test]
    fn compacts_inside_the_loop_when_the_budget_says_the_context_is_full() {
        // 20 x ~1000 estimated tokens against a 600-token target (60% of 1000).
        let mut runtime = runtime_over_budget(20, 4_000);
        let before = runtime.session().messages.len();

        let summary = runtime.run_turn("go").expect("turn should succeed");

        assert!(
            runtime.session().messages.len() < before,
            "compaction did not reduce the session: {} messages",
            runtime.session().messages.len()
        );
        let head = runtime.session().messages[0].plain_text();
        assert!(head.contains("they did some work"), "no summary: {head}");
        assert_eq!(summary.ended, TurnEnd::AssistantStopped);
        assert!(!summary.context_exhausted);
    }

    // HC-3 / AC10. The summarisation round-trip reports 5 input tokens. If it went
    // through `record` it would BECOME the occupancy measure, `should_compact` would
    // read 0.5% straight after every compaction, and the loop would believe it had
    // unlimited room.
    #[test]
    fn a_summarisation_round_trip_does_not_become_the_occupancy_measure() {
        let mut runtime = runtime_over_budget(20, 4_000);
        let summary = runtime.run_turn("go").expect("turn should succeed");

        assert_eq!(
            runtime.budget().input_tokens_used(),
            900,
            "the summariser's own usage replaced the conversation's occupancy"
        );
        assert!(runtime.should_compact_by_budget());
        // Cost still counts it: 900 + 10 from the turn, 5 + 3 from the summariser.
        assert_eq!(summary.usage.total_tokens(), 918);
        // ...and it was not counted as a conversation turn.
        assert_eq!(runtime.usage().turns(), 1);
    }

    // AC7 / AC15 / D3. Compaction drops most of the session and the preserved window is
    // STILL over the 600-token target even after the truncation rescue, so there is
    // nothing left to give. That ends the turn, and says so — rather than reporting
    // success because messages were removed and dying on the provider's own
    // context-length error one request later.
    #[test]
    fn exhaustion_ends_the_turn_with_its_own_ending() {
        let mut runtime =
            runtime_over_budget(20, 40_000).with_compaction_config(CompactionConfig {
                preserve_recent_messages: 8,
                ..CompactionConfig::default()
            });
        let before = runtime.session().messages.len();

        let summary = runtime.run_turn("go").expect("turn should succeed");

        assert_eq!(summary.ended, TurnEnd::ContextExhausted);
        assert!(summary.context_exhausted);
        assert_eq!(summary.iterations, 1, "the loop kept going past exhaustion");
        assert!(
            runtime.session().messages.len() < before,
            "nothing was dropped, so this proves nothing about the predicate"
        );
    }

    // THE divergence case: the provider reads the context full, the local estimate reads
    // the session comfortably under target — because `chars/4` under-reads dense content,
    // or because what is full is overhead the estimate cannot see. Compaction correctly
    // declines. The question is what the loop does next, and round 2 got it wrong in both
    // directions before settling here.
    //
    // BELOW the critical mark the loop must KEEP GOING. There is real room left, the
    // session grows every iteration, and the estimate climbs toward its target — so a
    // compaction that declines now becomes an effective one shortly. Stopping here ended
    // healthy runs at 80% occupancy with a fifth of the window unused.
    #[test]
    fn a_declined_compaction_below_the_critical_mark_does_not_end_the_turn() {
        // 90% occupancy, tiny messages (20 x ~1 token) against a 600-token target.
        let mut runtime = runtime_over_budget(20, 4);

        let summary = runtime.run_turn("go").expect("turn should succeed");

        assert_eq!(
            summary.ended,
            TurnEnd::AssistantStopped,
            "the turn ended on exhaustion with 10% of the window still free"
        );
        assert_eq!(summary.iterations, 2, "the loop stopped early");
    }

    // ABOVE it, the same declined compaction IS terminal: there is no room left and
    // compaction cannot make any, so the next request would not fit. Without this the
    // divergence case has no exit but the iteration ceiling and an opaque exit 1.
    #[test]
    fn a_declined_compaction_past_the_critical_mark_ends_the_turn() {
        // 97% occupancy, same session that declines compaction.
        let mut runtime = runtime_at_occupancy(20, 4, 970);

        let summary = runtime.run_turn("go").expect("turn should succeed");

        assert_eq!(summary.ended, TurnEnd::ContextExhausted);
        assert_eq!(
            summary.iterations, 1,
            "the loop re-sent a request that cannot fit"
        );
        // Honestly false: the session is UNDER its local target. The turn ended because
        // compaction could not help, not because the session measured over — two facts,
        // reported separately, both true.
        assert!(!summary.context_exhausted);
    }

    #[test]
    fn a_declining_compaction_never_spends_a_round_trip() {
        // Declining costs nothing and destroys nothing: no summarisation request, no
        // synthetic head, no history collapsed to the preserved window.
        let mut runtime = runtime_over_budget(20, 4);
        let _ = runtime.run_turn("go").expect("turn should succeed");

        // 20 preloaded + user + assistant + tool_result + the second iteration's
        // assistant turn. Nothing was summarised away and nothing was prepended.
        assert_eq!(
            runtime.session().messages.len(),
            24,
            "a declining compaction rewrote the session"
        );
        assert!(!runtime.session().messages[0]
            .plain_text()
            .contains("Conversation summary"));
    }

    #[test]
    fn compaction_never_runs_before_the_first_provider_call() {
        // A fresh tracker reports 0% occupancy, so the trigger is silent and the
        // provider is asked exactly once — never a summarisation on an empty session.
        let mut runtime = ConversationRuntime::new(
            Session::new(),
            SimpleApi,
            StaticToolExecutor::new(),
            PermissionPolicy::allow_all(),
            vec!["system".to_string()],
        );

        let summary = runtime.run_turn("trigger").expect("turn should succeed");

        assert_eq!(summary.iterations, 1);
        assert_eq!(runtime.session().messages.len(), 2);
        assert!(!summary.context_exhausted);
    }

    #[test]
    fn a_configured_compaction_target_is_what_exhaustion_is_measured_against() {
        let mut runtime = runtime_over_budget(20, 4_000).with_compaction_config(CompactionConfig {
            preserve_recent_messages: 4,
            // 1% of 1000 = 10 tokens. Nothing survivable fits, so the same session that
            // compacts cleanly above is exhausted here.
            target_pct: 1,
        });

        let summary = runtime.run_turn("go").expect("turn should succeed");

        assert_eq!(summary.ended, TurnEnd::ContextExhausted);
    }

    #[test]
    fn enforces_the_iteration_ceiling() {
        struct AlwaysToolUse;
        impl ApiClient for AlwaysToolUse {
            fn stream(&mut self, _request: ApiRequest) -> Result<StreamOutcome, RuntimeError> {
                Ok(finished(vec![
                    AssistantEvent::ToolUse {
                        id: "tool-1".to_string(),
                        name: "noop".to_string(),
                        input: "{}".to_string(),
                    },
                    AssistantEvent::MessageStop,
                ]))
            }
        }

        let mut runtime = ConversationRuntime::new(
            Session::new(),
            AlwaysToolUse,
            StaticToolExecutor::new().register("noop", |_input| Ok(String::new())),
            PermissionPolicy::allow_all(),
            vec!["system".to_string()],
        )
        .with_max_iterations(3);

        let error = runtime
            .run_turn("spin")
            .expect_err("runaway loop must be stopped");
        assert!(error.to_string().contains("maximum number of iterations"));
    }

    #[test]
    fn rejects_a_stream_that_never_stops() {
        struct NoStop;
        impl ApiClient for NoStop {
            fn stream(&mut self, _request: ApiRequest) -> Result<StreamOutcome, RuntimeError> {
                Ok(finished(vec![AssistantEvent::TextDelta(
                    "partial".to_string(),
                )]))
            }
        }

        let mut runtime = ConversationRuntime::new(
            Session::new(),
            NoStop,
            StaticToolExecutor::new(),
            PermissionPolicy::allow_all(),
            vec!["system".to_string()],
        );

        let error = runtime
            .run_turn("hi")
            .expect_err("truncated stream is an error");
        assert!(error.to_string().contains("without a message stop"));
    }

    #[test]
    fn with_context_window_sets_the_budgets_window_size() {
        let runtime = ConversationRuntime::new(
            Session::new(),
            SimpleApi,
            StaticToolExecutor::new(),
            PermissionPolicy::allow_all(),
            vec!["system".to_string()],
        )
        .with_context_window(4_096);

        assert_eq!(runtime.budget().context_window_size(), 4_096);
    }

    #[test]
    fn with_token_budget_replaces_the_tracker() {
        let mut tracker = UsageTracker::new().with_context_window(1_000);
        tracker.record(TokenUsage {
            input_tokens: 900,
            output_tokens: 10,
            cache_creation_input_tokens: 0,
            cache_read_input_tokens: 0,
        });

        let runtime = ConversationRuntime::new(
            Session::new(),
            SimpleApi,
            StaticToolExecutor::new(),
            PermissionPolicy::allow_all(),
            vec!["system".to_string()],
        )
        .with_token_budget(tracker);

        assert_eq!(runtime.budget().context_window_size(), 1_000);
        assert_eq!(runtime.budget().input_tokens_used(), 900);
        assert!(runtime.should_compact_by_budget());
    }

    #[test]
    fn fresh_runtime_inherits_the_default_context_window() {
        let runtime = ConversationRuntime::new(
            Session::new(),
            SimpleApi,
            StaticToolExecutor::new(),
            PermissionPolicy::allow_all(),
            vec!["system".to_string()],
        );

        assert_eq!(
            runtime.budget().context_window_size(),
            DEFAULT_CONTEXT_WINDOW
        );
    }

    // ---- subprocess tool call telemetry tests (chela#182) ----

    #[derive(Debug, Clone, PartialEq)]
    enum ObserverCall {
        Text(String),
        ToolCall { id: String, name: String },
    }

    struct RecordingObserver {
        calls: std::cell::RefCell<Vec<ObserverCall>>,
    }

    impl RecordingObserver {
        fn new() -> Self {
            Self {
                calls: std::cell::RefCell::new(Vec::new()),
            }
        }
        fn calls(&self) -> Vec<ObserverCall> {
            self.calls.borrow().clone()
        }
    }

    impl TurnObserver for RecordingObserver {
        fn on_assistant_text(&mut self, text: &str) {
            self.calls
                .borrow_mut()
                .push(ObserverCall::Text(text.to_string()));
        }
        fn on_tool_call(&mut self, id: &str, name: &str, _input: &str) {
            self.calls.borrow_mut().push(ObserverCall::ToolCall {
                id: id.to_string(),
                name: name.to_string(),
            });
        }
    }

    struct SubprocessClient {
        events: Option<Vec<AssistantEvent>>,
    }

    impl ApiClient for SubprocessClient {
        fn stream(&mut self, _request: ApiRequest) -> Result<StreamOutcome, RuntimeError> {
            Ok(finished(self.events.take().unwrap_or_default()))
        }
    }

    fn subprocess_runtime(
        events: Vec<AssistantEvent>,
    ) -> (
        ConversationRuntime<SubprocessClient, StaticToolExecutor>,
        *mut RecordingObserver,
    ) {
        let observer = Box::new(RecordingObserver::new());
        let observer_ptr = &*observer as *const RecordingObserver as *mut RecordingObserver;
        let mut runtime = ConversationRuntime::new(
            Session::new(),
            SubprocessClient {
                events: Some(events),
            },
            StaticToolExecutor::new(),
            PermissionPolicy::allow_all(),
            vec!["system".to_string()],
        );
        runtime = runtime.with_observer(observer);
        (runtime, observer_ptr)
    }

    #[test]
    fn subprocess_tool_call_preserves_order() {
        let events = vec![
            AssistantEvent::TextDelta("a".to_string()),
            AssistantEvent::SubprocessToolCall {
                name: "bash".to_string(),
                input: r#"{"command":"ls"}"#.to_string(),
            },
            AssistantEvent::TextDelta("b".to_string()),
            AssistantEvent::MessageStop,
        ];
        let (mut runtime, observer_ptr) = subprocess_runtime(events);
        let _ = runtime.run_turn("test".to_string());

        let calls = unsafe { &*observer_ptr }.calls();
        assert_eq!(
            calls,
            vec![
                ObserverCall::Text("a".to_string()),
                ObserverCall::ToolCall {
                    id: "subprocess".to_string(),
                    name: "bash".to_string(),
                },
                ObserverCall::Text("b".to_string()),
            ]
        );
    }

    #[test]
    fn subprocess_tool_only_turn_no_error() {
        let events = vec![
            AssistantEvent::SubprocessToolCall {
                name: "read_file".to_string(),
                input: "{}".to_string(),
            },
            AssistantEvent::SubprocessToolCall {
                name: "edit_file".to_string(),
                input: "{}".to_string(),
            },
            AssistantEvent::MessageStop,
        ];
        let (mut runtime, observer_ptr) = subprocess_runtime(events);
        let result = runtime.run_turn("test".to_string());
        assert!(result.is_ok(), "tool-only subprocess turn should not error");

        let calls = unsafe { &*observer_ptr }.calls();
        assert_eq!(calls.len(), 2);
        assert!(
            !calls
                .iter()
                .any(|c| matches!(c, ObserverCall::Text(t) if t.is_empty())),
            "empty text should not be emitted to observer"
        );
    }

    #[test]
    fn direct_api_path_unaffected_by_subprocess_variant() {
        let events = vec![
            AssistantEvent::TextDelta("hello".to_string()),
            AssistantEvent::Usage(TokenUsage {
                input_tokens: 10,
                output_tokens: 5,
                cache_creation_input_tokens: 0,
                cache_read_input_tokens: 0,
            }),
            AssistantEvent::MessageStop,
        ];
        let (mut runtime, observer_ptr) = subprocess_runtime(events);
        let result = runtime.run_turn("test".to_string());
        assert!(result.is_ok());

        let calls = unsafe { &*observer_ptr }.calls();
        assert_eq!(calls, vec![ObserverCall::Text("hello".to_string())]);
    }

    // ---- chela#276: interactive persistence reset tests ----

    #[test]
    fn reset_clears_state_preserves_window() {
        let mut runtime = ConversationRuntime::new(
            Session::new(),
            SimpleApi,
            StaticToolExecutor::new(),
            PermissionPolicy::allow_all(),
            vec!["system".to_string()],
        )
        .with_context_window(1_000_000);

        // Run a turn so the session and turn counter gain state.
        let _ = runtime.run_turn("hello");
        assert!(!runtime.session().messages.is_empty());

        runtime.reset().expect("reset should succeed");

        assert_eq!(runtime.session().messages.len(), 0);
        // Context window preserved across reset (model-specific, not default).
        assert_eq!(runtime.budget().context_window_size(), 1_000_000);
    }

    #[test]
    fn boxed_api_client_forwards_reset_conversation() {
        use std::sync::atomic::{AtomicBool, Ordering};
        use std::sync::Arc;

        struct TrackingClient {
            reset_called: Arc<AtomicBool>,
        }
        impl ApiClient for TrackingClient {
            fn stream(&mut self, _: ApiRequest) -> Result<StreamOutcome, RuntimeError> {
                Ok(finished(vec![AssistantEvent::MessageStop]))
            }
            fn reset_conversation(&mut self) -> Result<(), RuntimeError> {
                self.reset_called.store(true, Ordering::SeqCst);
                Ok(())
            }
        }

        let flag = Arc::new(AtomicBool::new(false));
        let mut boxed: Box<dyn ApiClient> = Box::new(TrackingClient {
            reset_called: flag.clone(),
        });
        boxed.reset_conversation().unwrap();
        assert!(
            flag.load(Ordering::SeqCst),
            "reset must reach inner client through Box"
        );
    }

    #[test]
    fn reset_invokes_cache_invalidation_and_api_reset() {
        use std::sync::atomic::{AtomicBool, Ordering};
        use std::sync::Arc;

        struct TrackingApi {
            reset_called: Arc<AtomicBool>,
        }
        impl ApiClient for TrackingApi {
            fn stream(&mut self, _: ApiRequest) -> Result<StreamOutcome, RuntimeError> {
                Ok(finished(vec![AssistantEvent::MessageStop]))
            }
            fn reset_conversation(&mut self) -> Result<(), RuntimeError> {
                self.reset_called.store(true, Ordering::SeqCst);
                Ok(())
            }
        }

        let api_reset = Arc::new(AtomicBool::new(false));
        let cache_events = std::rc::Rc::new(std::cell::RefCell::new(Vec::new()));
        let cache_events_clone = cache_events.clone();

        let recorder = CacheEventRecorder {
            events: cache_events_clone,
        };

        let mut runtime = ConversationRuntime::new(
            Session::new(),
            TrackingApi {
                reset_called: api_reset.clone(),
            },
            recorder,
            PermissionPolicy::allow_all(),
            vec!["system".to_string()],
        )
        .with_context_window(500_000);

        let _ = runtime.run_turn("hello");

        runtime.reset().expect("reset should succeed");

        assert!(
            api_reset.load(Ordering::SeqCst),
            "reset must call api_client.reset_conversation()"
        );
        assert!(
            cache_events.borrow().contains(&"invalidate".to_string()),
            "reset must call tool_executor.invalidate_tool_cache()"
        );
        assert_eq!(runtime.budget().context_window_size(), 500_000);
        assert_eq!(runtime.session().messages.len(), 0);
    }
}
