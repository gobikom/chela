//! The agentic loop: user input → assistant turn → tool dispatch → repeat.
//!
//! Derived from claw-code `runtime/conversation.rs` (972 LOC). Slimmed for v0:
//! the `HookRunner` pre/post-tool machinery is DELETED (hooks are v2) and
//! auto-compaction now consults the v0 compaction stub, which never rewrites
//! the session — it only reports exhaustion. See PATCHES.md.

use std::collections::BTreeMap;
use std::fmt::{Display, Formatter};

use chela_context::{ContentBlock, ConversationMessage, Session, TokenUsage, UsageTracker};

use crate::compact::{compact_session, estimate_session_tokens, CompactionConfig};
use crate::permissions::{PermissionOutcome, PermissionPolicy};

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
    MessageStop,
}

pub trait ApiClient {
    fn stream(&mut self, request: ApiRequest) -> Result<Vec<AssistantEvent>, RuntimeError>;
}

pub trait ToolExecutor {
    fn execute(&mut self, tool_name: &str, input: &str) -> Result<String, ToolError>;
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
}

impl RuntimeError {
    #[must_use]
    pub fn new(message: impl Into<String>) -> Self {
        Self {
            message: message.into(),
        }
    }
}

impl Display for RuntimeError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.message)
    }
}

impl std::error::Error for RuntimeError {}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TurnSummary {
    pub assistant_messages: Vec<ConversationMessage>,
    pub tool_results: Vec<ConversationMessage>,
    pub iterations: usize,
    pub usage: TokenUsage,
    /// Set when the session crossed the compaction threshold. v0 does not
    /// compact — the caller reports exhaustion rather than silently growing.
    pub context_exhausted: bool,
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
}

/// Observer that discards everything, for callers that do not stream.
pub struct NoopObserver;
impl TurnObserver for NoopObserver {}

pub struct ConversationRuntime<C, T> {
    session: Session,
    api_client: C,
    tool_executor: T,
    permission_policy: PermissionPolicy,
    system_prompt: Vec<String>,
    max_iterations: usize,
    usage_tracker: UsageTracker,
    compaction_config: CompactionConfig,
    observer: Box<dyn TurnObserver>,
}

impl<C, T> ConversationRuntime<C, T>
where
    C: ApiClient,
    T: ToolExecutor,
{
    #[must_use]
    pub fn new(
        session: Session,
        api_client: C,
        tool_executor: T,
        permission_policy: PermissionPolicy,
        system_prompt: Vec<String>,
    ) -> Self {
        let usage_tracker = UsageTracker::from_session(&session);
        Self {
            session,
            api_client,
            tool_executor,
            permission_policy,
            system_prompt,
            max_iterations: usize::MAX,
            usage_tracker,
            compaction_config: CompactionConfig::default(),
            observer: Box::new(NoopObserver),
        }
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

    pub fn run_turn(&mut self, user_input: impl Into<String>) -> Result<TurnSummary, RuntimeError> {
        self.session
            .push(ConversationMessage::user_text(user_input.into()));

        let mut assistant_messages = Vec::new();
        let mut tool_results = Vec::new();
        let mut iterations = 0;

        loop {
            iterations += 1;
            if iterations > self.max_iterations {
                return Err(RuntimeError::new(
                    "conversation loop exceeded the maximum number of iterations",
                ));
            }

            self.observer.on_turn_start(u32::try_from(iterations).unwrap_or(u32::MAX));

            let request = ApiRequest {
                system_prompt: self.system_prompt.clone(),
                messages: self.session.messages.clone(),
            };
            let events = self.api_client.stream(request)?;
            let (assistant_message, usage) = build_assistant_message(events)?;
            if let Some(usage) = usage {
                self.usage_tracker.record(usage);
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

            for (tool_use_id, tool_name, input) in pending_tool_uses {
                let result_message = match self.permission_policy.authorize(&tool_name, &input) {
                    PermissionOutcome::Allow => {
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
                    PermissionOutcome::Deny { reason } => {
                        ConversationMessage::tool_result(tool_use_id, tool_name, reason, true)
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
                }

                self.session.push(result_message.clone());
                tool_results.push(result_message);
            }
        }

        let context_exhausted =
            compact_session(&self.session, self.compaction_config).context_exhausted;

        Ok(TurnSummary {
            assistant_messages,
            tool_results,
            iterations,
            usage: self.usage_tracker.cumulative_usage(),
            context_exhausted,
        })
    }

    #[must_use]
    pub fn estimated_tokens(&self) -> usize {
        estimate_session_tokens(&self.session)
    }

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

fn build_assistant_message(
    events: Vec<AssistantEvent>,
) -> Result<(ConversationMessage, Option<TokenUsage>), RuntimeError> {
    let mut text = String::new();
    let mut blocks = Vec::new();
    let mut finished = false;
    let mut usage = None;

    for event in events {
        match event {
            AssistantEvent::TextDelta(delta) => text.push_str(&delta),
            AssistantEvent::ToolUse { id, name, input } => {
                flush_text_block(&mut text, &mut blocks);
                blocks.push(ContentBlock::ToolUse { id, name, input });
            }
            AssistantEvent::Usage(value) => usage = Some(value),
            AssistantEvent::MessageStop => {
                finished = true;
            }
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
        ApiClient, ApiRequest, AssistantEvent, ConversationRuntime, RuntimeError,
        StaticToolExecutor, ToolError,
    };
    use crate::compact::CompactionConfig;
    use crate::permissions::PermissionPolicy;
    use crate::prompt::{ProjectContext, SystemPromptBuilder};
    use chela_context::{ContentBlock, ConversationMessage, MessageRole, Session, TokenUsage};
    use std::path::PathBuf;

    struct ScriptedApiClient {
        call_count: usize,
    }

    impl ApiClient for ScriptedApiClient {
        fn stream(&mut self, request: ApiRequest) -> Result<Vec<AssistantEvent>, RuntimeError> {
            self.call_count += 1;
            match self.call_count {
                1 => {
                    assert!(request
                        .messages
                        .iter()
                        .any(|message| message.role == MessageRole::User));
                    Ok(vec![
                        AssistantEvent::TextDelta("Let me calculate that.".to_string()),
                        AssistantEvent::ToolUse {
                            id: "tool-1".to_string(),
                            name: "add".to_string(),
                            input: "2,2".to_string(),
                        },
                        AssistantEvent::Usage(TokenUsage {
                            input_tokens: 20,
                            output_tokens: 6,
                            cache_creation_input_tokens: 1,
                            cache_read_input_tokens: 2,
                        }),
                        AssistantEvent::MessageStop,
                    ])
                }
                2 => {
                    let last_message = request
                        .messages
                        .last()
                        .expect("tool result should be present");
                    assert_eq!(last_message.role, MessageRole::Tool);
                    Ok(vec![
                        AssistantEvent::TextDelta("The answer is 4.".to_string()),
                        AssistantEvent::Usage(TokenUsage {
                            input_tokens: 24,
                            output_tokens: 4,
                            cache_creation_input_tokens: 1,
                            cache_read_input_tokens: 3,
                        }),
                        AssistantEvent::MessageStop,
                    ])
                }
                _ => Err(RuntimeError::new("unexpected extra API call")),
            }
        }
    }

    struct SimpleApi;
    impl ApiClient for SimpleApi {
        fn stream(&mut self, _request: ApiRequest) -> Result<Vec<AssistantEvent>, RuntimeError> {
            Ok(vec![
                AssistantEvent::TextDelta("done".to_string()),
                AssistantEvent::MessageStop,
            ])
        }
    }

    #[test]
    fn runs_user_to_tool_to_result_loop_end_to_end_and_tracks_usage() {
        let api_client = ScriptedApiClient { call_count: 0 };
        let tool_executor = StaticToolExecutor::new().register("add", |input| {
            let total = input
                .split(',')
                .map(|part| part.parse::<i32>().expect("input must be valid integer"))
                .sum::<i32>();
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
        assert_eq!(ids, vec![1, 2, 3, 4], "loop must push through Session::push");
    }

    #[test]
    fn failing_tool_becomes_an_error_result_and_the_loop_continues() {
        struct ToolThenText {
            calls: usize,
        }
        impl ApiClient for ToolThenText {
            fn stream(
                &mut self,
                _request: ApiRequest,
            ) -> Result<Vec<AssistantEvent>, RuntimeError> {
                self.calls += 1;
                if self.calls == 1 {
                    return Ok(vec![
                        AssistantEvent::ToolUse {
                            id: "tool-1".to_string(),
                            name: "boom".to_string(),
                            input: "{}".to_string(),
                        },
                        AssistantEvent::MessageStop,
                    ]);
                }
                Ok(vec![
                    AssistantEvent::TextDelta("recovered".to_string()),
                    AssistantEvent::MessageStop,
                ])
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

    #[test]
    fn reports_context_exhaustion_without_rewriting_the_session() {
        let mut runtime = ConversationRuntime::new(
            Session::new(),
            SimpleApi,
            StaticToolExecutor::new(),
            PermissionPolicy::allow_all(),
            vec!["system".to_string()],
        )
        .with_compaction_config(CompactionConfig {
            preserve_recent_messages: 1,
            max_estimated_tokens: 1,
        });

        let summary = runtime.run_turn("trigger").expect("turn should succeed");

        assert!(summary.context_exhausted);
        // v0 never drops messages: user + assistant are both still there.
        assert_eq!(runtime.session().messages.len(), 2);
    }

    #[test]
    fn enforces_the_iteration_ceiling() {
        struct AlwaysToolUse;
        impl ApiClient for AlwaysToolUse {
            fn stream(
                &mut self,
                _request: ApiRequest,
            ) -> Result<Vec<AssistantEvent>, RuntimeError> {
                Ok(vec![
                    AssistantEvent::ToolUse {
                        id: "tool-1".to_string(),
                        name: "noop".to_string(),
                        input: "{}".to_string(),
                    },
                    AssistantEvent::MessageStop,
                ])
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
            fn stream(
                &mut self,
                _request: ApiRequest,
            ) -> Result<Vec<AssistantEvent>, RuntimeError> {
                Ok(vec![AssistantEvent::TextDelta("partial".to_string())])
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
}
