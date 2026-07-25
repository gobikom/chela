//! chela-tools — the v0 tool surface and the provider bridge.
//!
//! Derived from claw-code `tools/src/lib.rs` (4240 LOC), slimmed to five tools.
//! The four vendored tool specs (`bash`, `read_file`, `edit_file`,
//! `grep_search`) are copied **verbatim** — description strings and JSON schemas
//! unchanged — because edit ergonomics are the hard 20% and the approved plan
//! says to take the Claude-Code-shaped specs as-is and tune only on bench
//! evidence. `done` has no upstream equivalent and is written fresh.
//!
//! Dropped (v1+, or out of scope entirely): `write_file`, `glob_search`,
//! `WebFetch`, `WebSearch`, `TodoWrite`, `Skill`, `Agent`, `ToolSearch`,
//! `NotebookEdit`, `Sleep`, `SendUserMessage`, `Config`, `StructuredOutput`,
//! `REPL`, `PowerShell`, and the whole sub-agent spawner. See PATCHES.md.
//!
//! Tool *names* stay upstream's (`read_file` not `read`): the plan names the
//! five tools functionally, and renaming them would change the prompt surface
//! the specs were tuned against.

use std::collections::BTreeSet;

use chela_context::{render_tool_output, ContentBlock, ConversationMessage, MessageRole};
use chela_kernel::{
    ApiClient, ApiRequest, AssistantEvent, LoopConfig, PermissionMode, RuntimeError, TokenUsage,
    ToolError, ToolExecutor,
};
use chela_providers::{
    read_base_url, AnthropicClient, AuthSource, ContentBlockDelta, InputContentBlock, InputMessage,
    MessageRequest, MessageResponse, OutputContentBlock, StreamEvent as ApiStreamEvent, ToolChoice,
    ToolDefinition,
};
use serde::Deserialize;
use serde_json::{json, Value};

use crate::bash::{execute_bash, BashCommandInput};
use crate::file_ops::{edit_file, grep_search, read_file, GrepSearchInput};

pub mod bash;
pub mod file_ops;
pub mod sandbox;

/// Name of the tool the model calls to end the turn.
pub const DONE_TOOL: &str = "done";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ToolSpec {
    pub name: &'static str,
    pub description: &'static str,
    pub input_schema: Value,
    /// Retained from upstream for the v1 policy engine; the v0 permission stub
    /// allows everything.
    pub required_permission: PermissionMode,
}

/// The five v0 tools.
#[must_use]
pub fn chela_tool_specs() -> Vec<ToolSpec> {
    vec![
        ToolSpec {
            name: "bash",
            description: "Execute a shell command in the current workspace.",
            input_schema: json!({
                "type": "object",
                "properties": {
                    "command": { "type": "string" },
                    "timeout": { "type": "integer", "minimum": 1 },
                    "description": { "type": "string" },
                    "run_in_background": { "type": "boolean" },
                    "dangerouslyDisableSandbox": { "type": "boolean" }
                },
                "required": ["command"],
                "additionalProperties": false
            }),
            required_permission: PermissionMode::DangerFullAccess,
        },
        ToolSpec {
            name: "read_file",
            description: "Read a text file from the workspace.",
            input_schema: json!({
                "type": "object",
                "properties": {
                    "path": { "type": "string" },
                    "offset": { "type": "integer", "minimum": 0 },
                    "limit": { "type": "integer", "minimum": 1 }
                },
                "required": ["path"],
                "additionalProperties": false
            }),
            required_permission: PermissionMode::ReadOnly,
        },
        ToolSpec {
            name: "edit_file",
            description: "Replace text in a workspace file.",
            input_schema: json!({
                "type": "object",
                "properties": {
                    "path": { "type": "string" },
                    "old_string": { "type": "string" },
                    "new_string": { "type": "string" },
                    "replace_all": { "type": "boolean" }
                },
                "required": ["path", "old_string", "new_string"],
                "additionalProperties": false
            }),
            required_permission: PermissionMode::WorkspaceWrite,
        },
        ToolSpec {
            name: "grep_search",
            description: "Search file contents with a regex pattern.",
            input_schema: json!({
                "type": "object",
                "properties": {
                    "pattern": { "type": "string" },
                    "path": { "type": "string" },
                    "glob": { "type": "string" },
                    "output_mode": { "type": "string" },
                    "-B": { "type": "integer", "minimum": 0 },
                    "-A": { "type": "integer", "minimum": 0 },
                    "-C": { "type": "integer", "minimum": 0 },
                    "context": { "type": "integer", "minimum": 0 },
                    "-n": { "type": "boolean" },
                    "-i": { "type": "boolean" },
                    "type": { "type": "string" },
                    "head_limit": { "type": "integer", "minimum": 1 },
                    "offset": { "type": "integer", "minimum": 0 },
                    "multiline": { "type": "boolean" }
                },
                "required": ["pattern"],
                "additionalProperties": false
            }),
            required_permission: PermissionMode::ReadOnly,
        },
        // Written fresh — no upstream equivalent. Loop integration (treating a
        // `done` call as the terminal event) lands in M3.
        ToolSpec {
            name: DONE_TOOL,
            description: "Signal that the task is complete. Call this once, last, with a short summary of what changed.",
            input_schema: json!({
                "type": "object",
                "properties": {
                    "summary": { "type": "string" }
                },
                "required": ["summary"],
                "additionalProperties": false
            }),
            required_permission: PermissionMode::ReadOnly,
        },
    ]
}

/// Dispatch a tool call by name.
///
/// # Errors
/// Returns a message describing an unknown tool, malformed input, or a tool
/// failure. The caller turns that into a `tool_result {is_error:true}` — a
/// failing tool is data for the model, not a crash.
pub fn execute_tool(name: &str, input: &Value) -> Result<String, String> {
    match name {
        "bash" => from_value::<BashCommandInput>(input).and_then(run_bash),
        "read_file" => from_value::<ReadFileInput>(input).and_then(run_read_file),
        "edit_file" => from_value::<EditFileInput>(input).and_then(run_edit_file),
        "grep_search" => from_value::<GrepSearchInput>(input).and_then(run_grep_search),
        DONE_TOOL => from_value::<DoneInput>(input).and_then(run_done),
        _ => Err(format!("unsupported tool: {name}")),
    }
}

fn from_value<T: for<'de> Deserialize<'de>>(input: &Value) -> Result<T, String> {
    serde_json::from_value(input.clone()).map_err(|error| error.to_string())
}

fn run_bash(input: BashCommandInput) -> Result<String, String> {
    render(&execute_bash(input).map_err(io_to_string)?)
}

#[allow(clippy::needless_pass_by_value)]
fn run_read_file(input: ReadFileInput) -> Result<String, String> {
    render(&read_file(&input.path, input.offset, input.limit).map_err(io_to_string)?)
}

#[allow(clippy::needless_pass_by_value)]
fn run_edit_file(input: EditFileInput) -> Result<String, String> {
    render(
        &edit_file(
            &input.path,
            &input.old_string,
            &input.new_string,
            input.replace_all.unwrap_or(false),
        )
        .map_err(io_to_string)?,
    )
}

#[allow(clippy::needless_pass_by_value)]
fn run_grep_search(input: GrepSearchInput) -> Result<String, String> {
    render(&grep_search(&input).map_err(io_to_string)?)
}

#[allow(clippy::needless_pass_by_value)]
fn run_done(input: DoneInput) -> Result<String, String> {
    render(&DoneOutput {
        done: true,
        summary: input.summary,
    })
}

/// Every tool result goes through chela-context's renderer — the one place
/// output is serialised and capped (approved plan, "v0 non-foreclosure
/// requirements" §2). Do not add a local `to_string_pretty` here.
fn render<T: serde::Serialize>(value: &T) -> Result<String, String> {
    render_tool_output(value).map(|rendered| rendered.text)
}

#[allow(clippy::needless_pass_by_value)]
fn io_to_string(error: std::io::Error) -> String {
    error.to_string()
}

#[derive(Debug, Deserialize)]
struct ReadFileInput {
    path: String,
    offset: Option<usize>,
    limit: Option<usize>,
}

#[derive(Debug, Deserialize)]
struct EditFileInput {
    path: String,
    old_string: String,
    new_string: String,
    replace_all: Option<bool>,
}

#[derive(Debug, Deserialize)]
struct DoneInput {
    summary: String,
}

#[derive(Debug, serde::Serialize)]
struct DoneOutput {
    done: bool,
    summary: String,
}

/// [`ToolExecutor`] over the five v0 tools.
#[derive(Debug, Clone, Default)]
pub struct ChelaToolExecutor {
    allowed_tools: Option<BTreeSet<String>>,
}

impl ChelaToolExecutor {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Restrict this executor to a subset of the five tools.
    #[must_use]
    pub fn with_allowed_tools(mut self, allowed_tools: BTreeSet<String>) -> Self {
        self.allowed_tools = Some(allowed_tools);
        self
    }
}

impl ToolExecutor for ChelaToolExecutor {
    fn execute(&mut self, tool_name: &str, input: &str) -> Result<String, ToolError> {
        if let Some(allowed) = &self.allowed_tools {
            if !allowed.contains(tool_name) {
                return Err(ToolError::new(format!(
                    "tool `{tool_name}` is not enabled"
                )));
            }
        }
        let value = serde_json::from_str(input)
            .map_err(|error| ToolError::new(format!("invalid tool input JSON: {error}")))?;
        execute_tool(tool_name, &value).map_err(ToolError::new)
    }
}

#[must_use]
pub fn tool_specs_for_allowed_tools(allowed_tools: Option<&BTreeSet<String>>) -> Vec<ToolSpec> {
    chela_tool_specs()
        .into_iter()
        .filter(|spec| allowed_tools.is_none_or(|allowed| allowed.contains(spec.name)))
        .collect()
}

/// Bridges chela-providers' Anthropic client to the kernel's [`ApiClient`] trait.
///
/// Derived from claw-code's `AnthropicRuntimeClient` (its sub-agent driver), the
/// only place upstream wires the streaming client into the conversation loop.
pub struct AnthropicRuntimeClient {
    runtime: tokio::runtime::Runtime,
    client: AnthropicClient,
    model: String,
    loop_config: LoopConfig,
    allowed_tools: BTreeSet<String>,
}

impl AnthropicRuntimeClient {
    /// # Errors
    /// Returns a message if credentials cannot be resolved or the tokio runtime
    /// cannot be built.
    pub fn new(
        model: impl Into<String>,
        loop_config: LoopConfig,
        allowed_tools: BTreeSet<String>,
    ) -> Result<Self, String> {
        let auth = AnthropicClient::from_env()
            .map_err(|error| error.to_string())?
            .auth_source()
            .clone();
        Self::with_auth(auth, model, loop_config, allowed_tools)
    }

    /// Build from an already-resolved credential.
    ///
    /// The caller resolves auth so it can distinguish an auth failure from every other
    /// startup failure — that distinction is exit 3 versus exit 10, and it is lost if
    /// resolution happens in here.
    ///
    /// # Errors
    /// Returns a message if the tokio runtime cannot be built.
    pub fn with_auth(
        auth: AuthSource,
        model: impl Into<String>,
        loop_config: LoopConfig,
        allowed_tools: BTreeSet<String>,
    ) -> Result<Self, String> {
        let client = AnthropicClient::from_auth(auth).with_base_url(read_base_url());
        Ok(Self {
            runtime: tokio::runtime::Runtime::new().map_err(|error| error.to_string())?,
            client,
            model: model.into(),
            loop_config,
            allowed_tools,
        })
    }
}

impl ApiClient for AnthropicRuntimeClient {
    fn stream(&mut self, request: ApiRequest) -> Result<Vec<AssistantEvent>, RuntimeError> {
        let tools = tool_specs_for_allowed_tools(Some(&self.allowed_tools))
            .into_iter()
            .map(|spec| ToolDefinition {
                name: spec.name.to_string(),
                description: Some(spec.description.to_string()),
                input_schema: spec.input_schema,
            })
            .collect::<Vec<_>>();
        let message_request = MessageRequest {
            model: self.model.clone(),
            max_tokens: self.loop_config.max_output_tokens,
            messages: convert_messages(&request.messages),
            system: (!request.system_prompt.is_empty()).then(|| request.system_prompt.join("\n\n")),
            tools: (!tools.is_empty()).then_some(tools),
            tool_choice: (!self.allowed_tools.is_empty()).then_some(ToolChoice::Auto),
            stream: true,
        };

        self.runtime.block_on(async {
            let mut stream = self
                .client
                .stream_message(&message_request)
                .await
                .map_err(|error| RuntimeError::new(error.to_string()))?;
            let mut events = Vec::new();
            let mut pending_tool: Option<(String, String, String)> = None;
            let mut saw_stop = false;

            while let Some(event) = stream
                .next_event()
                .await
                .map_err(|error| RuntimeError::new(error.to_string()))?
            {
                match event {
                    ApiStreamEvent::MessageStart(start) => {
                        for block in start.message.content {
                            push_output_block(block, &mut events, &mut pending_tool, true);
                        }
                    }
                    ApiStreamEvent::ContentBlockStart(start) => {
                        push_output_block(
                            start.content_block,
                            &mut events,
                            &mut pending_tool,
                            true,
                        );
                    }
                    ApiStreamEvent::ContentBlockDelta(delta) => match delta.delta {
                        ContentBlockDelta::TextDelta { text } => {
                            if !text.is_empty() {
                                events.push(AssistantEvent::TextDelta(text));
                            }
                        }
                        ContentBlockDelta::InputJsonDelta { partial_json } => {
                            if let Some((_, _, input)) = &mut pending_tool {
                                input.push_str(&partial_json);
                            }
                        }
                    },
                    ApiStreamEvent::ContentBlockStop(_) => {
                        if let Some((id, name, input)) = pending_tool.take() {
                            events.push(AssistantEvent::ToolUse { id, name, input });
                        }
                    }
                    ApiStreamEvent::MessageDelta(delta) => {
                        events.push(AssistantEvent::Usage(TokenUsage {
                            input_tokens: delta.usage.input_tokens,
                            output_tokens: delta.usage.output_tokens,
                            cache_creation_input_tokens: 0,
                            cache_read_input_tokens: 0,
                        }));
                    }
                    ApiStreamEvent::MessageStop(_) => {
                        saw_stop = true;
                        events.push(AssistantEvent::MessageStop);
                    }
                }
            }

            if !saw_stop
                && events.iter().any(|event| {
                    matches!(event, AssistantEvent::TextDelta(text) if !text.is_empty())
                        || matches!(event, AssistantEvent::ToolUse { .. })
                })
            {
                events.push(AssistantEvent::MessageStop);
            }

            if events
                .iter()
                .any(|event| matches!(event, AssistantEvent::MessageStop))
            {
                return Ok(events);
            }

            let response = self
                .client
                .send_message(&MessageRequest {
                    stream: false,
                    ..message_request.clone()
                })
                .await
                .map_err(|error| RuntimeError::new(error.to_string()))?;
            Ok(response_to_events(response))
        })
    }
}

fn convert_messages(messages: &[ConversationMessage]) -> Vec<InputMessage> {
    messages
        .iter()
        .filter_map(|message| {
            let role = match message.role {
                MessageRole::System | MessageRole::User | MessageRole::Tool => "user",
                MessageRole::Assistant => "assistant",
            };
            let content = message
                .blocks
                .iter()
                .map(|block| match block {
                    ContentBlock::Text { text } => InputContentBlock::Text { text: text.clone() },
                    ContentBlock::ToolUse { id, name, input } => InputContentBlock::ToolUse {
                        id: id.clone(),
                        name: name.clone(),
                        input: serde_json::from_str(input)
                            .unwrap_or_else(|_| serde_json::json!({ "raw": input })),
                    },
                    ContentBlock::ToolResult {
                        tool_use_id,
                        output,
                        is_error,
                        ..
                    } => InputContentBlock::ToolResult {
                        tool_use_id: tool_use_id.clone(),
                        content: vec![chela_providers::ToolResultContentBlock::Text {
                            text: output.clone(),
                        }],
                        is_error: *is_error,
                    },
                })
                .collect::<Vec<_>>();
            (!content.is_empty()).then(|| InputMessage {
                role: role.to_string(),
                content,
            })
        })
        .collect()
}

fn push_output_block(
    block: OutputContentBlock,
    events: &mut Vec<AssistantEvent>,
    pending_tool: &mut Option<(String, String, String)>,
    streaming_tool_input: bool,
) {
    match block {
        OutputContentBlock::Text { text } => {
            if !text.is_empty() {
                events.push(AssistantEvent::TextDelta(text));
            }
        }
        OutputContentBlock::ToolUse { id, name, input } => {
            let initial_input = if streaming_tool_input
                && input.is_object()
                && input.as_object().is_some_and(serde_json::Map::is_empty)
            {
                String::new()
            } else {
                input.to_string()
            };
            *pending_tool = Some((id, name, initial_input));
        }
    }
}

fn response_to_events(response: MessageResponse) -> Vec<AssistantEvent> {
    let mut events = Vec::new();
    let mut pending_tool = None;

    for block in response.content {
        push_output_block(block, &mut events, &mut pending_tool, false);
        if let Some((id, name, input)) = pending_tool.take() {
            events.push(AssistantEvent::ToolUse { id, name, input });
        }
    }

    events.push(AssistantEvent::Usage(TokenUsage {
        input_tokens: response.usage.input_tokens,
        output_tokens: response.usage.output_tokens,
        cache_creation_input_tokens: response.usage.cache_creation_input_tokens,
        cache_read_input_tokens: response.usage.cache_read_input_tokens,
    }));
    events.push(AssistantEvent::MessageStop);
    events
}

#[cfg(test)]
mod tests {
    use super::{
        chela_tool_specs, convert_messages, execute_tool, tool_specs_for_allowed_tools,
        ChelaToolExecutor, DONE_TOOL,
    };
    use chela_context::{ContentBlock, ConversationMessage};
    use chela_kernel::ToolExecutor;
    use serde_json::json;
    use std::collections::BTreeSet;

    #[test]
    fn exposes_exactly_the_five_v0_tools() {
        let names = chela_tool_specs()
            .iter()
            .map(|spec| spec.name)
            .collect::<Vec<_>>();

        assert_eq!(
            names,
            vec!["bash", "read_file", "edit_file", "grep_search", "done"]
        );
    }

    #[test]
    fn every_spec_has_an_object_schema_and_a_description() {
        for spec in chela_tool_specs() {
            assert!(!spec.description.is_empty(), "{} lacks a description", spec.name);
            assert_eq!(
                spec.input_schema.get("type").and_then(|kind| kind.as_str()),
                Some("object"),
                "{} schema must be an object",
                spec.name
            );
        }
    }

    #[test]
    fn rejects_dropped_and_unknown_tools() {
        for dropped in [
            "write_file",
            "glob_search",
            "WebFetch",
            "WebSearch",
            "TodoWrite",
            "Agent",
            "REPL",
            "PowerShell",
        ] {
            let error = execute_tool(dropped, &json!({}))
                .expect_err("dropped tools must not be dispatchable");
            assert!(error.contains("unsupported tool"), "{dropped}: {error}");
        }
    }

    #[test]
    fn done_tool_reports_completion() {
        let output = execute_tool(DONE_TOOL, &json!({ "summary": "fixed the parser" }))
            .expect("done should succeed");

        assert!(output.contains("\"done\": true"));
        assert!(output.contains("fixed the parser"));
    }

    #[test]
    fn malformed_input_is_an_error_not_a_panic() {
        let error = execute_tool("read_file", &json!({ "wrong_field": 1 }))
            .expect_err("missing path must be rejected");
        assert!(error.contains("path"), "{error}");
    }

    #[test]
    fn executor_honours_the_allow_list() {
        let mut executor =
            ChelaToolExecutor::new().with_allowed_tools(BTreeSet::from([DONE_TOOL.to_string()]));

        assert!(executor
            .execute(DONE_TOOL, r#"{"summary":"ok"}"#)
            .is_ok());
        let error = executor
            .execute("bash", r#"{"command":"echo hi"}"#)
            .expect_err("bash is not in the allow list");
        assert!(error.to_string().contains("not enabled"));
    }

    #[test]
    fn executor_rejects_invalid_json_input() {
        let mut executor = ChelaToolExecutor::new();
        let error = executor
            .execute(DONE_TOOL, "not json")
            .expect_err("invalid JSON must be rejected");
        assert!(error.to_string().contains("invalid tool input JSON"));
    }

    #[test]
    fn filters_specs_by_allow_list() {
        let allowed = BTreeSet::from(["read_file".to_string(), DONE_TOOL.to_string()]);
        let specs = tool_specs_for_allowed_tools(Some(&allowed));

        assert_eq!(specs.len(), 2);
        assert!(specs.iter().all(|spec| allowed.contains(spec.name)));
        assert_eq!(tool_specs_for_allowed_tools(None).len(), 5);
    }

    #[test]
    fn converts_tool_results_to_user_role_messages() {
        let messages = vec![
            ConversationMessage::user_text("hi"),
            ConversationMessage::assistant(vec![ContentBlock::ToolUse {
                id: "t1".to_string(),
                name: "read_file".to_string(),
                input: r#"{"path":"a.txt"}"#.to_string(),
            }]),
            ConversationMessage::tool_result("t1", "read_file", "contents", false),
        ];

        let converted = convert_messages(&messages);

        assert_eq!(converted.len(), 3);
        assert_eq!(converted[0].role, "user");
        assert_eq!(converted[1].role, "assistant");
        // The API has no `tool` role: results ride back as user content.
        assert_eq!(converted[2].role, "user");
    }
}

/// Serialises tests that mutate process-wide environment variables — the `bash`
/// hardening tests set credential vars to sentinels. Copied from claw-code
/// `runtime/lib.rs`.
#[cfg(test)]
pub(crate) fn test_env_lock() -> std::sync::MutexGuard<'static, ()> {
    static LOCK: std::sync::OnceLock<std::sync::Mutex<()>> = std::sync::OnceLock::new();
    LOCK.get_or_init(|| std::sync::Mutex::new(()))
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}
