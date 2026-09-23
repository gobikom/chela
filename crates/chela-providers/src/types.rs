use chela_context::redactor::SecretRedactor;
use serde::{Deserialize, Serialize};
use serde_json::Value;

/// `system` is either one string or an array of text blocks. Blocks exist for the OAuth
/// subscription path: Anthropic accepts the Claude Code identity line only as its own leading
/// block — the same words at the head of a single long string still get `429` (measured
/// 2026-09-12, chela#247). Everything else in chela keeps sending the string form.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum SystemPrompt {
    Text(String),
    Blocks(Vec<SystemBlock>),
}

/// chela#560 (AC3): Anthropic prompt-cache breakpoint marker. Placed on the
/// last stable system block and the last message content block so the API
/// caches the prefix instead of re-billing it every iteration.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CacheControl {
    #[serde(rename = "type")]
    pub kind: String,
}

impl CacheControl {
    /// The only TTL Anthropic offers today.
    #[must_use]
    pub fn ephemeral() -> Self {
        Self {
            kind: "ephemeral".to_string(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SystemBlock {
    #[serde(rename = "type")]
    pub kind: String,
    pub text: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cache_control: Option<CacheControl>,
}

impl SystemBlock {
    #[must_use]
    pub fn text(text: impl Into<String>) -> Self {
        Self {
            kind: "text".to_string(),
            text: text.into(),
            cache_control: None,
        }
    }

    /// chela#560 (AC3): a text block carrying the cache breakpoint — the
    /// wire-side system prompt is one cached block.
    #[must_use]
    pub fn text_cached(text: impl Into<String>) -> Self {
        Self {
            cache_control: Some(CacheControl::ephemeral()),
            ..Self::text(text)
        }
    }
}

impl From<String> for SystemPrompt {
    fn from(text: String) -> Self {
        Self::Text(text)
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct MessageRequest {
    pub model: String,
    pub max_tokens: u32,
    pub messages: Vec<InputMessage>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub system: Option<SystemPrompt>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tools: Option<Vec<ToolDefinition>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tool_choice: Option<ToolChoice>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub stream: bool,
}

impl MessageRequest {
    #[must_use]
    pub fn with_streaming(mut self) -> Self {
        self.stream = true;
        self
    }

    pub fn redact_secrets(&mut self, redactor: &SecretRedactor) {
        if redactor.is_empty() {
            return;
        }
        match &mut self.system {
            Some(SystemPrompt::Text(text)) => *text = redactor.redact(text),
            Some(SystemPrompt::Blocks(blocks)) => {
                for block in blocks {
                    block.text = redactor.redact(&block.text);
                }
            }
            None => {}
        }
        for msg in &mut self.messages {
            for block in &mut msg.content {
                match block {
                    InputContentBlock::Text { text, .. } => *text = redactor.redact(text),
                    InputContentBlock::ToolResult { content, .. } => {
                        for result_block in content {
                            match result_block {
                                ToolResultContentBlock::Text { text } => {
                                    *text = redactor.redact(text);
                                }
                                ToolResultContentBlock::Json { value } => {
                                    redactor.redact_value(
                                        value,
                                        &["content", "text", "output", "result"],
                                    );
                                }
                            }
                        }
                    }
                    InputContentBlock::ToolUse { .. } => {}
                }
            }
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct InputMessage {
    pub role: String,
    pub content: Vec<InputContentBlock>,
}

impl InputMessage {
    #[must_use]
    pub fn user_text(text: impl Into<String>) -> Self {
        Self {
            role: "user".to_string(),
            content: vec![InputContentBlock::Text {
                text: text.into(),
                cache_control: None,
            }],
        }
    }

    #[must_use]
    pub fn user_tool_result(
        tool_use_id: impl Into<String>,
        content: impl Into<String>,
        is_error: bool,
    ) -> Self {
        Self {
            role: "user".to_string(),
            content: vec![InputContentBlock::ToolResult {
                tool_use_id: tool_use_id.into(),
                content: vec![ToolResultContentBlock::Text {
                    text: content.into(),
                }],
                is_error,
                cache_control: None,
            }],
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum InputContentBlock {
    Text {
        text: String,
        #[serde(skip_serializing_if = "Option::is_none")]
        cache_control: Option<CacheControl>,
    },
    ToolUse {
        id: String,
        name: String,
        input: Value,
    },
    ToolResult {
        tool_use_id: String,
        content: Vec<ToolResultContentBlock>,
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        is_error: bool,
        #[serde(skip_serializing_if = "Option::is_none")]
        cache_control: Option<CacheControl>,
    },
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum ToolResultContentBlock {
    Text { text: String },
    Json { value: Value },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ToolDefinition {
    pub name: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    pub input_schema: Value,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum ToolChoice {
    Auto,
    Any,
    Tool { name: String },
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct MessageResponse {
    pub id: String,
    #[serde(rename = "type")]
    pub kind: String,
    pub role: String,
    pub content: Vec<OutputContentBlock>,
    pub model: String,
    #[serde(default)]
    pub stop_reason: Option<String>,
    #[serde(default)]
    pub stop_sequence: Option<String>,
    pub usage: Usage,
    #[serde(default)]
    pub request_id: Option<String>,
}

impl MessageResponse {
    #[must_use]
    pub fn total_tokens(&self) -> u32 {
        self.usage.total_tokens()
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum OutputContentBlock {
    Text {
        text: String,
    },
    ToolUse {
        id: String,
        name: String,
        input: Value,
    },
    // Extended thinking (chela#475): parsed so neighbouring blocks survive; consumers drop it.
    Thinking {
        thinking: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        signature: Option<String>,
    },
    RedactedThinking {
        data: String,
    },
    // Any block type chela does not know (server_tool_use, mcp_tool_use, whatever ships
    // next). #475's real bug was structural: an unrecognised `type` failed the whole turn.
    #[serde(other)]
    Unknown,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Usage {
    pub input_tokens: u32,
    #[serde(default)]
    pub cache_creation_input_tokens: u32,
    #[serde(default)]
    pub cache_read_input_tokens: u32,
    pub output_tokens: u32,
}

impl Usage {
    #[must_use]
    pub const fn total_tokens(&self) -> u32 {
        self.input_tokens.saturating_add(self.output_tokens)
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct MessageStartEvent {
    pub message: MessageResponse,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct MessageDeltaEvent {
    pub delta: MessageDelta,
    pub usage: Usage,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MessageDelta {
    #[serde(default)]
    pub stop_reason: Option<String>,
    #[serde(default)]
    pub stop_sequence: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ContentBlockStartEvent {
    pub index: u32,
    pub content_block: OutputContentBlock,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ContentBlockDeltaEvent {
    pub index: u32,
    pub delta: ContentBlockDelta,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum ContentBlockDelta {
    TextDelta {
        text: String,
    },
    InputJsonDelta {
        partial_json: String,
    },
    ThinkingDelta {
        thinking: String,
    },
    SignatureDelta {
        signature: String,
    },
    #[serde(other)]
    Unknown,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ContentBlockStopEvent {
    pub index: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MessageStopEvent {}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum StreamEvent {
    MessageStart(MessageStartEvent),
    MessageDelta(MessageDeltaEvent),
    ContentBlockStart(ContentBlockStartEvent),
    ContentBlockDelta(ContentBlockDeltaEvent),
    ContentBlockStop(ContentBlockStopEvent),
    MessageStop(MessageStopEvent),
    Error(StreamErrorEvent),
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct StreamErrorEvent {
    pub error: StreamErrorDetail,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct StreamErrorDetail {
    #[serde(rename = "type")]
    pub error_type: String,
    pub message: String,
}

#[cfg(test)]
mod tests {
    use super::*;
    use super::{ContentBlockDelta, OutputContentBlock, StreamEvent, Usage};

    /// chela#475 regression, kept here rather than in sse.rs because sse.rs is a
    /// byte-identical vendor COPY (vendor/MANIFEST.md) and the failing step was the JSON
    /// payload, not the frame framing. These are the documented wire shapes for extended
    /// thinking; before the variants existed the first one failed with `unknown variant
    /// thinking` and took the whole turn down (merger's sonnet fallback hop, 2026-09-12).
    #[test]
    fn thinking_payloads_deserialize_instead_of_rejecting_the_turn() {
        let start: StreamEvent = serde_json::from_str(
            r#"{"type":"content_block_start","index":0,"content_block":{"type":"thinking","thinking":""}}"#,
        )
        .expect("thinking block start parses");
        assert!(matches!(
            start,
            StreamEvent::ContentBlockStart(ref e)
                if e.index == 0
                    && e.content_block
                        == OutputContentBlock::Thinking { thinking: String::new(), signature: None }
        ));

        let delta: StreamEvent = serde_json::from_str(
            r#"{"type":"content_block_delta","index":0,"delta":{"type":"thinking_delta","thinking":"Let me check"}}"#,
        )
        .expect("thinking delta parses");
        assert!(matches!(
            delta,
            StreamEvent::ContentBlockDelta(ref e)
                if e.delta == ContentBlockDelta::ThinkingDelta { thinking: "Let me check".to_string() }
        ));

        let signature: StreamEvent = serde_json::from_str(
            r#"{"type":"content_block_delta","index":0,"delta":{"type":"signature_delta","signature":"EqQBCgIYAhIM"}}"#,
        )
        .expect("signature delta parses");
        assert!(matches!(
            signature,
            StreamEvent::ContentBlockDelta(ref e)
                if e.delta == ContentBlockDelta::SignatureDelta { signature: "EqQBCgIYAhIM".to_string() }
        ));

        let redacted: StreamEvent = serde_json::from_str(
            r#"{"type":"content_block_start","index":1,"content_block":{"type":"redacted_thinking","data":"EmwKAhgBEgy3"}}"#,
        )
        .expect("redacted thinking parses");
        assert!(matches!(
            redacted,
            StreamEvent::ContentBlockStart(ref e)
                if e.content_block == OutputContentBlock::RedactedThinking { data: "EmwKAhgBEgy3".to_string() }
        ));

        // A full non-streaming message with a thinking block ahead of the text — the exact
        // shape merger's event log recorded — must parse too.
        let message: super::MessageResponse = serde_json::from_str(
            r#"{"id":"msg_1","type":"message","role":"assistant","model":"claude-sonnet-5",
                "content":[{"type":"thinking","thinking":"hidden","signature":"sig"},{"type":"text","text":"ok"}],
                "stop_reason":"end_turn","usage":{"input_tokens":1,"output_tokens":1}}"#,
        )
        .expect("message with a thinking block parses");
        assert_eq!(message.content.len(), 2);
    }

    #[test]
    fn total_tokens_saturates_instead_of_overflowing() {
        let usage = Usage {
            input_tokens: u32::MAX,
            cache_creation_input_tokens: 0,
            cache_read_input_tokens: 0,
            output_tokens: 1,
        };
        assert_eq!(usage.total_tokens(), u32::MAX);
    }

    #[test]
    fn total_tokens_normal_case() {
        let usage = Usage {
            input_tokens: 100,
            cache_creation_input_tokens: 0,
            cache_read_input_tokens: 0,
            output_tokens: 50,
        };
        assert_eq!(usage.total_tokens(), 150);
    }

    fn test_redactor(pairs: &[(&str, &str)]) -> SecretRedactor {
        let map: std::collections::HashMap<String, String> = pairs
            .iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect();
        SecretRedactor::new(&map)
    }

    #[test]
    fn system_prompt_text_scalar_redacted() {
        let r = test_redactor(&[("TOK", "s3cret_val")]);
        let mut req = MessageRequest {
            model: "claude-3".into(),
            max_tokens: 100,
            messages: vec![],
            system: Some(SystemPrompt::Text("has s3cret_val inside".into())),
            tools: None,
            tool_choice: None,
            stream: false,
        };
        req.redact_secrets(&r);
        match &req.system {
            Some(SystemPrompt::Text(t)) => assert!(t.contains("[REDACTED:TOK]"), "{t}"),
            other => panic!("expected Text, got {other:?}"),
        }
    }

    #[test]
    fn system_prompt_blocks_redacted() {
        let r = test_redactor(&[("KEY", "abc123")]);
        let mut req = MessageRequest {
            model: "claude-3".into(),
            max_tokens: 100,
            messages: vec![],
            system: Some(SystemPrompt::Blocks(vec![SystemBlock::text(
                "token is abc123",
            )])),
            tools: None,
            tool_choice: None,
            stream: false,
        };
        req.redact_secrets(&r);
        match &req.system {
            Some(SystemPrompt::Blocks(blocks)) => {
                assert!(
                    blocks[0].text.contains("[REDACTED:KEY]"),
                    "{}",
                    blocks[0].text
                )
            }
            other => panic!("expected Blocks, got {other:?}"),
        }
    }

    #[test]
    fn tool_result_content_redacted() {
        let r = test_redactor(&[("PW", "hunter2")]);
        let mut req = MessageRequest {
            model: "claude-3".into(),
            max_tokens: 100,
            messages: vec![InputMessage {
                role: "user".into(),
                content: vec![InputContentBlock::ToolResult {
                    tool_use_id: "t1".into(),
                    content: vec![ToolResultContentBlock::Text {
                        text: "password is hunter2".into(),
                    }],
                    is_error: false,
                    cache_control: None,
                }],
            }],
            system: None,
            tools: None,
            tool_choice: None,
            stream: false,
        };
        req.redact_secrets(&r);
        let InputContentBlock::ToolResult { content, .. } = &req.messages[0].content[0] else {
            panic!("expected ToolResult");
        };
        let ToolResultContentBlock::Text { text } = &content[0] else {
            panic!("expected Text");
        };
        assert!(text.contains("[REDACTED:PW]"), "{text}");
    }

    #[test]
    fn tool_use_input_not_redacted() {
        let r = test_redactor(&[("SEC", "secret_value")]);
        let mut req = MessageRequest {
            model: "claude-3".into(),
            max_tokens: 100,
            messages: vec![InputMessage {
                role: "assistant".into(),
                content: vec![InputContentBlock::ToolUse {
                    id: "t1".into(),
                    name: "bash".into(),
                    input: serde_json::json!({"command": "echo secret_value"}),
                }],
            }],
            system: None,
            tools: None,
            tool_choice: None,
            stream: false,
        };
        req.redact_secrets(&r);
        let InputContentBlock::ToolUse { input, .. } = &req.messages[0].content[0] else {
            panic!("expected ToolUse");
        };
        assert!(input["command"].as_str().unwrap().contains("secret_value"));
    }

    #[test]
    fn error_event_deserializes_instead_of_crashing_the_turn() {
        let event: StreamEvent = serde_json::from_str(
            r#"{"type":"error","error":{"type":"overloaded_error","message":"Overloaded"}}"#,
        )
        .expect("error event parses");
        assert!(matches!(
            event,
            StreamEvent::Error(StreamErrorEvent {
                error: StreamErrorDetail { ref error_type, ref message }
            }) if error_type == "overloaded_error" && message == "Overloaded"
        ));
    }

    #[test]
    fn error_event_with_rate_limit() {
        let event: StreamEvent = serde_json::from_str(
            r#"{"type":"error","error":{"type":"rate_limit_error","message":"Rate limited"}}"#,
        )
        .expect("rate limit error event parses");
        if let StreamEvent::Error(e) = event {
            assert_eq!(e.error.error_type, "rate_limit_error");
            assert_eq!(e.error.message, "Rate limited");
        } else {
            panic!("expected Error variant");
        }
    }
    // ---- chela#560 (AC3): cache_control serialization ----

    #[test]
    fn system_block_cache_control_serializes() {
        let block = SystemBlock::text_cached("stable");
        let json = serde_json::to_value(&block).unwrap();
        assert_eq!(json["cache_control"]["type"], "ephemeral");
    }

    #[test]
    fn system_block_no_cache_control_omits_field() {
        let block = SystemBlock::text("dynamic");
        let json = serde_json::to_value(&block).unwrap();
        assert!(!json.as_object().unwrap().contains_key("cache_control"));
    }

    #[test]
    fn input_content_block_cache_control_serializes() {
        let block = InputContentBlock::Text {
            text: "user msg".to_string(),
            cache_control: Some(CacheControl::ephemeral()),
        };
        let json = serde_json::to_value(&block).unwrap();
        assert_eq!(json["cache_control"]["type"], "ephemeral");
    }

    #[test]
    fn tool_result_cache_control_serializes() {
        let block = InputContentBlock::ToolResult {
            tool_use_id: "t1".to_string(),
            content: vec![ToolResultContentBlock::Text {
                text: "ok".to_string(),
            }],
            is_error: false,
            cache_control: Some(CacheControl::ephemeral()),
        };
        let json = serde_json::to_value(&block).unwrap();
        assert_eq!(json["cache_control"]["type"], "ephemeral");
    }

    #[test]
    fn text_block_without_cache_control_omits_field() {
        let msg = InputMessage::user_text("plain");
        let json = serde_json::to_value(&msg.content[0]).unwrap();
        assert!(!json.as_object().unwrap().contains_key("cache_control"));
    }
}
