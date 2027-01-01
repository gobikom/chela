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
                                // chela#10 decision B: image bytes are never redacted.
                                ToolResultContentBlock::Image { .. } => {}
                            }
                        }
                    }
                    InputContentBlock::ToolUse { .. } | InputContentBlock::Image { .. } => {}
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
    /// A picture attached to a user message, not nested in a tool result.
    Image {
        source: ImageSource,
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
    Text {
        text: String,
    },
    Json {
        value: Value,
    },
    /// chela#10: Anthropic's tool-result image, sent only to a vision model.
    Image {
        source: ImageSource,
    },
}

/// chela#10: Anthropic `{"type":"base64","media_type":…,"data":…}`. `Debug` omits the bytes.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ImageSource {
    #[serde(rename = "type")]
    pub kind: String,
    pub media_type: String,
    pub data: String,
}

impl ImageSource {
    fn from_image(image: &chela_context::session::ToolImage) -> Self {
        Self {
            kind: "base64".to_string(),
            media_type: image.media_type().mime().to_string(),
            data: image.base64().to_string(),
        }
    }
}

impl std::fmt::Debug for ImageSource {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "ImageSource({}, {} base64 chars)",
            self.media_type,
            self.data.len()
        )
    }
}

/// chela#10: whether `wire_model` of `kind` takes image input. An allowlist of exact model
/// ids (a dated snapshot `-YYYY-MM-DD` of one counts as it): no prefix match, so a text-only
/// sibling such as `o3-mini` or `gpt-4o-audio-preview` is never let through (review r616 I1).
/// Claude is the one family rule, with the text-only generations excluded. The listed
/// GPT-6 Codex IDs are exact, without snapshot or context-window suffixes. A model not
/// named here gets a text note in place of each image, never the bytes.
#[must_use]
pub fn supports_vision(kind: crate::ProviderKind, wire_model: &str) -> bool {
    use crate::ProviderKind as K;
    const OPENAI: [&str; 9] = [
        "gpt-4o",
        "gpt-4o-mini",
        "gpt-4.1",
        "gpt-4.1-mini",
        "gpt-4.1-nano",
        "gpt-5",
        "gpt-5-mini",
        "gpt-5-nano",
        "o3",
    ];
    const OPENAI_MORE: [&str; 4] = ["o3-pro", "o4-mini", "gpt-5.4-mini", "gpt-5.4-nano"];
    let model = wire_model.strip_suffix("[1m]").unwrap_or(wire_model);
    let listed = |ids: &[&str]| ids.iter().any(|id| is_snapshot_of(model, id));
    match kind {
        K::Anthropic => {
            model.starts_with("claude-")
                && !["claude-1", "claude-2", "claude-instant"]
                    .iter()
                    .any(|old| model.starts_with(old))
        }
        K::OpenAI => {
            listed(&OPENAI)
                || listed(&OPENAI_MORE)
                || is_gpt5_point(model)
                || model.match_indices('-').nth(1).is_some_and(|(i, _)| {
                    let id = &model[..i];
                    is_gpt5_point(id) && is_snapshot_of(model, id)
                })
        }
        K::ChatGptCodex => {
            matches!(wire_model, "gpt-6.2-sol" | "gpt-6.1-terra")
                || listed(&["gpt-5", "gpt-5-codex"])
                || is_gpt5_point(model)
        }
        K::GLM | K::Grok | K::DeepSeek | K::OpenCode => false,
    }
}

/// `model` is `id` itself or its dated snapshot `id-YYYY-MM-DD`.
fn is_snapshot_of(model: &str, id: &str) -> bool {
    model.strip_prefix(id).is_some_and(|rest| {
        rest.is_empty()
            || (rest.len() == 11
                && rest.bytes().enumerate().all(|(i, b)| {
                    if matches!(i, 0 | 5 | 8) {
                        b == b'-'
                    } else {
                        b.is_ascii_digit()
                    }
                }))
    })
}

/// A GPT-5 point release, `gpt-5.N` (digits only), as the Codex route serves them.
fn is_gpt5_point(model: &str) -> bool {
    model
        .strip_prefix("gpt-5.")
        .is_some_and(|n| !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit()))
}

/// chela#10: a request carries at most this many images, newest first...
pub const MAX_REQUEST_IMAGES: usize = 20;
/// ...and at most this many decoded image bytes, so history images cannot push a request
/// past the providers' body limits (Anthropic: 32 MB).
pub const MAX_REQUEST_IMAGE_BYTES: usize = 15 * 1024 * 1024;
/// Stands for an image a model without image input would have been sent.
pub const IMAGE_NOT_SUPPORTED: &str = "[image not shown: this model does not take images]";

pub fn image_estimate(
    kind: crate::ProviderKind,
    wire_model: &str,
) -> chela_context::compaction::ImageEstimate {
    use crate::ProviderKind as K;
    use chela_context::compaction::{ImageEstimate, CHARS_PER_TOKEN, DEFAULT_IMAGE_ESTIMATE};
    if !supports_vision(kind, wire_model) {
        return ImageEstimate {
            tokens: IMAGE_NOT_SUPPORTED.len().div_ceil(CHARS_PER_TOKEN),
            limit: usize::MAX,
        };
    }
    let model = wire_model.strip_suffix("[1m]").unwrap_or(wire_model);
    if matches!(kind, K::OpenAI | K::ChatGptCodex) && model == "gpt-5.5" {
        // Conservative ceiling at original detail; neither OpenAI wire format sets detail.
        ImageEstimate {
            tokens: 12_000,
            ..DEFAULT_IMAGE_ESTIMATE
        }
    } else {
        DEFAULT_IMAGE_ESTIMATE
    }
}
/// Stands for an older image left out to keep the request within its image budget.
pub const IMAGE_NOT_RESENT: &str = "[image not resent: over this request's image budget]";

/// chela#10: which images of `messages` go on the wire. Serializers walk the image blocks
/// in order and call [`Self::next`] once per block.
pub struct ImagePlan {
    send: Vec<bool>,
    cursor: usize,
    vision: bool,
}

impl ImagePlan {
    #[must_use]
    pub fn new(messages: &[chela_context::ConversationMessage], vision: bool) -> Self {
        let images: Vec<usize> = messages
            .iter()
            .flat_map(|m| &m.blocks)
            .filter_map(|b| match b {
                chela_context::ContentBlock::Image(image) => Some(image.decoded_len()),
                _ => None,
            })
            .collect();
        let mut send = vec![false; images.len()];
        let (mut count, mut bytes) = (0, 0usize);
        for (slot, len) in send.iter_mut().zip(&images).rev() {
            if !vision || count == MAX_REQUEST_IMAGES {
                break;
            }
            if bytes.saturating_add(*len) <= MAX_REQUEST_IMAGE_BYTES {
                *slot = true;
                count += 1;
                bytes += len;
            }
        }
        Self {
            send,
            cursor: 0,
            vision,
        }
    }

    /// The next image block: `Ok` to send it, `Err(note)` for the text that replaces it.
    pub fn next<'a>(
        &mut self,
        image: &'a chela_context::session::ToolImage,
    ) -> Result<&'a chela_context::session::ToolImage, &'static str> {
        let send = self.send.get(self.cursor).copied().unwrap_or(false);
        self.cursor += 1;
        match (send, self.vision) {
            (true, _) => Ok(image),
            (false, false) => Err(IMAGE_NOT_SUPPORTED),
            (false, true) => Err(IMAGE_NOT_RESENT),
        }
    }

    /// Anthropic: a user picture (or its note) is a top-level user content block.
    pub fn push_anthropic_user(
        &mut self,
        content: &mut Vec<InputContentBlock>,
        image: &chela_context::session::ToolImage,
    ) {
        content.push(match self.next(image) {
            Ok(image) => InputContentBlock::Image {
                source: ImageSource::from_image(image),
                cache_control: None,
            },
            Err(note) => InputContentBlock::Text {
                text: note.to_string(),
                cache_control: None,
            },
        });
    }

    /// Anthropic: the image (or its note) joins the last tool result of `content`.
    pub fn push_anthropic(
        &mut self,
        content: &mut [InputContentBlock],
        image: &chela_context::session::ToolImage,
    ) {
        let block = match self.next(image) {
            Ok(image) => ToolResultContentBlock::Image {
                source: ImageSource::from_image(image),
            },
            Err(note) => ToolResultContentBlock::Text {
                text: note.to_string(),
            },
        };
        if let Some(InputContentBlock::ToolResult { content, .. }) = content.last_mut() {
            content.push(block);
        }
    }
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

#[cfg(test)]
mod image_tests {
    use super::*;
    use crate::ProviderKind as K;
    use chela_context::session::{ImageMediaType, ToolImage};
    use chela_context::{ContentBlock, ConversationMessage};

    const PNG: &str = "iVBORw0KGgoAAAANSUhEUg==";

    fn png() -> ToolImage {
        ToolImage::new(ImageMediaType::Png, PNG.to_string(), 16).unwrap()
    }

    /// A user prompt, a call, and its result with `images` attached.
    fn history(images: Vec<ToolImage>) -> Vec<ConversationMessage> {
        let mut result = ConversationMessage::tool_result("t1", "mcp__s__shot", "shot", false);
        result.attach_tool_images(images);
        vec![
            ConversationMessage::user_text("look"),
            ConversationMessage::assistant(vec![ContentBlock::ToolUse {
                id: "t1".into(),
                name: "mcp__s__shot".into(),
                input: "{}".into(),
            }]),
            result,
        ]
    }

    #[test]
    fn vision_is_an_allowlist_by_provider_and_model() {
        for model in [
            "claude-opus-5-5",
            "claude-sonnet-4-5[1m]",
            "claude-3-5-sonnet-20241022",
        ] {
            assert!(supports_vision(K::Anthropic, model), "{model}");
        }
        for model in [
            "my-proxy-model",
            "claude-2.1",
            "claude-instant-1.2",
            "claude-1",
        ] {
            assert!(!supports_vision(K::Anthropic, model), "{model}");
        }
        for model in [
            "gpt-4o",
            "gpt-4o-2024-08-06",
            "gpt-4o-mini",
            "gpt-4.1",
            "gpt-4.1-mini",
            "gpt-4.1-nano-2025-04-14",
            "gpt-5",
            "gpt-5-mini",
            "gpt-5-nano",
            "gpt-5.2",
            "gpt-5.2-2025-12-11",
            "gpt-5.4-2026-03-05",
            "gpt-5.4-mini",
            "gpt-5.4-mini-2026-03-17",
            "gpt-5.4-nano",
            "gpt-5.4-nano-2026-03-17",
            "o3",
            "o3-2025-04-16",
            "o3-pro",
            "o4-mini",
        ] {
            assert!(supports_vision(K::OpenAI, model), "{model}");
        }
        // Review r616 I1: the text-only siblings of every listed id, and look-alikes.
        for model in [
            "o3-mini",
            "o3-mini-high",
            "o3-mini-2025-01-31",
            "o1",
            "o1-mini",
            "o1-preview",
            "o4",
            "o4-mini-high",
            "gpt-4o-audio-preview",
            "gpt-4o-search-preview",
            "gpt-4o-realtime-preview",
            "gpt-4o-mini-tts",
            "gpt-4o-transcribe",
            "gpt-4",
            "gpt-4-turbo",
            "gpt-3.5-turbo",
            "gpt-4.1x",
            "gpt-5-chat-latest",
            "gpt-5.",
            "gpt-5.x",
            "gpt-5.4-mini-x",
            "gpt-5.4mini",
            "gpt-5.3-codex-spark",
            "gpt-5.4-2026-03-0x",
            "gpt-5-2025-08-0",
            "gpt-5x2025-08-07",
            "o3-2025-04-1a",
        ] {
            assert!(!supports_vision(K::OpenAI, model), "{model}");
        }
        for model in ["gpt-5.4-mini", "gpt-5.4-nano", "gpt-5.4-2026-03-05"] {
            assert!(!supports_vision(K::ChatGptCodex, model), "{model}");
        }
        assert!(supports_vision(K::ChatGptCodex, "gpt-5.5"));
        assert!(supports_vision(K::ChatGptCodex, "gpt-5-codex"));
        assert!(!supports_vision(K::ChatGptCodex, "gpt-5-codex-mini"));
        assert!(!supports_vision(K::ChatGptCodex, "o3-mini"));
        for id in ["gpt-6.2-sol", "gpt-6.1-terra"] {
            assert!(supports_vision(K::ChatGptCodex, id), "{id}");
            assert!(!supports_vision(K::OpenAI, id), "{id}");
            for suffix in ["-preview", "-2026-08-01", "[1m]"] {
                assert!(!supports_vision(K::ChatGptCodex, &format!("{id}{suffix}")));
            }
        }
        for id in ["gpt-6.2-terra", "gpt-6.1-sol", "gpt-6-astra"] {
            assert!(!supports_vision(K::ChatGptCodex, id), "{id}");
        }
        for kind in [K::GLM, K::Grok, K::DeepSeek, K::OpenCode] {
            assert!(!supports_vision(kind, "gpt-5"), "{kind:?}");
        }
    }

    #[test]
    fn the_plan_sends_the_newest_images_within_the_request_budget() {
        let big = |n: usize| {
            ToolImage::new(ImageMediaType::Png, "A".repeat(n.div_ceil(3) * 4), n).unwrap()
        };
        let five = ToolImage::MAX_BYTES;
        let messages = history(vec![big(five), big(five), big(five), big(five), png()]);
        let mut plan = ImagePlan::new(&messages, true);
        let sent: Vec<bool> = (0..5).map(|_| plan.next(&png()).is_ok()).collect();
        assert_eq!(sent, [false, false, true, true, true]);
        assert_eq!(plan.next(&png()), Err(IMAGE_NOT_RESENT), "past the end");
        let mut blind = ImagePlan::new(&messages, false);
        assert_eq!(blind.next(&png()), Err(IMAGE_NOT_SUPPORTED));

        // Review r616a L1: exactly the byte budget is still sent (`<=`, not `<`).
        let exact = history(vec![big(five), big(five), big(five)]);
        assert_eq!(3 * five, MAX_REQUEST_IMAGE_BYTES);
        let mut plan = ImagePlan::new(&exact, true);
        assert!((0..3).all(|_| plan.next(&png()).is_ok()));

        let many = history((0..MAX_REQUEST_IMAGES + 2).map(|_| png()).collect());
        let mut plan = ImagePlan::new(&many, true);
        assert_eq!(plan.next(&png()), Err(IMAGE_NOT_RESENT));
        assert_eq!(plan.next(&png()), Err(IMAGE_NOT_RESENT));
        assert!(plan.next(&png()).is_ok());
    }

    #[test]
    fn anthropic_gets_the_image_inside_its_tool_result_unredacted() {
        let mut content = vec![InputContentBlock::ToolResult {
            tool_use_id: "t1".into(),
            content: vec![ToolResultContentBlock::Text {
                text: format!("shot {PNG}"),
            }],
            is_error: false,
            cache_control: None,
        }];
        let messages = history(vec![png()]);
        ImagePlan::new(&messages, true).push_anthropic(&mut content, &png());
        let mut request = MessageRequest {
            model: "claude-opus-5-5".into(),
            max_tokens: 1,
            messages: vec![InputMessage {
                role: "user".into(),
                content,
            }],
            system: None,
            tools: None,
            tool_choice: None,
            stream: false,
        };
        let secrets = std::collections::HashMap::from([("k".to_string(), PNG.to_string())]);
        request.redact_secrets(&SecretRedactor::new(&secrets));
        let body = serde_json::to_value(&request).unwrap();
        let text = body["messages"][0]["content"][0]["content"][0]["text"]
            .as_str()
            .unwrap();
        assert!(!text.contains(PNG), "the redactor is live for text: {text}");
        assert_eq!(
            body["messages"][0]["content"][0]["content"][1],
            serde_json::json!({"type": "image", "source": {
                "type": "base64", "media_type": "image/png", "data": PNG}})
        );
        assert!(!format!("{request:?}").contains(PNG));

        let mut content = vec![InputContentBlock::ToolResult {
            tool_use_id: "t1".into(),
            content: Vec::new(),
            is_error: false,
            cache_control: None,
        }];
        ImagePlan::new(&messages, false).push_anthropic(&mut content, &png());
        let body = serde_json::to_string(&content).unwrap();
        assert!(
            body.contains(IMAGE_NOT_SUPPORTED) && !body.contains(PNG),
            "{body}"
        );
    }

    fn user_picture() -> ConversationMessage {
        let mut message = ConversationMessage::user_text("look here");
        message.blocks.push(ContentBlock::Image(png()));
        message
    }

    #[test]
    fn user_picture_serializes_inline_in_all_three_formats() {
        let messages = [user_picture()];
        let mut anthropic = InputMessage::user_text("look here");
        ImagePlan::new(&messages, true).push_anthropic_user(&mut anthropic.content, &png());
        assert_eq!(
            serde_json::to_value(anthropic).unwrap(),
            serde_json::json!({"role": "user", "content": [
                {"type": "text", "text": "look here"},
                {"type": "image", "source": {"type": "base64", "media_type": "image/png", "data": PNG}}
            ]})
        );

        let chat =
            crate::openai::messages_to_openai_with_images(None, &messages, None, false, true);
        assert_eq!(chat.len(), 1);
        assert_eq!(chat[0].role, "user");
        assert_eq!(
            chat[0].content,
            Some(serde_json::json!([
                {"type": "text", "text": "look here"},
                {"type": "image_url", "image_url": {"url": png().data_url()}}
            ]))
        );

        let responses = crate::responses_api::messages_to_responses_input_with_images(
            None, &messages, None, true,
        );
        assert_eq!(
            responses,
            [serde_json::json!({"role": "user", "content": [
                {"type": "input_text", "text": "look here"},
                {"type": "input_image", "image_url": png().data_url()}
            ]})]
        );
    }

    #[test]
    fn mixed_user_and_tool_pictures_share_the_budget_and_keep_their_notes() {
        let mut messages = history(vec![png(); MAX_REQUEST_IMAGES - 1]);
        messages[0] = user_picture();
        messages.push(user_picture());

        for (vision, note) in [(true, IMAGE_NOT_RESENT), (false, IMAGE_NOT_SUPPORTED)] {
            let mut plan = ImagePlan::new(&messages, vision);
            let mut old = InputMessage::user_text("look here");
            plan.push_anthropic_user(&mut old.content, &png());
            let mut tool = InputMessage::user_tool_result("t1", "shot", false);
            for _ in 0..MAX_REQUEST_IMAGES - 1 {
                plan.push_anthropic(&mut tool.content, &png());
            }
            let mut new = InputMessage::user_text("look here");
            plan.push_anthropic_user(&mut new.content, &png());
            let anthropic = serde_json::to_value([old, tool, new]).unwrap();
            assert_eq!(anthropic[0]["content"][1]["text"], note);
            let chat =
                crate::openai::messages_to_openai_with_images(None, &messages, None, false, vision);
            assert_eq!(
                chat[0].content,
                Some(Value::String(format!("look here\n{note}")))
            );
            let responses = crate::responses_api::messages_to_responses_input_with_images(
                None, &messages, None, vision,
            );
            assert_eq!(responses[0]["content"][1]["text"], note);
            assert_eq!(chat[2].tool_call_id.as_deref(), Some("t1"));
            assert_eq!(responses[2]["call_id"], "t1");

            if vision {
                assert_eq!(anthropic[1]["content"][0]["content"][1]["type"], "image");
                assert_eq!(anthropic[2]["content"][1]["type"], "image");
                assert_eq!(chat.len(), 5);
                assert_eq!(responses.len(), 5);
                let tool_chat = chat[3].content.as_ref().unwrap();
                assert_eq!(tool_chat[0]["text"], crate::openai::TOOL_IMAGES_LABEL);
                assert_eq!(tool_chat.as_array().unwrap().len(), MAX_REQUEST_IMAGES);
                assert_eq!(chat[4].content.as_ref().unwrap()[1]["type"], "image_url");
                assert_eq!(
                    responses[3]["content"][0]["text"],
                    crate::openai::TOOL_IMAGES_LABEL
                );
                assert_eq!(
                    responses[3]["content"].as_array().unwrap().len(),
                    MAX_REQUEST_IMAGES
                );
                assert_eq!(responses[4]["content"][1]["type"], "input_image");
            } else {
                assert_eq!(anthropic[1]["content"][0]["content"][1]["text"], note);
                assert_eq!(anthropic[2]["content"][1]["text"], note);
                assert_eq!(chat.len(), 4);
                assert_eq!(responses.len(), 4);
                let notes = format!("\n{note}").repeat(MAX_REQUEST_IMAGES - 1);
                let tool_note = format!("shot{notes}");
                assert_eq!(chat[2].content, Some(Value::String(tool_note.clone())));
                assert_eq!(responses[2]["output"], tool_note);
                assert_eq!(
                    chat[3].content,
                    Some(Value::String(format!("look here\n{note}")))
                );
                assert_eq!(responses[3]["content"][1]["text"], note);
                for body in [
                    anthropic.to_string(),
                    serde_json::to_string(&chat).unwrap(),
                    serde_json::to_string(&responses).unwrap(),
                ] {
                    assert!(!body.contains(PNG));
                }
            }
        }
    }

    #[test]
    fn openai_follows_the_tool_messages_with_one_user_message_of_images() {
        let mut messages = history(vec![png()]);
        messages.push(ConversationMessage::user_text("next"));
        let wire =
            crate::openai::messages_to_openai_with_images(None, &messages, None, false, true);
        let roles: Vec<&str> = wire.iter().map(|m| m.role.as_str()).collect();
        assert_eq!(roles, ["user", "assistant", "tool", "user", "user"]);
        let parts = wire[3].content.as_ref().unwrap();
        assert_eq!(
            parts[1]["image_url"]["url"],
            format!("data:image/png;base64,{PNG}")
        );

        let plain = crate::openai::messages_to_openai(None, &messages, None, false);
        let body = serde_json::to_string(&plain).unwrap();
        assert!(!body.contains(PNG), "{body}");
        assert_eq!(
            plain[2].content,
            Some(Value::String(format!("shot\n{IMAGE_NOT_SUPPORTED}")))
        );
    }

    #[test]
    fn responses_follows_the_outputs_with_one_user_message_of_images() {
        let messages = history(vec![png()]);
        let input = crate::responses_api::messages_to_responses_input_with_images(
            None, &messages, None, true,
        );
        assert_eq!(input.len(), 4);
        assert_eq!(input[2]["type"], "function_call_output");
        assert_eq!(input[3]["role"], "user");
        assert_eq!(input[3]["content"][1]["type"], "input_image");
        assert_eq!(
            input[3]["content"][1]["image_url"],
            format!("data:image/png;base64,{PNG}")
        );

        let plain = crate::responses_api::messages_to_responses_input(None, &messages, None);
        assert_eq!(plain.len(), 3);
        assert_eq!(plain[2]["output"], format!("shot\n{IMAGE_NOT_SUPPORTED}"));
    }
}
