use std::collections::BTreeMap;
use std::fmt::{Display, Formatter};
use std::fs;
use std::path::Path;

use crate::json::{JsonError, JsonValue};
use crate::usage::TokenUsage;

/// Sentinel for a message that has not been assigned a stable id yet.
///
/// Ids are allocated by [`Session::push`] and are stable for the life of the
/// session, so a future SQLite/FTS5 backing store can use them as rowids
/// without a migration (design-input requirement 3).
pub const UNASSIGNED_MESSAGE_ID: u64 = 0;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MessageRole {
    System,
    User,
    Assistant,
    Tool,
}

/// The exact injected note recording an unfinished turn in persisted history.
pub const INTERRUPTED_TURN_NOTE: &str =
    "[chela: The preceding turn was interrupted before it finished.]";

/// chela#1288 F2: who put a user-role message in the session. `Injected` = pushed by the
/// kernel mid-turn (notices, steers, plan notes, PostCompact output); it never ends a tool loop.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum MessageOrigin {
    #[default]
    Prompt,
    Injected,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ContentBlock {
    Text {
        text: String,
    },
    /// DeepSeek/OpenCode `reasoning_content` of one assistant turn. Never shown or searched;
    /// only echoed back to those providers, which reject a thinking tool loop without it.
    Reasoning {
        text: String,
    },
    ToolUse {
        id: String,
        name: String,
        input: String,
    },
    ToolResult {
        tool_use_id: String,
        tool_name: String,
        output: String,
        is_error: bool,
    },
    /// chela#10: an image a tool returned, after the `ToolResult` of the same message.
    /// Held in memory only: never persisted, searched or shown (the result's `output` text
    /// carries its placeholder), and sent only to a provider that takes images.
    Image(ToolImage),
}

/// chela#10: an image format a tool result may carry. Anything else never becomes an image.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ImageMediaType {
    Png,
    Jpeg,
    Gif,
    Webp,
}

impl ImageMediaType {
    /// The allowlisted MIME type, ASCII case-insensitive; `None` for any other.
    #[must_use]
    pub fn from_mime(mime: &str) -> Option<Self> {
        [Self::Png, Self::Jpeg, Self::Gif, Self::Webp]
            .into_iter()
            .find(|kind| kind.mime().eq_ignore_ascii_case(mime))
    }

    #[must_use]
    pub fn mime(self) -> &'static str {
        match self {
            Self::Png => "image/png",
            Self::Jpeg => "image/jpeg",
            Self::Gif => "image/gif",
            Self::Webp => "image/webp",
        }
    }

    #[must_use]
    pub fn short(self) -> &'static str {
        &self.mime()["image/".len()..]
    }
}

/// chela#10 (decision B): a validated tool image, at most [`ToolImage::MAX_BYTES`] decoded.
/// The bytes stay base64 and are never redacted (documented). `Debug` prints only the
/// placeholder, so a logged message never carries them.
#[derive(Clone, PartialEq, Eq)]
pub struct ToolImage {
    media_type: ImageMediaType,
    base64: String,
    decoded_len: usize,
}

impl ToolImage {
    /// The per-image cap on the decoded size: 5 MB.
    pub const MAX_BYTES: usize = 5 * 1024 * 1024;
    /// The longest base64 text a [`Self::MAX_BYTES`] image can need.
    pub const MAX_BASE64_LEN: usize = Self::MAX_BYTES.div_ceil(3) * 4;

    /// Minimal image structure shared by MCP and prompt uploads. `head` need
    /// only contain the first 16 decoded bytes; `len` is the full decoded size.
    #[must_use]
    pub fn header_fits(media_type: ImageMediaType, head: &[u8], len: usize) -> bool {
        match media_type {
            ImageMediaType::Png => {
                len >= 33 && head.starts_with(b"\x89PNG\r\n\x1a\n\0\0\0\x0dIHDR")
            }
            ImageMediaType::Jpeg => {
                len >= 4
                    && head.starts_with(b"\xff\xd8\xff")
                    && head.get(3).is_some_and(|m| (0xc0..0xff).contains(m))
            }
            ImageMediaType::Gif => {
                len >= 13 && (head.starts_with(b"GIF87a") || head.starts_with(b"GIF89a"))
            }
            ImageMediaType::Webp => {
                let riff = head
                    .get(4..8)
                    .map(|b| u32::from_le_bytes([b[0], b[1], b[2], b[3]]));
                len >= 20
                    && head.starts_with(b"RIFF")
                    && head.get(8..12) == Some(b"WEBP".as_slice())
                    && riff.and_then(|n| usize::try_from(n).ok()) == Some(len - 8)
            }
        }
    }

    /// Wrap base64 the caller has validated (`chela_rpc::mcp` does). `None` when the sizes
    /// break the cap or disagree with each other: a cheap guard, not a re-validation.
    #[must_use]
    pub fn new(media_type: ImageMediaType, base64: String, decoded_len: usize) -> Option<Self> {
        let fits = decoded_len <= Self::MAX_BYTES
            && base64.len() <= Self::MAX_BASE64_LEN
            && base64.len() == decoded_len.div_ceil(3) * 4;
        fits.then_some(Self {
            media_type,
            base64,
            decoded_len,
        })
    }

    #[must_use]
    pub fn media_type(&self) -> ImageMediaType {
        self.media_type
    }

    #[must_use]
    pub fn base64(&self) -> &str {
        &self.base64
    }

    #[must_use]
    pub fn decoded_len(&self) -> usize {
        self.decoded_len
    }

    /// `data:` URL for the OpenAI-style wire formats.
    #[must_use]
    pub fn data_url(&self) -> String {
        format!("data:{};base64,{}", self.media_type.mime(), self.base64)
    }

    /// The text that stands for this image everywhere outside a vision request.
    #[must_use]
    pub fn placeholder(&self) -> String {
        image_placeholder(self.media_type, self.decoded_len)
    }
}

/// `[image: png, N bytes]` — the one spelling of an image in text.
#[must_use]
pub fn image_placeholder(media_type: ImageMediaType, decoded_len: usize) -> String {
    format!("[image: {}, {decoded_len} bytes]", media_type.short())
}

impl std::fmt::Debug for ToolImage {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.placeholder())
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConversationMessage {
    /// Stable rowid, allocated by [`Session::push`]. Never reused within a
    /// session, never renumbered by compaction.
    pub id: u64,
    pub role: MessageRole,
    pub blocks: Vec<ContentBlock>,
    pub usage: Option<TokenUsage>,
    pub origin: MessageOrigin,
    /// chela#1388 P2: the mail rows this injected message was rendered from (provenance). Set
    /// only by [`ConversationMessage::injected_mail`]; the store acks and reconciles by it.
    pub mail_ids: Vec<i64>,
    /// chela#673: distinct names of the tools an `agent/` turn called through the bridge, on
    /// that turn's assistant message. Names only: inputs and results are never recorded here.
    /// Filled through [`ConversationMessage::push_bridge_tool`].
    pub bridge_tools: Vec<String>,
}

/// chela#673: most tool names kept for one turn.
const MAX_BRIDGE_TOOLS: usize = 32;

/// chela#673: the result stated for a restored bridge call. It claims neither success nor output.
pub const BRIDGE_CALL_NOT_RECORDED: &str =
    "[chela] An earlier model made this call through a separate bridge. Its input and result \
     were not recorded.";

/// Status of one acceptance criterion in a [`TaskState`].
///
/// An enum rather than a `bool` because "not yet checked" and "checked and
/// failed" are different facts the verify-before-done gate (chela#285 AC10)
/// must tell apart - folding `Pending` into `Failed` would block `Done` on
/// work never attempted, and folding it into `Passed` would end tasks whose
/// checks never ran.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AcStatus {
    Pending,
    Passed,
    Failed,
}

/// One acceptance criterion: an id the model references in `update_task_ac`,
/// a human-readable description, and its current status.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AcceptanceCriterion {
    pub id: String,
    pub description: String,
    pub status: AcStatus,
}

/// Which stage a task is in. Transition VALIDITY is enforced by the kernel
/// (see `chela-kernel`); this enum only carries the value, because
/// `chela-context` must not depend on the kernel.
///
/// `Copy` so policy checks and prompt rendering can read the phase without
/// cloning the whole state.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TaskPhase {
    Idle,
    Planning,
    Executing,
    Verifying,
    Done,
}

impl TaskPhase {
    /// The lowercase wire name used by the `task_phase` tool input and by the
    /// policy layer's `phase_tag`. One mapping, in the type's home, so the
    /// kernel's parser and the policy's tag reader cannot drift apart.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Idle => "idle",
            Self::Planning => "planning",
            Self::Executing => "executing",
            Self::Verifying => "verifying",
            Self::Done => "done",
        }
    }

    /// Parse the wire name. `None` (not an error) because the caller wraps it
    /// in a model-facing error message that names the accepted values.
    #[must_use]
    pub fn from_wire(name: &str) -> Option<Self> {
        match name {
            "idle" => Some(Self::Idle),
            "planning" => Some(Self::Planning),
            "executing" => Some(Self::Executing),
            "verifying" => Some(Self::Verifying),
            "done" => Some(Self::Done),
            _ => None,
        }
    }
}

/// Structured task state: goal, plan steps, acceptance criteria, phase
/// (chela#285). Carried on `Session` - not as a message - so message-level
/// compaction cannot summarise it away, and the model sees it in the system
/// prompt every turn.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TaskState {
    pub goal: String,
    pub plan: Vec<String>,
    pub acceptance_criteria: Vec<AcceptanceCriterion>,
    pub phase: TaskPhase,
    pub phase_step: Option<u32>,
    pub phase_total: Option<u32>,
    /// chela#609: the task has ended in a session that keeps its state. Not saved.
    pub ended: bool,
}

impl TaskState {
    /// A fresh state for a goal: no plan, no ACs, `Planning` phase - the
    /// phase `set_task_goal` enters.
    #[must_use]
    pub fn new(goal: impl Into<String>) -> Self {
        Self {
            goal: goal.into(),
            plan: Vec::new(),
            acceptance_criteria: Vec::new(),
            phase: TaskPhase::Planning,
            phase_step: None,
            phase_total: None,
            ended: false,
        }
    }

    /// chela#624: the delegation `callback` AC has passed — the delegator already has
    /// its result (the callback is write-once).
    #[must_use]
    pub fn callback_passed(&self) -> bool {
        self.acceptance_criteria
            .iter()
            .any(|ac| ac.id == "callback" && ac.status == AcStatus::Passed)
    }

    /// chela#624 review: every AC other than the delegation `callback` has passed.
    #[must_use]
    pub fn work_acs_passed(&self) -> bool {
        self.acceptance_criteria
            .iter()
            .all(|ac| ac.id == "callback" || ac.status == AcStatus::Passed)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Session {
    pub version: u32,
    pub messages: Vec<ConversationMessage>,
    /// Next id to hand out. Monotonic - persisted so ids stay stable across
    /// save/load cycles.
    pub next_id: u64,
    /// Structured task state (chela#285). `None` = no task declared. Absent
    /// in pre-#285 session files, which load as `None` - no migration.
    pub task_state: Option<TaskState>,
}

#[derive(Debug)]
pub enum SessionError {
    Io(std::io::Error),
    Json(JsonError),
    Format(String),
}

impl Display for SessionError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Io(error) => write!(f, "{error}"),
            Self::Json(error) => write!(f, "{error}"),
            Self::Format(error) => write!(f, "{error}"),
        }
    }
}

impl std::error::Error for SessionError {}

impl From<std::io::Error> for SessionError {
    fn from(value: std::io::Error) -> Self {
        Self::Io(value)
    }
}

impl From<JsonError> for SessionError {
    fn from(value: JsonError) -> Self {
        Self::Json(value)
    }
}

impl Session {
    #[must_use]
    pub fn new() -> Self {
        Self {
            version: 1,
            messages: Vec::new(),
            next_id: 1,
            task_state: None,
        }
    }

    /// Append a message, assigning it the next stable id, and return that id.
    ///
    /// This is the only sanctioned way to add a message: pushing onto
    /// `messages` directly leaves the id unassigned.
    pub fn push(&mut self, message: ConversationMessage) -> u64 {
        self.push_capping_images_since(message, 0)
    }

    /// Append a message, capping images only in the trailing messages at or after `first_id`.
    /// An in-flight picture turn must not evict pictures from history it may roll back to.
    pub fn push_capping_images_since(
        &mut self,
        mut message: ConversationMessage,
        first_id: u64,
    ) -> u64 {
        let has_images = message
            .blocks
            .iter()
            .any(|b| matches!(b, ContentBlock::Image(_)));
        let id = self.next_id.max(1);
        message.id = id;
        self.next_id = id.saturating_add(1);
        self.messages.push(message);
        if has_images {
            let at = self
                .messages
                .iter()
                .rposition(|m| m.id < first_id)
                .map_or(0, |i| i + 1);
            crate::compaction::cap_session_images(&mut self.messages[at..]);
        }
        id
    }

    /// Rebuild a session from messages that already carry ids (compaction,
    /// restore), keeping the id allocator ahead of every id in use.
    ///
    /// `task_state` is `None` here BY CONTRACT: this constructor only knows
    /// about messages. Callers that must preserve task state across a rebuild
    /// (compaction's `rebuild_session`) copy it from the previous session
    /// themselves — see that function. Routing the copy through this method
    /// would require a `previous` it does not have.
    #[must_use]
    pub fn with_messages(version: u32, messages: Vec<ConversationMessage>) -> Self {
        let next_id = messages
            .iter()
            .map(|message| message.id)
            .max()
            .unwrap_or(UNASSIGNED_MESSAGE_ID)
            .saturating_add(1)
            .max(1);
        Self {
            version,
            messages,
            next_id,
            task_state: None,
        }
    }

    pub fn save_to_path(&self, path: impl AsRef<Path>) -> Result<(), SessionError> {
        fs::write(path, self.to_json().render())?;
        Ok(())
    }

    pub fn load_from_path(path: impl AsRef<Path>) -> Result<Self, SessionError> {
        let contents = fs::read_to_string(path)?;
        Self::from_json(&JsonValue::parse(&contents)?)
    }

    #[must_use]
    pub fn to_json(&self) -> JsonValue {
        let mut object = BTreeMap::new();
        object.insert(
            "version".to_string(),
            JsonValue::Number(i64::from(self.version)),
        );
        object.insert(
            "next_id".to_string(),
            JsonValue::Number(i64::try_from(self.next_id).unwrap_or(i64::MAX)),
        );
        object.insert(
            "messages".to_string(),
            JsonValue::Array(
                self.messages
                    .iter()
                    .map(ConversationMessage::to_json)
                    .collect(),
            ),
        );
        if let Some(task_state) = &self.task_state {
            object.insert("task_state".to_string(), task_state_to_json(task_state));
        }
        JsonValue::Object(object)
    }

    pub fn from_json(value: &JsonValue) -> Result<Self, SessionError> {
        let object = value
            .as_object()
            .ok_or_else(|| SessionError::Format("session must be an object".to_string()))?;
        let version = object
            .get("version")
            .and_then(JsonValue::as_i64)
            .ok_or_else(|| SessionError::Format("missing version".to_string()))?;
        let version = u32::try_from(version)
            .map_err(|_| SessionError::Format("version out of range".to_string()))?;
        let messages = object
            .get("messages")
            .and_then(JsonValue::as_array)
            .ok_or_else(|| SessionError::Format("missing messages".to_string()))?
            .iter()
            .map(ConversationMessage::from_json)
            .collect::<Result<Vec<_>, _>>()?;
        let mut session = Self::with_messages(version, messages);
        if let Some(persisted) = object.get("next_id").and_then(JsonValue::as_i64) {
            let persisted = u64::try_from(persisted)
                .map_err(|_| SessionError::Format("next_id out of range".to_string()))?;
            session.next_id = session.next_id.max(persisted);
        }
        // A missing `task_state` key is a pre-#285 session file: `None`, not
        // an error. A PRESENT-but-malformed one is an error — silently
        // dropping a task the model declared loses the run's whole context.
        if let Some(value) = object.get("task_state") {
            session.task_state = Some(task_state_from_json(value)?);
        }
        Ok(session)
    }
}

impl Default for Session {
    fn default() -> Self {
        Self::new()
    }
}

impl ConversationMessage {
    #[must_use]
    pub fn user_text(text: impl Into<String>) -> Self {
        Self {
            id: UNASSIGNED_MESSAGE_ID,
            role: MessageRole::User,
            blocks: vec![ContentBlock::Text { text: text.into() }],
            usage: None,
            origin: MessageOrigin::Prompt,
            mail_ids: Vec::new(),
            bridge_tools: Vec::new(),
        }
    }

    /// A kernel-injected user message (chela#1288 F2): same wire shape as `user_text`.
    #[must_use]
    pub fn injected_text(text: impl Into<String>) -> Self {
        Self {
            origin: MessageOrigin::Injected,
            ..Self::user_text(text)
        }
    }

    /// The one constructor that sets provenance (chela#1388 P2): an injected message rendered
    /// from the mail rows `ids`.
    #[must_use]
    pub fn injected_mail(text: impl Into<String>, ids: Vec<i64>) -> Self {
        Self {
            mail_ids: ids,
            ..Self::injected_text(text)
        }
    }

    #[must_use]
    pub fn system_text(text: impl Into<String>) -> Self {
        Self {
            id: UNASSIGNED_MESSAGE_ID,
            role: MessageRole::System,
            blocks: vec![ContentBlock::Text { text: text.into() }],
            usage: None,
            origin: MessageOrigin::Prompt,
            mail_ids: Vec::new(),
            bridge_tools: Vec::new(),
        }
    }

    /// chela#673: add one tool name of an `agent/` turn. The name comes from the model or a
    /// session file, and goes out again in later requests, so only a distinct name of the shape
    /// the providers accept is kept, up to [`MAX_BRIDGE_TOOLS`].
    pub fn push_bridge_tool(names: &mut Vec<String>, name: &str) {
        let wire_shaped = (1..=64).contains(&name.len())
            && name
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-');
        if wire_shaped && names.len() < MAX_BRIDGE_TOOLS && !names.iter().any(|n| n == name) {
            names.push(name.to_owned());
        }
    }

    #[must_use]
    pub fn assistant(blocks: Vec<ContentBlock>) -> Self {
        Self {
            id: UNASSIGNED_MESSAGE_ID,
            role: MessageRole::Assistant,
            blocks,
            usage: None,
            origin: MessageOrigin::Prompt,
            mail_ids: Vec::new(),
            bridge_tools: Vec::new(),
        }
    }

    #[must_use]
    pub fn assistant_with_usage(blocks: Vec<ContentBlock>, usage: Option<TokenUsage>) -> Self {
        Self {
            id: UNASSIGNED_MESSAGE_ID,
            role: MessageRole::Assistant,
            blocks,
            usage,
            origin: MessageOrigin::Prompt,
            mail_ids: Vec::new(),
            bridge_tools: Vec::new(),
        }
    }

    #[must_use]
    pub fn tool_result(
        tool_use_id: impl Into<String>,
        tool_name: impl Into<String>,
        output: impl Into<String>,
        is_error: bool,
    ) -> Self {
        Self {
            id: UNASSIGNED_MESSAGE_ID,
            role: MessageRole::Tool,
            blocks: vec![ContentBlock::ToolResult {
                tool_use_id: tool_use_id.into(),
                tool_name: tool_name.into(),
                // chela#404: the one ingest point of every tool result. Lossy by design: a credential-shaped
                // literal in a file the model reads shows as a marker, so an Edit old_string from it will not match.
                output: chela_transport::scrub::credential_scrub(&output.into()),
                is_error,
            }],
            usage: None,
            origin: MessageOrigin::Prompt,
            mail_ids: Vec::new(),
            bridge_tools: Vec::new(),
        }
    }

    /// chela#404: append text to the first block when it is a tool result, masking
    /// credential shapes in the appended text as [`Self::tool_result`] does. Hook and test
    /// output joins a result after construction; it must not skip the one ingest mask.
    pub fn append_tool_result_text(&mut self, text: &str) {
        if let Some(ContentBlock::ToolResult { output, .. }) = self.blocks.first_mut() {
            output.push_str(&chela_transport::scrub::credential_scrub(text));
        }
    }

    /// chela#10: put a tool's images after its result. An error result drops them: the model
    /// reads the error, and nothing is kept for a later message to pick up.
    pub fn attach_tool_images(&mut self, images: Vec<ToolImage>) {
        if matches!(
            self.blocks.first(),
            Some(ContentBlock::ToolResult {
                is_error: false,
                ..
            })
        ) {
            self.blocks
                .extend(images.into_iter().map(ContentBlock::Image));
        }
    }

    /// Flat plain-text projection of every block, newline-joined.
    ///
    /// This is the value persisted as the `content` column and is the column a
    /// future FTS5 virtual table indexes — no block-structure parsing needed at
    /// query time (design-input requirement 3).
    #[must_use]
    pub fn plain_text(&self) -> String {
        self.blocks
            .iter()
            .map(|block| match block {
                ContentBlock::Image(image) if self.role == MessageRole::User => image.placeholder(),
                _ => block.plain_text(),
            })
            .filter(|text| !text.is_empty())
            .collect::<Vec<_>>()
            .join("\n")
    }

    #[must_use]
    pub fn to_json(&self) -> JsonValue {
        let mut object = BTreeMap::new();
        object.insert(
            "id".to_string(),
            JsonValue::Number(i64::try_from(self.id).unwrap_or(i64::MAX)),
        );
        object.insert(
            "role".to_string(),
            JsonValue::String(
                match self.role {
                    MessageRole::System => "system",
                    MessageRole::User => "user",
                    MessageRole::Assistant => "assistant",
                    MessageRole::Tool => "tool",
                }
                .to_string(),
            ),
        );
        object.insert(
            "blocks".to_string(),
            // User pictures serialize as text placeholders; tool results already have one.
            JsonValue::Array(
                self.blocks
                    .iter()
                    .filter(|block| {
                        self.role == MessageRole::User || !matches!(block, ContentBlock::Image(_))
                    })
                    .map(ContentBlock::to_json)
                    .collect(),
            ),
        );
        // Denormalised plain-text column: derived from `blocks`, written for
        // FTS5-readiness, ignored on load.
        object.insert("content".to_string(), JsonValue::String(self.plain_text()));
        if let Some(usage) = self.usage {
            object.insert("usage".to_string(), usage_to_json(usage));
        }
        // Only `Injected` is written, so a `Prompt` row is byte-identical to a pre-B49 one.
        if self.origin == MessageOrigin::Injected {
            object.insert(
                "origin".to_string(),
                JsonValue::String("injected".to_string()),
            );
        }
        // Omitted when empty, so a message without provenance is byte-identical to before.
        if !self.mail_ids.is_empty() {
            let ids = self.mail_ids.iter().map(|id| JsonValue::Number(*id));
            object.insert("mail_ids".to_string(), JsonValue::Array(ids.collect()));
        }
        if !self.bridge_tools.is_empty() {
            let names = self.bridge_tools.iter().cloned().map(JsonValue::String);
            object.insert(
                "bridge_tools".to_string(),
                JsonValue::Array(names.collect()),
            );
        }
        JsonValue::Object(object)
    }

    /// One message as the session store keeps it, for display: a block of a type this version
    /// does not know (a newer chela wrote it) is left out, not an error.
    pub fn from_stored(json: &str) -> Result<Self, SessionError> {
        let known = |block: &JsonValue| {
            let kind = block.as_object().and_then(|b| b.get("type"));
            kind.and_then(JsonValue::as_str)
                .is_none_or(|kind| ["text", "reasoning", "tool_use", "tool_result"].contains(&kind))
        };
        let mut value = JsonValue::parse(json)?;
        if let JsonValue::Object(message) = &mut value {
            if let Some(JsonValue::Array(blocks)) = message.get_mut("blocks") {
                blocks.retain(known);
            }
        }
        Self::from_json(&value)
    }

    pub(crate) fn from_json(value: &JsonValue) -> Result<Self, SessionError> {
        let object = value
            .as_object()
            .ok_or_else(|| SessionError::Format("message must be an object".to_string()))?;
        let id = object
            .get("id")
            .and_then(JsonValue::as_i64)
            .map(|id| {
                u64::try_from(id).map_err(|_| SessionError::Format("id out of range".to_string()))
            })
            .transpose()?
            .unwrap_or(UNASSIGNED_MESSAGE_ID);
        let role = match object
            .get("role")
            .and_then(JsonValue::as_str)
            .ok_or_else(|| SessionError::Format("missing role".to_string()))?
        {
            "system" => MessageRole::System,
            "user" => MessageRole::User,
            "assistant" => MessageRole::Assistant,
            "tool" => MessageRole::Tool,
            other => {
                return Err(SessionError::Format(format!(
                    "unsupported message role: {other}"
                )))
            }
        };
        let blocks = object
            .get("blocks")
            .and_then(JsonValue::as_array)
            .ok_or_else(|| SessionError::Format("missing blocks".to_string()))?
            .iter()
            .map(ContentBlock::from_json)
            .collect::<Result<Vec<_>, _>>()?;
        let usage = object.get("usage").map(usage_from_json).transpose()?;
        // Absent or unknown: `Prompt`. Never a load error (a strict read fails the whole session).
        let origin = match object.get("origin").and_then(JsonValue::as_str) {
            Some("injected") => MessageOrigin::Injected,
            _ => MessageOrigin::Prompt,
        };
        // Lenient like `origin`: absent or malformed is empty; a non-integer entry is skipped.
        let mail_ids = object
            .get("mail_ids")
            .and_then(JsonValue::as_array)
            .map(|ids| ids.iter().filter_map(JsonValue::as_i64).collect())
            .unwrap_or_default();
        // Lenient too: a session saved before chela#673 has none. Only an answer carries calls:
        // on any other row they would split a real call from its result.
        let mut bridge_tools = Vec::new();
        if matches!(role, MessageRole::Assistant) {
            let names = object.get("bridge_tools").and_then(JsonValue::as_array);
            for name in names.into_iter().flatten().filter_map(JsonValue::as_str) {
                Self::push_bridge_tool(&mut bridge_tools, name);
            }
        }
        Ok(Self {
            id,
            role,
            blocks,
            usage,
            origin,
            mail_ids,
            bridge_tools,
        })
    }
}

impl ContentBlock {
    /// Plain text carried by this block, for the FTS5 content projection.
    #[must_use]
    pub fn plain_text(&self) -> String {
        match self {
            Self::Text { text } => text.clone(),
            Self::Reasoning { .. } => String::new(),
            Self::ToolUse { name, input, .. } => format!("{name} {input}"),
            Self::ToolResult {
                tool_name, output, ..
            } => format!("{tool_name} {output}"),
            Self::Image(_) => String::new(),
        }
    }

    #[must_use]
    pub fn to_json(&self) -> JsonValue {
        let mut object = BTreeMap::new();
        match self {
            Self::Text { text } => {
                object.insert("type".to_string(), JsonValue::String("text".to_string()));
                object.insert("text".to_string(), JsonValue::String(text.clone()));
            }
            Self::Reasoning { text } => {
                object.insert(
                    "type".to_string(),
                    JsonValue::String("reasoning".to_string()),
                );
                object.insert("text".to_string(), JsonValue::String(text.clone()));
            }
            Self::ToolUse { id, name, input } => {
                object.insert(
                    "type".to_string(),
                    JsonValue::String("tool_use".to_string()),
                );
                object.insert("id".to_string(), JsonValue::String(id.clone()));
                object.insert("name".to_string(), JsonValue::String(name.clone()));
                object.insert("input".to_string(), JsonValue::String(input.clone()));
            }
            Self::ToolResult {
                tool_use_id,
                tool_name,
                output,
                is_error,
            } => {
                object.insert(
                    "type".to_string(),
                    JsonValue::String("tool_result".to_string()),
                );
                object.insert(
                    "tool_use_id".to_string(),
                    JsonValue::String(tool_use_id.clone()),
                );
                object.insert(
                    "tool_name".to_string(),
                    JsonValue::String(tool_name.clone()),
                );
                object.insert("output".to_string(), JsonValue::String(output.clone()));
                object.insert("is_error".to_string(), JsonValue::Bool(*is_error));
            }
            // Not reached from `ConversationMessage::to_json`; never the bytes in any case.
            Self::Image(image) => {
                object.insert("type".to_string(), JsonValue::String("text".to_string()));
                object.insert("text".to_string(), JsonValue::String(image.placeholder()));
            }
        }
        JsonValue::Object(object)
    }

    pub(crate) fn from_json(value: &JsonValue) -> Result<Self, SessionError> {
        let object = value
            .as_object()
            .ok_or_else(|| SessionError::Format("block must be an object".to_string()))?;
        match object
            .get("type")
            .and_then(JsonValue::as_str)
            .ok_or_else(|| SessionError::Format("missing block type".to_string()))?
        {
            "text" => Ok(Self::Text {
                text: required_string(object, "text")?,
            }),
            // Downgrade (chela#1286 follow-up L3): a chela from before the Reasoning block has no
            // `reasoning` arm, so it fails the whole session load with `unsupported block type:
            // reasoning` (never skipped). Without a stored goal it then starts a fresh session
            // and leaves the old one on disk; with one, `--resume` refuses (exit PolicyBlock).
            "reasoning" => Ok(Self::Reasoning {
                text: required_string(object, "text")?,
            }),
            "tool_use" => Ok(Self::ToolUse {
                id: required_string(object, "id")?,
                name: required_string(object, "name")?,
                input: required_string(object, "input")?,
            }),
            "tool_result" => Ok(Self::ToolResult {
                tool_use_id: required_string(object, "tool_use_id")?,
                tool_name: required_string(object, "tool_name")?,
                output: required_string(object, "output")?,
                is_error: object
                    .get("is_error")
                    .and_then(JsonValue::as_bool)
                    .ok_or_else(|| SessionError::Format("missing is_error".to_string()))?,
            }),
            other => Err(SessionError::Format(format!(
                "unsupported block type: {other}"
            ))),
        }
    }
}

fn usage_to_json(usage: TokenUsage) -> JsonValue {
    let mut object = BTreeMap::new();
    object.insert(
        "input_tokens".to_string(),
        JsonValue::Number(i64::from(usage.input_tokens)),
    );
    object.insert(
        "output_tokens".to_string(),
        JsonValue::Number(i64::from(usage.output_tokens)),
    );
    object.insert(
        "cache_creation_input_tokens".to_string(),
        JsonValue::Number(i64::from(usage.cache_creation_input_tokens)),
    );
    object.insert(
        "cache_read_input_tokens".to_string(),
        JsonValue::Number(i64::from(usage.cache_read_input_tokens)),
    );
    JsonValue::Object(object)
}

fn usage_from_json(value: &JsonValue) -> Result<TokenUsage, SessionError> {
    let object = value
        .as_object()
        .ok_or_else(|| SessionError::Format("usage must be an object".to_string()))?;
    Ok(TokenUsage {
        input_tokens: required_u32(object, "input_tokens")?,
        output_tokens: required_u32(object, "output_tokens")?,
        cache_creation_input_tokens: required_u32(object, "cache_creation_input_tokens")?,
        cache_read_input_tokens: required_u32(object, "cache_read_input_tokens")?,
    })
}

fn required_string(
    object: &BTreeMap<String, JsonValue>,
    key: &str,
) -> Result<String, SessionError> {
    object
        .get(key)
        .and_then(JsonValue::as_str)
        .map(ToOwned::to_owned)
        .ok_or_else(|| SessionError::Format(format!("missing {key}")))
}

fn required_u32(object: &BTreeMap<String, JsonValue>, key: &str) -> Result<u32, SessionError> {
    let value = object
        .get(key)
        .and_then(JsonValue::as_i64)
        .ok_or_else(|| SessionError::Format(format!("missing {key}")))?;
    u32::try_from(value).map_err(|_| SessionError::Format(format!("{key} out of range")))
}

fn task_state_to_json(state: &TaskState) -> JsonValue {
    let mut object = BTreeMap::new();
    object.insert("goal".to_string(), JsonValue::String(state.goal.clone()));
    object.insert(
        "plan".to_string(),
        JsonValue::Array(
            state
                .plan
                .iter()
                .map(|step| JsonValue::String(step.clone()))
                .collect(),
        ),
    );
    object.insert(
        "acceptance_criteria".to_string(),
        JsonValue::Array(
            state
                .acceptance_criteria
                .iter()
                .map(|ac| {
                    let mut ac_obj = BTreeMap::new();
                    ac_obj.insert("id".to_string(), JsonValue::String(ac.id.clone()));
                    ac_obj.insert(
                        "description".to_string(),
                        JsonValue::String(ac.description.clone()),
                    );
                    ac_obj.insert(
                        "status".to_string(),
                        JsonValue::String(
                            match ac.status {
                                AcStatus::Pending => "pending",
                                AcStatus::Passed => "passed",
                                AcStatus::Failed => "failed",
                            }
                            .to_string(),
                        ),
                    );
                    JsonValue::Object(ac_obj)
                })
                .collect(),
        ),
    );
    object.insert(
        "phase".to_string(),
        JsonValue::String(state.phase.as_str().to_string()),
    );
    if let Some(step) = state.phase_step {
        object.insert("phase_step".to_string(), JsonValue::Number(i64::from(step)));
    }
    if let Some(total) = state.phase_total {
        object.insert(
            "phase_total".to_string(),
            JsonValue::Number(i64::from(total)),
        );
    }
    JsonValue::Object(object)
}

pub fn task_state_from_json(value: &JsonValue) -> Result<TaskState, SessionError> {
    let object = value
        .as_object()
        .ok_or_else(|| SessionError::Format("task_state must be an object".to_string()))?;
    let goal = required_string(object, "goal")?;
    let plan = object
        .get("plan")
        .and_then(JsonValue::as_array)
        .map(|entries| {
            entries
                .iter()
                .map(|entry| {
                    entry.as_str().map(ToOwned::to_owned).ok_or_else(|| {
                        SessionError::Format("task_state plan entries must be strings".to_string())
                    })
                })
                .collect::<Result<Vec<_>, _>>()
        })
        .transpose()?
        .unwrap_or_default();
    let acceptance_criteria = object
        .get("acceptance_criteria")
        .and_then(JsonValue::as_array)
        .map(|entries| {
            entries
                .iter()
                .map(|entry| {
                    let ac = entry.as_object().ok_or_else(|| {
                        SessionError::Format(
                            "task_state acceptance_criteria entries must be objects".to_string(),
                        )
                    })?;
                    let status = ac
                        .get("status")
                        .and_then(JsonValue::as_str)
                        .and_then(|status| match status {
                            "pending" => Some(AcStatus::Pending),
                            "passed" => Some(AcStatus::Passed),
                            "failed" => Some(AcStatus::Failed),
                            _ => None,
                        })
                        .ok_or_else(|| {
                            SessionError::Format(
                                "task_state acceptance_criteria status must be \
                                 pending/passed/failed"
                                    .to_string(),
                            )
                        })?;
                    Ok::<AcceptanceCriterion, SessionError>(AcceptanceCriterion {
                        id: required_string(ac, "id")?,
                        description: required_string(ac, "description")?,
                        status,
                    })
                })
                .collect::<Result<Vec<_>, _>>()
        })
        .transpose()?
        .unwrap_or_default();
    let phase = object
        .get("phase")
        .and_then(JsonValue::as_str)
        .and_then(TaskPhase::from_wire)
        .ok_or_else(|| {
            SessionError::Format(
                "task_state phase must be idle/planning/executing/verifying/done".to_string(),
            )
        })?;
    let phase_step = object
        .get("phase_step")
        .and_then(JsonValue::as_i64)
        .and_then(|v| u32::try_from(v).ok());
    let phase_total = object
        .get("phase_total")
        .and_then(JsonValue::as_i64)
        .and_then(|v| u32::try_from(v).ok());
    Ok(TaskState {
        goal,
        plan,
        acceptance_criteria,
        phase,
        phase_step,
        phase_total,
        ended: false,
    })
}

#[cfg(test)]
mod tests {
    use super::{ContentBlock, ConversationMessage, MessageRole, Session};
    use crate::json::JsonValue;
    use crate::usage::TokenUsage;
    use std::fs;
    use std::time::{SystemTime, UNIX_EPOCH};

    #[test]
    fn callback_passed_only_for_a_passed_callback_ac() {
        use super::{AcStatus, AcceptanceCriterion, TaskState};
        let ac = |id: &str, status| AcceptanceCriterion {
            id: id.to_string(),
            description: String::new(),
            status,
        };
        let mut state = TaskState::new("delegated");
        assert!(!state.callback_passed(), "no ACs");
        state.acceptance_criteria = vec![
            ac("ac1", AcStatus::Passed),
            ac("callback", AcStatus::Pending),
        ];
        assert!(!state.callback_passed(), "callback still pending");
        state.acceptance_criteria[1].status = AcStatus::Passed;
        assert!(state.callback_passed());
        assert!(state.work_acs_passed(), "ac1 passed, callback ignored");
        state.acceptance_criteria[0].status = AcStatus::Pending;
        assert!(!state.work_acs_passed(), "ac1 pending");
    }

    fn sample_session() -> Session {
        let mut session = Session::new();
        session.push(ConversationMessage::user_text("hello"));
        session.push(ConversationMessage::assistant_with_usage(
            vec![
                ContentBlock::Text {
                    text: "thinking".to_string(),
                },
                ContentBlock::ToolUse {
                    id: "tool-1".to_string(),
                    name: "bash".to_string(),
                    input: "echo hi".to_string(),
                },
            ],
            Some(TokenUsage {
                input_tokens: 10,
                output_tokens: 4,
                cache_creation_input_tokens: 1,
                cache_read_input_tokens: 2,
            }),
        ));
        session.push(ConversationMessage::tool_result(
            "tool-1", "bash", "hi", false,
        ));
        session
    }

    #[test]
    fn persists_and_restores_session_json() {
        let session = sample_session();

        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("system time should be after epoch")
            .as_nanos();
        let path = std::env::temp_dir().join(format!("runtime-session-{nanos}.json"));
        session.save_to_path(&path).expect("session should save");
        let restored = Session::load_from_path(&path).expect("session should load");
        fs::remove_file(&path).expect("temp file should be removable");

        assert_eq!(restored, session);
        assert_eq!(restored.messages[2].role, MessageRole::Tool);
        assert_eq!(
            restored.messages[1].usage.expect("usage").total_tokens(),
            17
        );
        // Ids survive the round trip, and the allocator stays ahead of them.
        assert_eq!(
            restored
                .messages
                .iter()
                .map(|message| message.id)
                .collect::<Vec<_>>(),
            vec![1, 2, 3]
        );
        assert_eq!(restored.next_id, 4);
    }

    /// DeepSeek reasoning survives save/load in place; a session without it serialises with
    /// no `reasoning` key, so files written before the block existed load exactly as before.
    #[test]
    fn reasoning_block_round_trips_and_old_sessions_are_unchanged() {
        let dir = std::env::temp_dir().join(format!("chela-reasoning-{}", std::process::id()));
        fs::create_dir_all(&dir).expect("temp dir");
        let save_and_load = |name: &str, session: &Session| {
            let path = dir.join(name);
            session.save_to_path(&path).expect("save");
            let text = fs::read_to_string(&path).expect("read");
            (Session::load_from_path(&path).expect("load"), text)
        };

        let old = sample_session();
        let (old_loaded, old_text) = save_and_load("old.json", &old);
        assert!(!old_text.contains("reasoning"), "{old_text}");
        assert_eq!(old_loaded, old);

        let mut session = sample_session();
        session.push(ConversationMessage::assistant(vec![
            ContentBlock::Reasoning {
                text: "weigh the options".to_string(),
            },
            ContentBlock::Text {
                text: "done".to_string(),
            },
        ]));
        let (loaded, text) = save_and_load("new.json", &session);
        assert!(text.contains("\"reasoning\""));
        assert_eq!(loaded, session);
        assert!(matches!(
            loaded.messages[3].blocks[0],
            ContentBlock::Reasoning { .. }
        ));
        assert_eq!(loaded.messages[3].plain_text(), "done");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn assigns_stable_monotonic_ids_and_never_reuses_them() {
        let mut session = sample_session();
        session.messages.remove(0);
        let fresh = session.push(ConversationMessage::user_text("again"));

        assert_eq!(fresh, 4, "removing a message must not free its id");
        assert_eq!(session.next_id, 5);
    }

    #[test]
    fn with_messages_keeps_allocator_ahead_of_restored_ids() {
        let session = Session::with_messages(
            1,
            vec![ConversationMessage {
                id: 41,
                origin: crate::session::MessageOrigin::Prompt,
                role: MessageRole::User,
                blocks: vec![ContentBlock::Text {
                    text: "hi".to_string(),
                }],
                usage: None,
                mail_ids: Vec::new(),
                bridge_tools: Vec::new(),
            }],
        );

        assert_eq!(session.next_id, 42);
    }

    /// chela#1288 F2: `Injected` is written as `"origin":"injected"`; a `Prompt` row has no
    /// key (byte-identical to pre-B49 rows). A missing or unknown value loads as `Prompt`,
    /// never as a load error.
    #[test]
    fn message_origin_round_trips_and_legacy_loads_as_prompt() {
        use crate::json::JsonValue;
        use crate::session::MessageOrigin;
        let inj = ConversationMessage::injected_text("n");
        assert_eq!(inj.origin, MessageOrigin::Injected);
        let json = inj.to_json();
        assert_eq!(
            json.as_object().unwrap().get("origin"),
            Some(&JsonValue::String("injected".to_string()))
        );
        let prompt = ConversationMessage::user_text("p");
        assert_eq!(prompt.to_json().as_object().unwrap().get("origin"), None);
        assert_eq!(
            prompt.to_json().render(),
            r#"{"blocks":[{"text":"p","type":"text"}],"content":"p","id":0,"role":"user"}"#
        );
        assert_eq!(ConversationMessage::from_json(&json).unwrap(), inj);
        assert_eq!(
            ConversationMessage::from_json(&prompt.to_json()).unwrap(),
            prompt
        );
        let legacy =
            JsonValue::parse(r#"{"id":1,"role":"user","blocks":[{"type":"text","text":"x"}]}"#)
                .unwrap();
        assert_eq!(
            ConversationMessage::from_json(&legacy).unwrap().origin,
            MessageOrigin::Prompt
        );
        let future = JsonValue::parse(
            r#"{"id":1,"role":"user","origin":"future-kind","blocks":[{"type":"text","text":"x"}]}"#,
        )
        .unwrap();
        assert_eq!(
            ConversationMessage::from_json(&future).unwrap().origin,
            MessageOrigin::Prompt
        );
        let not_a_string = JsonValue::parse(
            r#"{"id":1,"role":"user","origin":7,"blocks":[{"type":"text","text":"x"}]}"#,
        )
        .unwrap();
        assert_eq!(
            ConversationMessage::from_json(&not_a_string)
                .unwrap()
                .origin,
            MessageOrigin::Prompt
        );
    }

    /// chela#673: the names survive a save and load; without any, a row is as it was before.
    #[test]
    fn loaded_tool_names_are_checked_and_capped() {
        let mut message = ConversationMessage::assistant(Vec::new());
        message.bridge_tools = ["bash", "bash", "not a name", "", &"x".repeat(65)]
            .map(String::from)
            .into_iter()
            .chain((0..40).map(|i| format!("tool_{i}")))
            .collect();
        let loaded = ConversationMessage::from_json(&message.to_json()).expect("load");
        assert_eq!(loaded.bridge_tools.len(), 32);
        assert_eq!(loaded.bridge_tools[..3], ["bash", "tool_0", "tool_1"]);

        // Calls belong to an answer; on any other row they would split a real call and result.
        message.role = MessageRole::User;
        let loaded = ConversationMessage::from_json(&message.to_json()).expect("load");
        assert!(loaded.bridge_tools.is_empty());
    }

    #[test]
    fn bridge_tools_round_trip_and_older_rows_load_without_them() {
        let mut message = ConversationMessage::assistant(vec![ContentBlock::Text {
            text: "done".to_string(),
        }]);
        let older = message.to_json();
        assert!(!older.render().contains("bridge_tools"));
        let loaded = ConversationMessage::from_json(&older).expect("older row");
        assert!(loaded.bridge_tools.is_empty());

        message.bridge_tools = vec!["write_file".to_string(), "bash".to_string()];
        let loaded = ConversationMessage::from_json(&message.to_json()).expect("row");
        assert_eq!(loaded, message);
    }

    /// chela#1388 P2: `mail_ids` round-trips as `"mail_ids":[…]` beside `"origin":"injected"`.
    #[test]
    fn mail_ids_json_roundtrip() {
        let msg = ConversationMessage::injected_mail("m", vec![3, 9]);
        let json = msg.to_json().render();
        assert!(json.contains(r#""mail_ids":[3,9]"#), "{json}");
        assert!(json.contains(r#""origin":"injected""#), "{json}");
        let back = ConversationMessage::from_json(&JsonValue::parse(&json).unwrap()).unwrap();
        assert_eq!(back, msg);
    }

    /// A row written before P2 has no `mail_ids`; a malformed one is lenient, never an error.
    #[test]
    fn legacy_row_without_mail_ids_loads() {
        for raw in [
            r#"{"id":1,"role":"user","origin":"injected","blocks":[{"type":"text","text":"x"}]}"#,
            r#"{"id":1,"role":"user","mail_ids":"7","blocks":[{"type":"text","text":"x"}]}"#,
        ] {
            let msg = ConversationMessage::from_json(&JsonValue::parse(raw).unwrap()).unwrap();
            assert!(msg.mail_ids.is_empty(), "{raw}");
        }
        let mixed = r#"{"id":1,"role":"user","mail_ids":[4,"x",5],"blocks":[]}"#;
        let msg = ConversationMessage::from_json(&JsonValue::parse(mixed).unwrap()).unwrap();
        assert_eq!(msg.mail_ids, vec![4, 5]);
    }

    /// Empty provenance serialises byte-identically to a message from before the field existed.
    #[test]
    fn empty_mail_ids_serialises_identically() {
        let inj = ConversationMessage::injected_mail("n", Vec::new());
        assert_eq!(inj, ConversationMessage::injected_text("n"));
        assert_eq!(
            inj.to_json().render(),
            r#"{"blocks":[{"text":"n","type":"text"}],"content":"n","id":0,"origin":"injected","role":"user"}"#
        );
    }

    #[test]
    fn persists_plain_text_content_column_for_fts5() {
        let session = sample_session();
        let rendered = session.to_json().render();

        // Every message carries a flat `content` column alongside `blocks`.
        assert!(rendered.contains(r#""content":"hello""#), "{rendered}");
        assert!(
            rendered.contains(r#""content":"thinking\nbash echo hi""#),
            "{rendered}"
        );
        assert_eq!(session.messages[2].plain_text(), "bash hi");
    }

    #[test]
    fn task_state_round_trips_through_session_json() {
        let mut session = sample_session();
        session.task_state = Some(super::TaskState {
            goal: "ship chela #285".to_string(),
            plan: vec!["types".to_string(), "prompt".to_string()],
            acceptance_criteria: vec![
                super::AcceptanceCriterion {
                    id: "AC1".to_string(),
                    description: "TaskState struct exists".to_string(),
                    status: super::AcStatus::Passed,
                },
                super::AcceptanceCriterion {
                    id: "AC2".to_string(),
                    description: "Phase transitions enforced".to_string(),
                    status: super::AcStatus::Pending,
                },
            ],
            phase: super::TaskPhase::Verifying,
            phase_step: None,
            phase_total: None,
            ended: false,
        });

        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("system time should be after epoch")
            .as_nanos();
        let path = std::env::temp_dir().join(format!("task-state-session-{nanos}.json"));
        session.save_to_path(&path).expect("session should save");
        let restored = Session::load_from_path(&path).expect("session should load");
        fs::remove_file(&path).expect("temp file should be removable");

        assert_eq!(restored.task_state, session.task_state);
    }

    #[test]
    fn task_state_step_total_round_trips_through_json() {
        let mut session = sample_session();
        session.task_state = Some(super::TaskState {
            goal: "step test".to_string(),
            plan: vec![],
            acceptance_criteria: vec![],
            phase: super::TaskPhase::Executing,
            phase_step: Some(3),
            phase_total: Some(8),
            ended: false,
        });

        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("system time should be after epoch")
            .as_nanos();
        let path = std::env::temp_dir().join(format!("step-total-session-{nanos}.json"));
        session.save_to_path(&path).expect("session should save");
        let restored = Session::load_from_path(&path).expect("session should load");
        fs::remove_file(&path).expect("temp file should be removable");

        let state = restored
            .task_state
            .expect("task_state should survive round-trip");
        assert_eq!(state.phase_step, Some(3));
        assert_eq!(state.phase_total, Some(8));
    }

    #[test]
    fn session_json_without_task_state_loads_as_none() {
        // A pre-#285 session file has no task_state key — it must load, not error.
        let legacy = crate::json::JsonValue::parse(
            r#"{"version":1,"next_id":2,"messages":[{"id":1,"role":"user","blocks":[{"type":"text","text":"hi"}],"content":"hi"}]}"#,
        )
        .expect("valid legacy session JSON");
        let session = Session::from_json(&legacy).expect("legacy session should load");
        assert!(session.task_state.is_none());
    }

    #[test]
    fn malformed_task_state_is_an_error_not_silence() {
        let corrupt = crate::json::JsonValue::parse(
            r#"{"version":1,"messages":[],"task_state":{"goal":"x","phase":"nonsense"}}"#,
        )
        .expect("parses as JSON");
        assert!(Session::from_json(&corrupt).is_err());
    }

    #[test]
    fn task_phase_wire_names_round_trip() {
        for phase in [
            super::TaskPhase::Idle,
            super::TaskPhase::Planning,
            super::TaskPhase::Executing,
            super::TaskPhase::Verifying,
            super::TaskPhase::Done,
        ] {
            assert_eq!(super::TaskPhase::from_wire(phase.as_str()), Some(phase));
        }
        assert_eq!(super::TaskPhase::from_wire("unknown"), None);
    }

    // ---- chela#404: tool results are masked at the one ingest point -----------------------

    fn result_output(message: &ConversationMessage) -> &str {
        match &message.blocks[0] {
            ContentBlock::ToolResult { output, .. } => output,
            other => panic!("not a tool result: {other:?}"),
        }
    }

    fn masked(output: &str) -> String {
        result_output(&ConversationMessage::tool_result(
            "id", "bash", output, false,
        ))
        .to_string()
    }

    /// Deterministic generator (the `bash_progress` superset tests use the same LCG).
    struct Lcg(u64);
    impl Lcg {
        fn next(&mut self) -> u64 {
            self.0 = self
                .0
                .wrapping_mul(6_364_136_223_846_793_005)
                .wrapping_add(1_442_695_040_888_963_407);
            self.0 >> 33
        }
        fn below(&mut self, n: u64) -> u64 {
            self.next() % n
        }
        fn pick<'a>(&mut self, items: &[&'a str]) -> &'a str {
            items[self.below(items.len() as u64) as usize]
        }
        /// `n` characters from `alphabet`, always holding an upper-case letter, a lower-case
        /// letter and a digit (a bare lower-case run is a word, not a key).
        fn run(&mut self, alphabet: &str, n: usize) -> String {
            let chars: Vec<char> = alphabet.chars().collect();
            let mut out: Vec<char> = (0..n)
                .map(|_| chars[self.below(chars.len() as u64) as usize])
                .collect();
            for (i, c) in ['Q', 'z', '7'].into_iter().enumerate() {
                if chars.contains(&c) {
                    out[i] = c;
                }
            }
            out.into_iter().collect()
        }
    }

    const ALNUM: &str = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";
    const UPPER_DIGIT: &str = "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789";

    /// A synthetic token of a random subset kind and the label the engine gives it.
    fn token(rng: &mut Lcg) -> (String, &'static str) {
        let len = 20 + rng.below(40) as usize;
        match rng.below(13) {
            0 => (
                format!("ghp_{}", rng.run(&format!("{ALNUM}_"), 36 + len)),
                "github-token",
            ),
            1 => (format!("gho_{}", rng.run(ALNUM, 36)), "github-token"),
            2 => (format!("ghu_{}", rng.run(ALNUM, 36)), "github-token"),
            3 => (format!("ghs_{}", rng.run(ALNUM, 36)), "github-token"),
            4 => (format!("ghr_{}", rng.run(ALNUM, 36)), "github-token"),
            5 => (
                format!("github_pat_{}", rng.run(&format!("{ALNUM}_"), 22 + len)),
                "github-token",
            ),
            6 => (
                format!("glpat-{}", rng.run(&format!("{ALNUM}_-"), len)),
                "gitlab-token",
            ),
            7 => (
                format!("sk-ant-{}", rng.run(&format!("{ALNUM}_-"), len)),
                "api-key",
            ),
            8 => (
                format!("sk-proj-{}", rng.run(&format!("{ALNUM}_-"), len)),
                "api-key",
            ),
            9 => (format!("sk-{}", rng.run(ALNUM, len)), "api-key"),
            10 => (
                format!(
                    "xox{}-{}",
                    rng.pick(&["a", "b", "p", "o", "s", "r"]),
                    rng.run(&format!("{ALNUM}-"), 10 + len)
                ),
                "slack-token",
            ),
            11 => (format!("AKIA{}", rng.run(UPPER_DIGIT, 16)), "aws-key-id"),
            _ => (format!("ASIA{}", rng.run(UPPER_DIGIT, 16)), "aws-key-id"),
        }
    }

    /// Prose around a token: whitespace, quote or `=` on the left and a non-token character
    /// on the right.
    fn around(rng: &mut Lcg) -> (&'static str, &'static str) {
        let left = rng.pick(&[
            "",
            "\n",
            " ",
            "\t",
            "x=",
            "\"",
            "'",
            "token: ",
            "(",
            "$ cat f\n",
        ]);
        let right = rng.pick(&["", "\n", " ", "\"", "'", ")", ",", ".\n", "\nmore text"]);
        (left, right)
    }

    /// A look-alike that is not a credential: it must come back byte for byte.
    fn benign(rng: &mut Lcg) -> String {
        match rng.below(8) {
            0 => "let key = sk-abc;".to_string(),
            1 => "pip install sk-learn and task-runner-xyz".to_string(),
            2 => format!("commit {}", rng.run("0123456789abcdef", 40)),
            3 => format!(
                "id {}-{}-4{}-a{}-{}",
                rng.run("0123456789abcdef", 8),
                rng.run("0123456789abcdef", 4),
                rng.run("0123456789abcdef", 3),
                rng.run("0123456789abcdef", 3),
                rng.run("0123456789abcdef", 12)
            ),
            4 => "ghp_short and gho_ and ghx_0123456789012345678901234567890123456789".to_string(),
            5 => "ASIAPACIFICREGIONCODES12345 and AKIA short".to_string(),
            6 => format!(
                "blob {}==",
                rng.run(
                    "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/",
                    44
                )
            ),
            _ => "Plain prose about tokens, keys and skills; nothing secret here.".to_string(),
        }
    }

    fn superset(seed: u64, runs: usize) -> (usize, usize) {
        let mut rng = Lcg(seed);
        let (mut tokens, mut benigns) = (0, 0);
        for run in 0..runs {
            // Several tokens and several look-alikes in one output, in random order.
            let mut expected = String::new();
            let mut input = String::new();
            for _ in 0..(1 + rng.below(6)) {
                let line = benign(&mut rng);
                input.push_str(&line);
                expected.push_str(&line);
                benigns += 1;
                let (tok, label) = token(&mut rng);
                let (left, right) = around(&mut rng);
                input.push_str(&format!("\n{left}{tok}{right}\n"));
                expected.push_str(&format!("\n{left}[REDACTED:{label}]{right}\n"));
                tokens += 1;
            }
            let out = masked(&input);
            assert_eq!(out, expected, "seed {seed} run {run}");
            // The benign-only half: no token, so the output is the input.
            let only: String = (0..4).map(|_| benign(&mut rng) + "\n").collect();
            assert_eq!(masked(&only), only, "seed {seed} run {run} benign");
            benigns += 4;
        }
        (tokens, benigns)
    }

    /// Seeds and runs per seed come from `CHELA_SUPERSET_SEEDS` (comma list) and
    /// `CHELA_SUPERSET_RUNS`, as in `chela-tools` `bash_progress`.
    #[test]
    fn superset_every_subset_token_is_masked_and_look_alikes_are_exact() {
        let seeds: Vec<u64> = std::env::var("CHELA_SUPERSET_SEEDS")
            .ok()
            .map(|v| v.split(',').filter_map(|s| s.trim().parse().ok()).collect())
            .unwrap_or_else(|| vec![11, 2027, 90_210, 4_000_001]);
        let runs: usize = std::env::var("CHELA_SUPERSET_RUNS")
            .ok()
            .and_then(|v| v.parse().ok())
            .unwrap_or(8);
        let results: Vec<_> = std::thread::scope(|scope| {
            let handles: Vec<_> = seeds
                .iter()
                .map(|seed| scope.spawn(move || superset(*seed, runs)))
                .collect();
            handles.into_iter().map(|h| h.join().unwrap()).collect()
        });
        let tokens: usize = results.iter().map(|r| r.0).sum();
        let benigns: usize = results.iter().map(|r| r.1).sum();
        eprintln!(
            "superset404: {} seeds x {runs} runs; tokens masked {tokens}, look-alikes kept {benigns}",
            seeds.len()
        );
        assert!(tokens > 50 && benigns > 50, "the run generated too little");
    }

    #[test]
    fn tool_result_masks_a_token_with_no_secret_configured() {
        let token = format!("ghp_{}", "J".repeat(36));
        let out = masked(&format!("{{\"token\": \"{token}\"}}\n"));
        assert!(!out.contains(&token), "{out}");
        assert!(out.contains("[REDACTED:github-token]"), "{out}");
    }

    #[test]
    fn tool_result_masks_a_pem_block_even_without_its_end_marker() {
        let body = "MIIEvQIBADANBgkqhkiG9w0BAQEFAASC".repeat(4);
        let out = masked(&format!("-----BEGIN PRIVATE KEY-----\n{body}"));
        assert_eq!(out, chela_transport::scrub::PEM_NO_END_MARKER);
    }

    #[test]
    fn tool_result_keeps_a_credential_free_source_file_byte_exact() {
        // What the model reads before an Edit: its `old_string` must still match.
        let source = [
            "// SHA 0123456789abcdef0123456789abcdef01234567",
            "const ID: &str = \"123e4567-e89b-42d3-a456-426614174000\";",
            "fn skill() { let sk = 1; } // task-runner-xyz, sk-abc, ghp_short",
            "let b64 = \"dGhpcyBpcyBub3QgYSBzZWNyZXQgdmFsdWUgYXQgYWxs==\";",
            "let url = \"https://user:pass@example.com/\"; // password=hunter2",
            "\ttab\r\n  trailing  ",
            "unicode caf\u{e9} \u{1f980}",
        ]
        .join("\n");
        assert_eq!(masked(&source), source);
        assert_eq!(masked(""), "");
    }

    #[test]
    fn tool_result_error_flag_and_ids_are_untouched() {
        let message = ConversationMessage::tool_result("tu_1", "grep", "oops", true);
        assert!(matches!(
            &message.blocks[0],
            ContentBlock::ToolResult { tool_use_id, tool_name, output, is_error: true }
                if tool_use_id == "tu_1" && tool_name == "grep" && output == "oops"
        ));
    }

    #[test]
    fn appended_tool_result_text_is_masked_too() {
        let token = format!("glpat-{}", "Q9".repeat(12));
        let mut message = ConversationMessage::tool_result("id", "bash", "ok\n", false);
        message.append_tool_result_text(&format!("[tests]\nkey {token}\n"));
        assert_eq!(
            result_output(&message),
            "ok\n[tests]\nkey [REDACTED:gitlab-token]\n"
        );
        // A message that is not a tool result is left alone.
        let mut user = ConversationMessage::user_text("hi");
        user.append_tool_result_text("more");
        assert_eq!(user, ConversationMessage::user_text("hi"));
    }

    #[test]
    fn display_scrub_is_not_narrowed_by_the_model_path_subset() {
        // The model path keeps heuristics; the display engine still masks them.
        let text = "password=hunter2hunter2";
        assert_eq!(masked(text), text);
        assert_ne!(chela_transport::scrub::pattern_scrub(text), text);
    }

    // ---- chela#404 round 3: superset over kinds x contexts, corpus, look-alikes -----------

    /// Repo sources that hold credential-shaped test literals, read as the model would.
    const R3_FILES: [(&str, &str); 4] = [
        (
            "scrub.rs",
            include_str!("../../chela-transport/src/scrub.rs"),
        ),
        ("redactor.rs", include_str!("redactor.rs")),
        ("session.rs", include_str!("session.rs")),
        (
            "monitor.rs",
            include_str!("../../chela-tools/src/monitor.rs"),
        ),
    ];

    #[test]
    fn r3_repo_sources_survive_tool_result_apart_from_masked_token_spans() {
        for (name, text) in R3_FILES {
            // Headers in test literals open blocks (round 7); defuse them so the token
            // accounting below stays about tokens.
            let text = &text.replace("-----BEGIN", "-----BEGIM");
            let out = masked(text);
            let markers = out.matches("[REDACTED:").count();
            // Every masked span is a whole token or a bounded key header; nothing else moves.
            let lost = text.len() as i64 - out.len() as i64 + 23 * markers as i64;
            assert!(
                lost.abs() < 600 * (markers as i64 + 1),
                "{name}: lost {lost} bytes, {markers} markers"
            );
            assert!(
                out.len() * 10 > text.len() * 9,
                "{name}: {} -> {}",
                text.len(),
                out.len()
            );
            assert!(
                out.ends_with(&text[text.len() - 8..]),
                "{name}: the tail of the file is intact"
            );
        }
    }

    fn r3_kinds(rng: &mut Lcg) -> Vec<(&'static str, String, String)> {
        let alnum_us = format!("{ALNUM}_");
        let alnum_dash = format!("{ALNUM}-_");
        let mut v = Vec::new();
        for o in ["ghp_", "gho_", "ghu_", "ghs_", "ghr_"] {
            v.push(("github-token", o.to_string(), rng.run(ALNUM, 36)));
        }
        v.push(("github-token", "github_pat_".into(), rng.run(&alnum_us, 70)));
        for o in ["glpat-", "glptt-", "gldt-", "glrt-"] {
            v.push(("gitlab-token", o.to_string(), rng.run(&alnum_dash, 24)));
        }
        for o in ["sk-", "sk-proj-", "sk-ant-api03-", "sk-svcacct-"] {
            v.push(("api-key", o.to_string(), rng.run(&alnum_dash, 50)));
        }
        v.push((
            "api-key",
            "sk-or-v1-".into(),
            rng.run("0123456789abcdef", 64),
        ));
        for o in ["xoxb-", "xoxp-", "xoxc-", "xoxe-", "xapp-"] {
            v.push((
                "slack-token",
                o.to_string(),
                format!("1-{}", rng.run("0123456789abcdef", 40)),
            ));
        }
        v.push(("aws-key-id", "AKIA".into(), rng.run(UPPER_DIGIT, 16)));
        v.push(("aws-key-id", "ASIA".into(), rng.run(UPPER_DIGIT, 16)));
        v
    }

    /// 25 contexts a token meets; the glued ones (a word character before the opener) are
    /// a documented non-goal and are not listed. `strict` kinds (sk-) skip the `.` contexts.
    type R3Context = (&'static str, bool, fn(&str) -> String);

    fn r3_contexts() -> Vec<R3Context> {
        vec![
            ("bare", false, |t| t.to_string()),
            ("json", false, |t| {
                format!("{{\"token\": \"{t}\", \"ok\": true}}")
            }),
            ("json-nl", false, |t| {
                format!("{{\"stdout\":\"line1\\n{t}\\nline3\"}}")
            }),
            ("json-tab", false, |t| {
                format!("{{\"stdout\":\"a\\t{t}\\tb\"}}")
            }),
            ("json-crlf", false, |t| {
                format!("{{\"stdout\":\"a\\r\\n{t}\\r\\n\"}}")
            }),
            ("json-in-json", false, |t| {
                format!("{{\"o\":\"{{\\\"t\\\":\\\"{t}\\\"}}\"}}")
            }),
            ("env", false, |t| {
                format!("HOME=/root\nGITHUB_TOKEN={t}\nPATH=/usr/bin")
            }),
            ("export-quoted", false, |t| format!("export API_KEY='{t}'")),
            ("userinfo", false, |t| {
                format!("https://x-access-token:{t}@github.com/o/r.git")
            }),
            ("query", false, |t| {
                format!("https://api.example.com/v1?access_token={t}&x=1")
            }),
            ("yaml", false, |t| {
                format!("github.com:\n    oauth_token: {t}\n    user: bob\n")
            }),
            ("curl", false, |t| {
                format!("curl -H 'Authorization: token {t}' https://x")
            }),
            ("bearer", false, |t| format!("Authorization: Bearer {t}")),
            ("crlf", false, |t| format!("a\r\n{t}\r\nb\r\n")),
            ("unicode", false, |t| {
                format!("\u{e9}{t}\u{e9} \u{1f980}{t}\u{1f980}")
            }),
            ("markdown", false, |t| {
                format!("`{t}`, **{t}**, <{t}>, [{t}]")
            }),
            ("ansi", false, |t| format!("\u{1b}[32m{t}\u{1b}[0m")),
            ("nul", false, |t| format!("a\0{t}\0b")),
            ("flag", false, |t| format!("--token={t} --other")),
            ("comma", false, |t| format!("{t},{t},{t}")),
            ("slash", false, |t| format!("/home/x/{t}/y")),
            ("dot", true, |t| format!("v1.{t}.v2")),
            ("tab-sep", false, |t| format!("k\t{t}\tz")),
            ("paren", false, |t| format!("f({t})")),
            ("eof", false, |t| format!("x {t}")),
        ]
    }

    fn r3_lookalike(rng: &mut Lcg) -> String {
        let (wn, tn) = (3 + rng.below(6) as usize, 20 + rng.below(20) as usize);
        let word = rng.run("abcdefghijklmnopqrstuvwxyz", wn);
        let tail = rng.run("abcdefghijklmnopqrstuvwxyz_", tn);
        match rng.below(8) {
            0 => format!("fn {word}ghs_{tail}() {{}}"),
            1 => format!("let {word}ghp_{tail} = 1;"),
            2 => format!("{word}ghr_{tail} {word}ghu_{tail}"),
            3 => format!("--sk-{}-{tail}", word),
            4 => format!(".sk-{word}-{tail} {{ color: red }}"),
            5 => format!("ghp_{}", "x".repeat(36)),
            6 => "AKIAIOSFODNN7EXAMPLE".to_string(),
            _ => format!("{word}_xoxb-{tail}-and-{tail}"),
        }
    }

    fn r3_superset(seed: u64, runs: usize) -> (usize, usize) {
        let mut rng = Lcg(seed);
        let (mut tokens, mut looks) = (0, 0);
        let contexts = r3_contexts();
        for run in 0..runs {
            for (label, opener, body) in r3_kinds(&mut rng) {
                let token = format!("{opener}{body}");
                let marker = format!("[REDACTED:{label}]");
                for (name, skip_strict, ctx) in &contexts {
                    if *skip_strict && label == "api-key" {
                        continue;
                    }
                    let want = ctx(&marker);
                    let input = ctx(&token);
                    assert_eq!(
                        masked(&input),
                        want,
                        "seed {seed} run {run} {opener} in {name}"
                    );
                    let mut appended =
                        ConversationMessage::tool_result("i", "bash", "head\n", false);
                    appended.append_tool_result_text(&input);
                    assert_eq!(
                        result_output(&appended),
                        format!("head\n{want}"),
                        "append {name}"
                    );
                    tokens += 1;
                }
            }
            let look: String = (0..6).map(|_| r3_lookalike(&mut rng) + "\n").collect();
            assert_eq!(masked(&look), look, "seed {seed} run {run} look-alikes");
            looks += 6;
        }
        (tokens, looks)
    }

    #[test]
    fn r3_superset_kinds_by_contexts_and_look_alikes() {
        let seeds: Vec<u64> = std::env::var("CHELA_SUPERSET_SEEDS")
            .ok()
            .map(|v| v.split(',').filter_map(|s| s.trim().parse().ok()).collect())
            .unwrap_or_else(|| vec![11, 2027, 90_210, 4_000_001, 777, 31_337]);
        let runs: usize = std::env::var("CHELA_SUPERSET_RUNS")
            .ok()
            .and_then(|v| v.parse().ok())
            .unwrap_or(2);
        let results: Vec<_> = std::thread::scope(|scope| {
            let handles: Vec<_> = seeds
                .iter()
                .map(|seed| scope.spawn(move || r3_superset(*seed, runs)))
                .collect();
            handles.into_iter().map(|h| h.join().unwrap()).collect()
        });
        let tokens: usize = results.iter().map(|r| r.0).sum();
        let looks: usize = results.iter().map(|r| r.1).sum();
        eprintln!("superset404-r3: {} seeds x {runs} runs; token contexts masked {tokens}, look-alikes kept {looks}", seeds.len());
        assert!(tokens > 1000 && looks > 20);
    }

    // ---- chela#404 round 4: PEM variants through tool_result and append ---------------------

    fn r4_variant(rng: &mut Lcg) -> (String, String, bool) {
        let prefixes = ["", "    ", "2026-12-24 INFO ", "> ", "  ", "\t", "[pod-1] "];
        let kinds = [
            "RSA PRIVATE KEY",
            "PRIVATE KEY",
            "PGP PRIVATE KEY BLOCK",
            "EC PRIVATE KEY",
            "OPENSSH PRIVATE KEY",
        ];
        let hdrs = [
            "",
            "Proc-Type: 4,ENCRYPTED\nDEK-Info: AES-128-CBC,0A1B2C3D\n",
            "Version: GnuPG v2\n",
        ];
        let prefix = prefixes[rng.below(prefixes.len() as u64) as usize];
        let kind = kinds[rng.below(kinds.len() as u64) as usize];
        let hdr = hdrs[rng.below(hdrs.len() as u64) as usize];
        let eol = if rng.below(2) == 0 { "\n" } else { "\r\n" };
        let lines = 1 + rng.below(160) as usize;
        let end = rng.below(2) == 0;
        let mut text = format!("build ok{eol}{prefix}-----BEGIN {kind}-----{eol}");
        for h in hdr.lines() {
            text.push_str(&format!("{prefix}{h}{eol}"));
        }
        for i in 0..lines {
            let body = rng.run(&format!("{ALNUM}+/"), 40);
            text.push_str(&format!("{prefix}MIIEJ9kQ{i:03}{body}{eol}"));
        }
        let start = format!("build ok{eol}{prefix}[REDACTED:private-key]");
        if end {
            text.push_str(&format!("{prefix}-----END {kind}-----{eol}after line{eol}"));
            (text, format!("{start}{eol}after line{eol}"), true)
        } else {
            let note = chela_transport::scrub::PEM_NO_END_MARKER;
            (text, start.replace("[REDACTED:private-key]", note), false)
        }
    }

    #[test]
    fn r4_superset_pem_variants_leak_no_body_and_keep_the_text_around() {
        let seeds: Vec<u64> = std::env::var("CHELA_SUPERSET_SEEDS")
            .ok()
            .map(|v| v.split(',').filter_map(|s| s.trim().parse().ok()).collect())
            .unwrap_or_else(|| vec![1001, 20_261_224, 99_991, 424_243, 7_777_777, 31_415_926]);
        let runs: usize = std::env::var("CHELA_SUPERSET_RUNS")
            .ok()
            .and_then(|v| v.parse().ok())
            .unwrap_or(40);
        let mut n = 0;
        for seed in seeds {
            let mut rng = Lcg(seed);
            for run in 0..runs {
                let (text, want, _) = r4_variant(&mut rng);
                assert_eq!(masked(&text), want, "seed {seed} run {run}");
                let mut m = ConversationMessage::tool_result("i", "bash", "head\n", false);
                m.append_tool_result_text(&text);
                assert_eq!(
                    result_output(&m),
                    format!("head\n{want}"),
                    "append seed {seed} run {run}"
                );
                n += 1;
            }
        }
        eprintln!("superset404-r4: {n} PEM variants masked");
        assert!(n >= 100);
    }

    #[test]
    fn r7_a_credential_free_source_with_a_pem_header_literal_withholds_the_rest_visibly() {
        let src = "const A: &str = \"-----BEGIN PRIVATE KEY-----\\n\";\nfn main() {\n    println!(\"hi\");\n}\nlet z = 1;\n";
        // Round 7: a source literal opens a block like any header; the rest is withheld, visibly.
        assert_eq!(
            masked(src),
            format!(
                "const A: &str = \"{}",
                chela_transport::scrub::PEM_NO_END_MARKER
            )
        );
    }

    // ---- chela#404 round 5: a header with trailing text is an open block ---------------------

    #[test]
    fn r5_a_header_with_trailing_text_leaks_no_body_through_tool_result_or_append() {
        let note = chela_transport::scrub::PEM_NO_END_MARKER;
        for suffix in [
            "$",
            "^M$",
            "\x1b[0m",
            "  # comment",
            " 2026-12-24T10:00:00Z",
            " ```",
            " (key)",
            ":",
        ] {
            for end in [true, false] {
                let mut text = format!("before\n-----BEGIN PRIVATE KEY-----{suffix}\n");
                for i in 0..6 {
                    text.push_str(&format!("MIIEJ9kQ{i:03}{}{suffix}\n", "Zz09".repeat(10)));
                }
                if end {
                    text.push_str(&format!("-----END PRIVATE KEY-----{suffix}\nafter\n"));
                }
                let want = if end {
                    format!("before\n[REDACTED:private-key]{suffix}\nafter\n")
                } else {
                    format!("before\n{note}")
                };
                assert_eq!(masked(&text), want, "{suffix:?} end={end}");
                let mut m = ConversationMessage::tool_result("i", "bash", "head\n", false);
                m.append_tool_result_text(&text);
                assert_eq!(
                    result_output(&m),
                    format!("head\n{want}"),
                    "append {suffix:?}"
                );
            }
        }
    }
}

#[cfg(test)]
mod image_tests {
    use super::*;

    const PNG: &str = "iVBORw0KGgoAAAANSUhEUg==";

    fn png() -> ToolImage {
        ToolImage::new(ImageMediaType::Png, PNG.to_string(), 16).unwrap()
    }

    #[test]
    fn new_refuses_sizes_over_the_cap_or_out_of_step() {
        let cap = ToolImage::MAX_BYTES;
        let at_cap = "A".repeat(ToolImage::MAX_BASE64_LEN);
        assert!(ToolImage::new(ImageMediaType::Png, at_cap.clone(), cap).is_some());
        assert!(ToolImage::new(ImageMediaType::Png, at_cap, cap + 1).is_none());
        assert!(ToolImage::new(ImageMediaType::Png, PNG.to_string(), 15).is_none());
        assert!(ToolImage::new(ImageMediaType::Png, PNG.to_string(), 18).is_some());
    }

    #[test]
    fn media_types_are_an_allowlist() {
        assert_eq!(
            ImageMediaType::from_mime("IMAGE/WEBP"),
            Some(ImageMediaType::Webp)
        );
        assert_eq!(ImageMediaType::from_mime("image/svg+xml"), None);
        assert_eq!(ImageMediaType::Jpeg.short(), "jpeg");
    }

    #[test]
    fn a_resumed_user_picture_is_only_a_placeholder() {
        let mut message = ConversationMessage::user_text("look");
        message.blocks.push(ContentBlock::Image(png()));
        let mut session = Session::new();
        session.push(message);
        let json = session.to_json();
        assert!(!json.render().contains(PNG));
        let resumed = Session::from_json(&json).unwrap();
        assert_eq!(
            resumed.messages[0].plain_text(),
            "look\n[image: png, 16 bytes]"
        );
        assert!(resumed.messages[0]
            .blocks
            .iter()
            .all(|block| matches!(block, ContentBlock::Text { .. })));
    }

    #[test]
    fn an_image_is_never_written_shown_or_debug_printed() {
        let mut message = ConversationMessage::tool_result("t1", "mcp__s__shot", "x", false);
        message.attach_tool_images(vec![png()]);
        assert!(matches!(message.blocks[1], ContentBlock::Image(_)));
        let json = message.to_json().render();
        assert!(!json.contains(PNG), "{json}");
        assert_eq!(message.plain_text(), "mcp__s__shot x");
        assert!(!format!("{message:?}").contains(PNG));
        let loaded = ConversationMessage::from_json(&JsonValue::parse(&json).unwrap()).unwrap();
        assert_eq!(loaded.blocks.len(), 1);
        let block = ContentBlock::Image(png()).to_json().render();
        assert!(block.contains("[image: png, 16 bytes]") && !block.contains(PNG));
        assert_eq!(png().data_url(), format!("data:image/png;base64,{PNG}"));
    }

    #[test]
    fn an_image_is_dropped_with_its_unmatched_result() {
        let mut orphan = ConversationMessage::tool_result("gone", "mcp__s__shot", "x", false);
        orphan.attach_tool_images(vec![png()]);
        let mut messages = vec![orphan];
        assert_eq!(crate::compaction::drop_unmatched_results(&mut messages), 1);
        assert!(messages.is_empty(), "{messages:?}");
    }

    #[test]
    fn an_error_result_takes_no_images() {
        let mut message = ConversationMessage::tool_result("t1", "mcp__s__shot", "x", true);
        message.attach_tool_images(vec![png()]);
        assert_eq!(message.blocks.len(), 1);
        let mut text = ConversationMessage::user_text("hi");
        text.attach_tool_images(vec![png()]);
        assert_eq!(text.blocks.len(), 1);
    }
}
