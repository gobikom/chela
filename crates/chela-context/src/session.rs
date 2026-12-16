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
}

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
    pub fn push(&mut self, mut message: ConversationMessage) -> u64 {
        let id = self.next_id.max(1);
        message.id = id;
        self.next_id = id.saturating_add(1);
        self.messages.push(message);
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
                output: output.into(),
                is_error,
            }],
            usage: None,
            origin: MessageOrigin::Prompt,
            mail_ids: Vec::new(),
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
            .map(ContentBlock::plain_text)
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
            JsonValue::Array(self.blocks.iter().map(ContentBlock::to_json).collect()),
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
        JsonValue::Object(object)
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
        Ok(Self {
            id,
            role,
            blocks,
            usage,
            origin,
            mail_ids,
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
}
