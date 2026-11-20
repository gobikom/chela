//! OpenAI Responses API streaming client for the ChatGPT/Codex subscription
//! path (chela#222).
//!
//! The Codex subscription endpoint (`chatgpt.com/backend-api/codex/responses`)
//! speaks the OpenAI **Responses API**, not Chat Completions — the wire shapes
//! differ enough that none of `openai.rs`'s conversion helpers are reused:
//!
//! | Aspect | Chat Completions (`openai.rs`) | Responses API (here) |
//! |--------|-------------------------------|----------------------|
//! | body history | `messages: [{role, content}]` | `input: [{...typed items}]` |
//! | tool schema | nested under `"function"` | flat `{type,name,description,parameters}` |
//! | SSE framing | `data:` only | `event:` + `data:` |
//! | completion | `data: [DONE]` | `event: response.completed` |
//!
//! Constraints of the subscription endpoint: `store: false` is REQUIRED
//! (400 otherwise), and `max_output_tokens` / `previous_response_id` are
//! REJECTED (400 "Unsupported parameter") — neither is ever sent.
//!
//! Every request also carries a per-process cache-routing key (chela#905):
//! `prompt_cache_key` in the body and the same value as the `session_id`
//! header, from [`session_cache_key`], so one chela session sticks to one
//! prompt-cache shard instead of re-billing the whole context on a miss.

use std::io::Write;
use std::sync::OnceLock;
use std::time::Duration;

use chela_kernel::{AssistantEvent, TokenUsage};
use reqwest::header::{HeaderMap, HeaderValue, AUTHORIZATION, CONTENT_TYPE};
use serde_json::{json, Value};

use chela_context::redactor::SecretRedactor;

use crate::error::ApiError;
use crate::secret::Credential;
use crate::types::ToolDefinition;

const DEFAULT_BASE_URL: &str = "https://chatgpt.com/backend-api/codex/responses";
const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
const READ_TIMEOUT: Duration = Duration::from_secs(120);
const MODEL_PREFIX: &str = "chatgpt-codex/";

/// Process-wide cache-routing key for every Responses API request
/// (chela#905). One interactive chela process is one session, and every
/// Codex client in the process (primary, `--fallback` / `/model`
/// candidates, credential-reloaded) is a `ChatGptCodexRuntimeClient`
/// reading this value, so all of them present the same key without extra
/// plumbing — that is the whole point of keeping it process-global rather
/// than per client.
static SESSION_CACHE_KEY: OnceLock<String> = OnceLock::new();

/// The cache-routing key for this process: random, non-empty, at most 64
/// characters, `[A-Za-z0-9_-]` only (valid as both a JSON string and an
/// HTTP header value), and constant for the life of the process. It holds
/// no account id, path or secret — it is drawn from `/dev/urandom` and
/// routes nothing but OpenAI's prompt-cache shard selection (chela#905).
#[must_use]
pub fn session_cache_key() -> &'static str {
    SESSION_CACHE_KEY.get_or_init(|| match crate::oauth::generate_state() {
        Ok(key) => key,
        Err(e) => {
            let _ = writeln!(
                std::io::stderr(),
                "[chatgpt-codex] warning: /dev/urandom unavailable ({e}); \
                 prompt cache key uses a weaker fallback"
            );
            fallback_cache_key()
        }
    })
}

/// `/dev/urandom`-unavailable fallback: a `RandomState`-seeded hash over
/// the pid and clock nanos. Still per-process and header-safe, just less
/// uniformly random (chela#905 FAILURE_MODES).
fn fallback_cache_key() -> String {
    use std::collections::hash_map::RandomState;
    use std::hash::{BuildHasher, Hash, Hasher};
    use std::time::{SystemTime, UNIX_EPOCH};
    let mut hasher = RandomState::new().build_hasher();
    std::process::id().hash(&mut hasher);
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.subsec_nanos())
        .unwrap_or_default()
        .hash(&mut hasher);
    format!("chela-{:016x}{:08x}", hasher.finish(), std::process::id())
}

/// Streaming client for the ChatGPT/Codex Responses API.
pub struct ResponsesApiClient {
    http: reqwest::Client,
    access_token: Credential,
    base_url: String,
    account_id: String,
    redactor: Option<SecretRedactor>,
}

/// A fully-built Responses API request body.
#[derive(Debug, Clone)]
pub struct ResponsesApiRequest {
    /// Routing-prefixed model (`chatgpt-codex/gpt-5.5`) — stripped to the
    /// wire model id by [`wire_model`] before serialisation.
    pub model: String,
    pub input: Vec<Value>,
    pub tools: Vec<Value>,
    /// chela#905: cache-routing key; same for every request in a process.
    /// Sent as body `prompt_cache_key` and header `session_id` on every
    /// request — a keyless request is unrepresentable (chela#920 R1 M2).
    pub prompt_cache_key: String,
}

impl ResponsesApiRequest {
    pub fn redact_secrets(&mut self, redactor: &SecretRedactor) {
        if redactor.is_empty() {
            return;
        }
        for item in &mut self.input {
            redactor.redact_value(item, &["content", "text", "output"]);
        }
    }
}

impl ResponsesApiClient {
    pub fn new(access_token: Credential, account_id: String) -> Self {
        let http = reqwest::Client::builder()
            .connect_timeout(CONNECT_TIMEOUT)
            .read_timeout(READ_TIMEOUT)
            .build()
            .unwrap_or_else(|e| panic!("could not build HTTP client: {e}"));
        Self {
            http,
            access_token,
            base_url: DEFAULT_BASE_URL.to_string(),
            account_id,
            redactor: None,
        }
    }

    pub fn with_base_url(mut self, url: impl Into<String>) -> Self {
        self.base_url = url.into();
        self
    }

    #[must_use]
    pub fn with_redactor(mut self, redactor: SecretRedactor) -> Self {
        self.redactor = Some(redactor);
        self
    }

    /// chela#825: exposes the configured redactor — read back by the runtime
    /// `has_redactor` override and by the carry tests for `build_bare_client`.
    #[must_use]
    pub fn redactor(&self) -> Option<&SecretRedactor> {
        self.redactor.as_ref()
    }

    /// Stream a Responses API call, collecting all chunks into
    /// [`AssistantEvent`]s. Returns the events and whether the server
    /// signalled completion (`response.completed`).
    pub async fn stream(
        &self,
        request: &ResponsesApiRequest,
    ) -> Result<(Vec<AssistantEvent>, bool), ApiError> {
        // A bare routing prefix (`chatgpt-codex/`) strips to an empty wire
        // model — reject it here rather than sending `"model": ""` and
        // relying on the server's 400 (plan edge case, chela#222). Kept
        // before any header work so this error always surfaces first.
        if wire_model(&request.model).is_empty() {
            return Err(ApiError::Auth(format!(
                "model {:?} has no model id after the routing prefix",
                request.model
            )));
        }

        let headers = self.request_headers(request)?;

        let effective_request;
        let req_ref = if let Some(ref redactor) = self.redactor {
            if !redactor.is_empty() {
                effective_request = {
                    let mut r = request.clone();
                    r.redact_secrets(redactor);
                    r
                };
                &effective_request
            } else {
                request
            }
        } else {
            request
        };
        let body = serde_json::to_string(&build_body(req_ref)).map_err(ApiError::Json)?;

        let response = self
            .http
            .post(&self.base_url)
            .headers(headers)
            .body(body)
            .send()
            .await
            .map_err(ApiError::Http)?;

        let status = response.status();
        if !status.is_success() {
            let retry_after = crate::error::retry_after_from_headers(response.headers());
            // chela#901: a decode failure silently became an empty body,
            // starving `parse_error_code` of the real error text.
            let body_text = response.text().await.unwrap_or_else(|decode_error| {
                let _ = writeln!(
                    std::io::stderr(),
                    "[chela] WARNING: failed to decode {status} response body: {decode_error}"
                );
                String::new()
            });
            let code = crate::error::parse_error_code(&body_text);
            return Err(ApiError::Api {
                status,
                error_type: None,
                message: Some(body_text.clone()),
                body: body_text,
                retryable: status.is_server_error(),
                provider: Some("codex".to_string()),
                rate_limit: Box::new(crate::error::RateLimitInfo { code, retry_after }),
            });
        }

        // SSE: split on blank-line boundaries with a byte buffer so a UTF-8
        // sequence split across chunks cannot corrupt a frame.
        let mut buffer = Vec::new();
        let mut events = Vec::new();
        let mut tool_calls: Vec<PendingCall> = Vec::new();
        let mut completed = false;
        // First server-side error event seen (response.failed/error/incomplete):
        // reported after the loop so the user sees the CAUSE, not just a
        // generic "may be truncated" warning (multi-agent review R2).
        let mut stream_error: Option<String> = None;
        let mut stream = response.bytes_stream();

        use futures_util::StreamExt;
        while let Some(result) = stream.next().await {
            let bytes = result.map_err(ApiError::Http)?;
            buffer.extend_from_slice(&bytes);

            while let Some((pos, sep_len)) = next_sse_boundary(&buffer) {
                let frame: Vec<u8> = buffer.drain(..pos + sep_len).collect();
                let frame_text = String::from_utf8_lossy(&frame);
                parse_sse_frame(
                    &frame_text,
                    &mut events,
                    &mut tool_calls,
                    &mut completed,
                    &mut stream_error,
                );
            }
        }

        flush_tool_calls(tool_calls, &mut events, &mut std::io::stderr());
        events.push(AssistantEvent::MessageStop);

        if let Some(reason) = stream_error {
            return Err(ApiError::Api {
                status: reqwest::StatusCode::BAD_GATEWAY,
                error_type: Some("responses_stream_error".to_string()),
                message: Some(reason.clone()),
                body: reason,
                retryable: false,
                provider: Some("codex".to_string()),
                rate_limit: Box::new(crate::error::RateLimitInfo::default()),
            });
        }

        Ok((events, completed))
    }

    /// Build the request headers. Pure in everything but the credential —
    /// testable without a network. Built from the ORIGINAL request (not the
    /// redacted clone): both carry the same `prompt_cache_key`, but the
    /// header must not depend on redaction being configured (chela#905).
    fn request_headers(&self, request: &ResponsesApiRequest) -> Result<HeaderMap, ApiError> {
        let mut headers = HeaderMap::new();
        headers.insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));
        let mut auth_value =
            HeaderValue::from_str(&format!("Bearer {}", self.access_token.expose_secret()))
                .map_err(|_| {
                    ApiError::Auth(
                        "the credential for the Authorization header cannot be sent as \
                         an HTTP header value (its value is deliberately not reported)"
                            .to_string(),
                    )
                })?;
        auth_value.set_sensitive(true);
        headers.insert(AUTHORIZATION, auth_value);
        headers.insert(
            "chatgpt-account-id",
            HeaderValue::from_str(&self.account_id).map_err(|_| {
                ApiError::Auth("chatgpt-account-id is not a valid header value".to_string())
            })?,
        );
        headers.insert("originator", HeaderValue::from_static("pi"));
        headers.insert(
            "OpenAI-Beta",
            HeaderValue::from_static("responses=experimental"),
        );
        let key = &request.prompt_cache_key;
        headers.insert(
            "session_id",
            HeaderValue::from_str(key).map_err(|error| ApiError::InvalidRequestHeader {
                header: "session_id",
                reason: format!(
                    "prompt cache key of {} bytes failed header validation: {error}",
                    key.len()
                ),
            })?,
        );
        Ok(headers)
    }
}

/// Strip the routing prefix — the server wants the bare model id.
#[must_use]
pub fn wire_model(model: &str) -> &str {
    model.strip_prefix(MODEL_PREFIX).unwrap_or(model)
}

/// Build the request body. `store: false` is pinned for the subscription
/// endpoint; `max_output_tokens`/`previous_response_id` are never included.
#[must_use]
pub fn build_body(request: &ResponsesApiRequest) -> Value {
    let mut body = json!({
        "model": wire_model(&request.model),
        "input": request.input,
        "stream": true,
        "store": false,
    });
    if !request.tools.is_empty() {
        body["tools"] = Value::Array(request.tools.clone());
    }
    body["prompt_cache_key"] = Value::String(request.prompt_cache_key.clone());
    body
}

/// Responses-API tool schema — FLAT, not nested under a `"function"` key
/// (the shape Chat Completions uses). Do NOT reuse `tools_to_openai`.
#[must_use]
pub fn tools_to_responses(tools: &[ToolDefinition]) -> Vec<Value> {
    tools
        .iter()
        .map(|tool| {
            json!({
                "type": "function",
                "name": tool.name,
                "description": tool.description.clone().unwrap_or_default(),
                "parameters": tool.input_schema,
            })
        })
        .collect()
}

/// Convert chela conversation messages to the Responses API `input` array.
///
/// Tool calls and results map to TYPED items (`function_call` /
/// `function_call_output`) that preserve `call_id` — a flat `{role, content}`
/// history would drop the ids and break multi-turn tool loops.
#[must_use]
pub fn messages_to_responses_input(
    system: Option<&str>,
    messages: &[chela_context::ConversationMessage],
    task_state: Option<&str>,
) -> Vec<Value> {
    use chela_context::{ContentBlock, MessageRole};

    let mut input = Vec::new();
    if let Some(system) = system {
        if !system.is_empty() {
            input.push(json!({ "role": "system", "content": system }));
        }
    }

    for message in messages {
        let role = match message.role {
            MessageRole::User => "user",
            MessageRole::Assistant => "assistant",
            MessageRole::System => "system",
            MessageRole::Tool => "tool",
        };
        for block in &message.blocks {
            match block {
                ContentBlock::Text { text } => {
                    input.push(json!({ "role": role, "content": text }));
                }
                ContentBlock::ToolUse {
                    id,
                    name,
                    input: tool_input,
                } => {
                    input.push(json!({
                        "type": "function_call",
                        "call_id": id,
                        "name": name,
                        "arguments": tool_input,
                    }));
                }
                ContentBlock::ToolResult {
                    tool_use_id,
                    output,
                    ..
                } => {
                    input.push(json!({
                        "type": "function_call_output",
                        "call_id": tool_use_id,
                        "output": output,
                    }));
                }
            }
        }
    }
    // chela#862: the control plane follows all cached session items, including tool output.
    if let Some(state) = task_state {
        input.push(json!({ "role": "user", "content": chela_kernel::wrap_task_state(state) }));
    }
    input
}

/// Parse one SSE frame (`event:` + `data:` lines) into events.
/// Next SSE frame boundary: `\n\n` OR `\r\n\r\n`, whichever comes first.
///
/// Mirrors `sse::SseParser::next_frame` (the crate's own battle-tested
/// splitter) — the first version here handled only `\n\n`, so a CRLF-speaking
/// proxy would never split a frame and the whole stream would parse as one
/// blob (multi-agent review R2).
fn next_sse_boundary(buffer: &[u8]) -> Option<(usize, usize)> {
    buffer
        .windows(2)
        .position(|window| window == b"\n\n")
        .map(|position| (position, 2))
        .or_else(|| {
            buffer
                .windows(4)
                .position(|window| window == b"\r\n\r\n")
                .map(|position| (position, 4))
        })
}

type PendingCall = (String, String, String, String, bool); // call ID, item ID, name, input, filled by done

fn flush_tool_calls(
    calls: Vec<PendingCall>,
    events: &mut Vec<AssistantEvent>,
    warnings: &mut impl Write,
) {
    for (id, _, name, input, _) in calls {
        if input.is_empty() {
            let _ = writeln!(
                warnings,
                "[chatgpt-codex] warning: tool call {id:?} ({name:?}) has no recovered arguments"
            );
        }
        events.push(AssistantEvent::ToolUse { id, name, input });
    }
}

fn parse_sse_frame(
    frame: &str,
    events: &mut Vec<AssistantEvent>,
    tool_calls: &mut Vec<PendingCall>,
    completed: &mut bool,
    stream_error: &mut Option<String>,
) {
    parse_sse_frame_with_warnings(
        frame,
        events,
        tool_calls,
        completed,
        stream_error,
        &mut std::io::stderr(),
    );
}

fn parse_sse_frame_with_warnings(
    frame: &str,
    events: &mut Vec<AssistantEvent>,
    tool_calls: &mut Vec<PendingCall>,
    completed: &mut bool,
    stream_error: &mut Option<String>,
    warnings: &mut impl Write,
) {
    // `strip_prefix("event:")` + `.trim()` (not the exact "event: " literal)
    // so `event:foo`, `event:\tfoo` and a trailing `\r` left by a
    // CRLF-delimited stream all parse the same as `event: foo` — the same
    // normalization `sse::parse_frame` performs on the Anthropic wire
    // (multi-agent review R2).
    let mut event_type = "";
    let mut data_line: Option<&str> = None;
    for line in frame.lines() {
        let line = line.trim();
        if let Some(rest) = line.strip_prefix("event:") {
            event_type = rest.trim();
        } else if let Some(rest) = line.strip_prefix("data:") {
            data_line = Some(rest.trim_start());
        }
    }

    let Some(data) = data_line else { return };
    if data.trim() == "[DONE]" {
        return;
    }
    let Ok(value) = serde_json::from_str::<Value>(data) else {
        // A corrupted frame used to reduce the response silently; log it so
        // truncation has a visible cause (multi-agent review R2).
        eprintln!(
            "[chatgpt-codex] warning: discarding non-JSON SSE frame \
             (event {event_type:?}, {n} bytes)",
            n = data.len()
        );
        return;
    };

    match event_type {
        "response.output_text.delta" => {
            if let Some(delta) = value.get("delta").and_then(Value::as_str) {
                if !delta.is_empty() {
                    events.push(AssistantEvent::TextDelta(delta.to_string()));
                }
            }
        }
        "response.output_item.added" => {
            if let Some(item) = value.get("item") {
                if item.get("type").and_then(Value::as_str) == Some("function_call") {
                    let (Some(call_id), Some(name)) = (
                        item.get("call_id").and_then(Value::as_str),
                        item.get("name").and_then(Value::as_str),
                    ) else {
                        eprintln!(
                            "[chatgpt-codex] warning: function_call output item missing \
                             call_id or name — skipping malformed item"
                        );
                        return;
                    };
                    // Store BOTH call_id and item.id — the delta events
                    // key by item_id (item.id), not call_id.
                    let item_id = item
                        .get("id")
                        .and_then(Value::as_str)
                        .unwrap_or("")
                        .to_string();
                    tool_calls.push((
                        call_id.to_string(),
                        item_id,
                        name.to_string(),
                        String::new(),
                        false,
                    ));
                }
            }
        }
        "response.output_item.done" => {
            let item = &value["item"];
            if item["type"].as_str() != Some("function_call") {
                return;
            }
            let [Some(call), Some(id), Some(name)] =
                ["call_id", "id", "name"].map(|key| item[key].as_str().filter(|s| !s.is_empty()))
            else {
                return;
            };
            // Match every identity field before considering argument recovery.
            let mut matches = tool_calls
                .iter_mut()
                .filter(|(c, i, n, _, _)| c == call && i == id && n == name);
            let Some((_, _, _, input, filled)) =
                matches.next().filter(|_| matches.next().is_none())
            else {
                return;
            };
            if !input.is_empty() {
                return;
            }
            if let Some(args) = item["arguments"]
                .as_str()
                .filter(|args| serde_json::from_str::<serde_json::Map<_, _>>(args).is_ok())
            {
                input.push_str(args);
                *filled = true;
            } else {
                let _ = writeln!(std::io::stderr(), "[chatgpt-codex] warning: output_item.done for {call:?} has no valid arguments object");
            }
        }
        "response.function_call_arguments.delta" => {
            if let Some(delta) = value.get("delta").and_then(Value::as_str) {
                // Key by the event's own item_id/call_id when present: interleaved
                // PARALLEL tool calls must not have arguments appended to
                // whichever call happens to be last (multi-agent review R2).
                // The un-keyed fallback applies only when exactly one call is
                // open — ambiguous deltas are dropped with a warning, never
                // guessed at.
                let key = value
                    .pointer("/item_id")
                    .or_else(|| value.pointer("/call_id"))
                    .and_then(Value::as_str);
                // Match against both call_id AND item_id stored at
                // output_item.added — deltas key by item_id while the
                // tool call is registered by call_id.
                let idx = if let Some(k) = key {
                    tool_calls
                        .iter()
                        .position(|(call_id, item_id, ..)| call_id == k || item_id == k)
                        .or(if tool_calls.len() == 1 { Some(0) } else { None })
                } else if tool_calls.len() == 1 {
                    Some(0)
                } else {
                    None
                };
                match idx.and_then(|i| tool_calls.get_mut(i)) {
                    Some((id, _, _, _, true)) => {
                        let _ = writeln!(warnings, "[chatgpt-codex] warning: ignoring argument delta after completion filled tool call {id:?}");
                    }
                    Some((_, _, _, input, false)) => input.push_str(delta),
                    None => eprintln!(
                        "[chatgpt-codex] warning: function_call argument delta could not \
                         be attributed to an open call ({n} open) — dropped",
                        n = tool_calls.len()
                    ),
                }
            }
        }
        "response.failed" | "error" | "response.incomplete" => {
            // Server-side failures (quota, content policy, 5xx surfaced as
            // events) MUST NOT vanish into `_ => {}`: the user would see only
            // a generic "may be truncated" warning with the cause discarded
            // (multi-agent review R2). Extract and surface the reason.
            let reason = value
                .pointer("/response/error/message")
                .or_else(|| value.pointer("/error/message"))
                .or_else(|| value.pointer("/error"))
                .or_else(|| value.get("message"))
                .and_then(Value::as_str)
                .unwrap_or("no message in error event");
            let code = value
                .pointer("/response/error/code")
                .or_else(|| value.pointer("/error/code"))
                .and_then(Value::as_str)
                .unwrap_or(event_type);
            eprintln!("[chatgpt-codex] stream error event ({code}): {reason}");
            if stream_error.is_none() {
                *stream_error = Some(format!("{event_type} ({code}): {reason}"));
            }
        }
        "response.completed" => {
            *completed = true;
            if let Some(usage) = value.pointer("/response/usage") {
                let input_tokens = usage
                    .get("input_tokens")
                    .and_then(Value::as_u64)
                    .unwrap_or(0);
                let output_tokens = usage
                    .get("output_tokens")
                    .and_then(Value::as_u64)
                    .unwrap_or(0);
                let cached = usage
                    .pointer("/input_tokens_details/cached_tokens")
                    .and_then(Value::as_u64)
                    .unwrap_or(0);
                // Canonical input is the UNCACHED portion, matching the
                // Anthropic-side semantics (cached reads are reported
                // separately, not double-counted as fresh input).
                events.push(AssistantEvent::Usage(TokenUsage {
                    input_tokens: input_tokens.saturating_sub(cached) as u32,
                    output_tokens: output_tokens as u32,
                    cache_creation_input_tokens: 0,
                    cache_read_input_tokens: cached as u32,
                }));
            }
        }
        _ => {}
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use chela_context::{ContentBlock, ConversationMessage, MessageRole};

    /// chela#651 P1d-2 B18 (Responses): a plan note after a tool batch is its own
    /// `user` input item after the `function_call_output`, never part of it.
    #[test]
    fn a_plan_note_after_tool_results_is_its_own_user_item() {
        let messages = vec![
            ConversationMessage::assistant(vec![ContentBlock::ToolUse {
                id: "t1".into(),
                name: "read_file".into(),
                input: "{}".into(),
            }]),
            ConversationMessage::tool_result("t1", "read_file", "contents", false),
            ConversationMessage::user_text(
                "[plan] plan-1-a: the user cancelled the plan; stop executing its steps.",
            ),
        ];
        let input = messages_to_responses_input(None, &messages, None);
        assert_eq!(input.len(), 3, "{input:?}");
        assert_eq!(input[1]["type"], "function_call_output");
        assert_eq!(
            input[2],
            serde_json::json!({"role": "user", "content": "[plan] plan-1-a: the user cancelled the plan; stop executing its steps."})
        );
    }

    fn tool_definition() -> ToolDefinition {
        ToolDefinition {
            name: "get_weather".into(),
            description: Some("Get weather".into()),
            input_schema: serde_json::json!({
                "type": "object",
                "properties": { "city": { "type": "string" } },
                "required": ["city"],
            }),
        }
    }

    fn message(role: MessageRole, blocks: Vec<ContentBlock>) -> ConversationMessage {
        ConversationMessage {
            id: 0,
            role,
            blocks,
            usage: None,
        }
    }

    #[test]
    fn wire_model_strips_prefix() {
        assert_eq!(wire_model("chatgpt-codex/gpt-5.5"), "gpt-5.5");
        assert_eq!(wire_model("gpt-5.5"), "gpt-5.5");
    }

    #[test]
    fn tools_to_responses_flat_schema() {
        let tools = vec![tool_definition()];
        let out = tools_to_responses(&tools);
        assert_eq!(out.len(), 1);
        // FLAT shape — the "function" key must NOT exist.
        assert!(out[0].get("function").is_none());
        assert_eq!(out[0]["type"], "function");
        assert_eq!(out[0]["name"], "get_weather");
        assert_eq!(out[0]["description"], "Get weather");
        assert_eq!(
            out[0]["parameters"],
            serde_json::json!({
                "type": "object",
                "properties": { "city": { "type": "string" } },
                "required": ["city"],
            })
        );
    }

    #[test]
    fn build_body_pins_store_false_and_strips_model() {
        let request = ResponsesApiRequest {
            model: "chatgpt-codex/gpt-5.5".into(),
            input: vec![json!({ "role": "user", "content": "hi" })],
            tools: vec![],
            prompt_cache_key: "k".to_string(),
        };
        let body = build_body(&request);
        assert_eq!(body["model"], "gpt-5.5");
        assert_eq!(body["store"], false);
        assert_eq!(body["stream"], true);
        assert!(body.get("max_output_tokens").is_none());
        assert!(body.get("previous_response_id").is_none());
    }

    fn request_with_key(key: &str) -> ResponsesApiRequest {
        ResponsesApiRequest {
            model: "chatgpt-codex/gpt-5.5".into(),
            input: vec![json!({ "role": "user", "content": "hi" })],
            tools: vec![],
            prompt_cache_key: key.to_string(),
        }
    }

    #[test]
    fn build_body_sets_prompt_cache_key() {
        let body = build_body(&request_with_key("k"));
        assert_eq!(body["prompt_cache_key"], "k");
        // Everything else unchanged.
        assert_eq!(body["store"], false);
        assert_eq!(body["stream"], true);
        assert_eq!(body["model"], "gpt-5.5");
    }

    #[test]
    fn session_cache_key_is_stable_and_header_safe() {
        let first = session_cache_key();
        let second = session_cache_key();
        assert!(std::ptr::eq(first, second), "same &'static str");
        assert_eq!(first, second);
        assert!(!first.is_empty());
        assert!(first.len() <= 64, "len {first} = {}", first.len());
        HeaderValue::from_str(first).expect("header-safe");
        assert!(
            first
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_'),
            "base64url alphabet only: {first}"
        );
    }

    #[test]
    fn fallback_cache_key_is_stable_in_shape_and_header_safe() {
        let key = fallback_cache_key();
        assert!(!key.is_empty());
        assert!(key.len() <= 64, "len {key} = {}", key.len());
        HeaderValue::from_str(&key).expect("header-safe");
        assert!(key.starts_with("chela-"), "{key}");
        assert!(
            key.chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_'),
            "header-safe alphabet: {key}"
        );
    }

    #[test]
    fn request_headers_carry_session_id_matching_body_key() {
        let client = ResponsesApiClient::new(Credential::new("token"), "account".to_string());
        let request = request_with_key("k");
        let headers = client.request_headers(&request).expect("headers");
        let body = build_body(&request);
        assert_eq!(
            headers.get("session_id").map(HeaderValue::as_ref),
            Some(b"k".as_ref()),
        );
        assert_eq!(body["prompt_cache_key"], "k");
        // `Authorization` stays sensitive; the routing key is NOT sensitive.
        let auth = headers.get(AUTHORIZATION).expect("auth header");
        assert!(auth.is_sensitive());
        assert!(!headers
            .get("session_id")
            .expect("session_id")
            .is_sensitive());
    }

    #[test]
    fn invalid_session_id_header_is_not_an_auth_failure() {
        // chela#920 R1 M1: a locally-generated key that fails header
        // validation is a chela-side defect, not a credential problem —
        // the error must not route to the auth/exit-3 path.
        let client = ResponsesApiClient::new(Credential::new("token"), "account".to_string());
        let request = request_with_key("bad\nkey");
        let error = client
            .request_headers(&request)
            .expect_err("invalid header value must be rejected");
        assert!(
            matches!(error, ApiError::InvalidRequestHeader { .. }),
            "got: {error:?}"
        );
        assert!(!error.is_auth_failure());
        let message = error.to_string();
        assert!(
            message.contains("session_id"),
            "message must name the header: {message}"
        );
        assert!(
            message.contains(&request.prompt_cache_key.len().to_string()),
            "message must name the key length: {message}"
        );
        assert!(
            !message.contains("auth"),
            "message must not present as an auth error: {message}"
        );
    }

    #[test]
    fn redaction_keeps_prompt_cache_key() {
        let redactor = SecretRedactor::new(&std::collections::HashMap::from([(
            "GH_TOKEN".to_string(),
            "ghp_nevermatch123456".to_string(),
        )]));
        let mut request = request_with_key("abc-def_123");
        request.redact_secrets(&redactor);
        assert_eq!(request.prompt_cache_key, "abc-def_123");
        assert_eq!(build_body(&request)["prompt_cache_key"], "abc-def_123");
    }

    #[test]
    fn responses_input_task_state_last_and_prefix_stable() {
        let user = [ConversationMessage::user_text("go")];
        let plain = messages_to_responses_input(Some("sys"), &user, None);
        let first = messages_to_responses_input(Some("sys"), &user, Some("[ ] AC1"));
        let second = messages_to_responses_input(Some("sys"), &user, Some("[x] AC1"));
        assert_eq!(first[..plain.len()], plain);
        assert_eq!(first[..first.len() - 1], second[..second.len() - 1]);
        assert_eq!(first.last().unwrap()["role"], "user");
        assert!(first.last().unwrap()["content"]
            .as_str()
            .unwrap()
            .starts_with("[chela control plane:"));
        assert_eq!(
            first.last().unwrap()["content"],
            chela_kernel::wrap_task_state("[ ] AC1")
        );
        assert_eq!(
            second.last().unwrap()["content"],
            chela_kernel::wrap_task_state("[x] AC1")
        );
        let tool = [ConversationMessage::tool_result("t1", "bash", "ok", false)];
        let with_tool = messages_to_responses_input(None, &tool, Some("state"));
        assert_eq!(with_tool[0]["type"], "function_call_output");
        assert_eq!(with_tool[1]["role"], "user");
        assert_eq!(
            messages_to_responses_input(None, &[], Some("state")).len(),
            1
        );
    }

    #[test]
    fn messages_text_only() {
        let messages = vec![message(
            MessageRole::User,
            vec![ContentBlock::Text {
                text: "hello".into(),
            }],
        )];
        let input = messages_to_responses_input(None, &messages, None);
        assert_eq!(input.len(), 1);
        assert_eq!(input[0]["role"], "user");
        assert_eq!(input[0]["content"], "hello");
    }

    #[test]
    fn messages_system_prompt_at_position_zero() {
        let messages = vec![message(
            MessageRole::User,
            vec![ContentBlock::Text { text: "hi".into() }],
        )];
        let input = messages_to_responses_input(Some("be terse"), &messages, None);
        assert_eq!(input.len(), 2);
        assert_eq!(input[0]["role"], "system");
        assert_eq!(input[0]["content"], "be terse");
        assert_eq!(input[1]["role"], "user");
    }

    #[test]
    fn messages_tool_loop_3_turn_preserves_call_ids() {
        // Regression fixture: user → assistant function_call → tool result.
        let messages = vec![
            message(
                MessageRole::User,
                vec![ContentBlock::Text {
                    text: "weather?".into(),
                }],
            ),
            message(
                MessageRole::Assistant,
                vec![ContentBlock::ToolUse {
                    id: "call_abc".into(),
                    name: "get_weather".into(),
                    input: "{\"city\":\"NYC\"}".into(),
                }],
            ),
            message(
                MessageRole::Tool,
                vec![ContentBlock::ToolResult {
                    tool_use_id: "call_abc".into(),
                    tool_name: "get_weather".into(),
                    output: "{\"temp\":72}".into(),
                    is_error: false,
                }],
            ),
        ];
        let input = messages_to_responses_input(None, &messages, None);
        assert_eq!(input.len(), 3);

        assert_eq!(input[0]["role"], "user");
        assert_eq!(input[0]["content"], "weather?");

        assert_eq!(input[1]["type"], "function_call");
        assert_eq!(input[1]["call_id"], "call_abc");
        assert_eq!(input[1]["name"], "get_weather");
        assert_eq!(input[1]["arguments"], "{\"city\":\"NYC\"}");

        assert_eq!(input[2]["type"], "function_call_output");
        assert_eq!(input[2]["call_id"], "call_abc");
        assert_eq!(input[2]["output"], "{\"temp\":72}");
    }

    #[test]
    fn bare_prefix_model_is_rejected() {
        // The guard is in `stream` (needs no network to reach): a bare
        // routing prefix must error, not send `"model": ""`.
        let client = ResponsesApiClient::new(Credential::new("token"), "account".to_string());
        let request = ResponsesApiRequest {
            model: "chatgpt-codex/".to_string(),
            input: vec![],
            tools: vec![],
            prompt_cache_key: "k".to_string(),
        };
        let runtime = tokio::runtime::Runtime::new().expect("rt");
        let outcome = runtime.block_on(client.stream(&request));
        let Err(error) = outcome else {
            panic!("bare prefix must be rejected before any request is sent");
        };
        assert!(error.to_string().contains("no model id"));
    }

    #[test]
    fn parse_text_delta_event() {
        let mut events = Vec::new();
        let mut tools = Vec::new();
        let mut completed = false;
        let mut err: Option<String> = None;
        parse_sse_frame(
            "event: response.output_text.delta\ndata: {\"delta\":\"Hel\"}\n\n",
            &mut events,
            &mut tools,
            &mut completed,
            &mut err,
        );
        parse_sse_frame(
            "event: response.output_text.delta\ndata: {\"delta\":\"lo\"}\n\n",
            &mut events,
            &mut tools,
            &mut completed,
            &mut err,
        );
        assert_eq!(
            events,
            vec![
                AssistantEvent::TextDelta("Hel".into()),
                AssistantEvent::TextDelta("lo".into()),
            ]
        );
        assert!(!completed);
        assert!(
            err.is_none(),
            "happy path must not record an error: {err:?}"
        );
    }

    #[test]
    fn parse_tool_call_event_accumulates_arguments() {
        let mut events = Vec::new();
        let mut tools = Vec::new();
        let mut completed = false;
        let mut err: Option<String> = None;

        parse_sse_frame(
            "event: response.output_item.added\ndata: {\"item\":{\"type\":\"function_call\",\"call_id\":\"call_1\",\"name\":\"get_weather\"}}\n\n",
            &mut events,
            &mut tools,
            &mut completed,
            &mut err,
        );
        parse_sse_frame(
            "event: response.function_call_arguments.delta\ndata: {\"delta\":\"{\\\"ci\"}\n\n",
            &mut events,
            &mut tools,
            &mut completed,
            &mut err,
        );
        parse_sse_frame(
            "event: response.function_call_arguments.delta\ndata: {\"delta\":\"ty\\\":\\\"NYC\\\"}\"}\n\n",
            &mut events,
            &mut tools,
            &mut completed,
            &mut err,
        );
        // ToolUse events are flushed by `stream`, not per-frame — the raw
        // accumulator must hold one entry with concatenated arguments.
        assert!(events.is_empty());
        assert_eq!(tools.len(), 1);
        assert_eq!(tools[0].0, "call_1"); // call_id
                                          // tools[0].1 = item_id (may be empty in test fixtures)
        assert_eq!(tools[0].2, "get_weather"); // name
        assert_eq!(tools[0].3, "{\"city\":\"NYC\"}"); // input
        assert!(
            err.is_none(),
            "happy path must not record an error: {err:?}"
        );
    }

    #[test]
    fn output_item_done_fills_only_unique_empty_exact_matches() {
        use serde_json::json;

        for (call_id, id, name, args, prior, copies, expected) in [
            ("a", "item_a", "lookup", "{}", "", 1, "{}"),
            ("other", "item_a", "lookup", "{}", "", 1, ""),
            ("a", "other", "lookup", "{}", "", 1, ""),
            ("a", "item_a", "other", "{}", "", 1, ""),
            ("a", "item_a", "lookup", "{}", "{\"x\":1}", 1, "{\"x\":1}"),
            ("a", "item_a", "lookup", "{bad", "", 1, ""),
            ("a", "item_a", "lookup", "[1]", "", 1, ""),
            ("a", "item_a", "lookup", "{}", "", 0, ""),
            ("a", "item_a", "lookup", "{}", "", 2, ""),
        ] {
            let mut tools = Vec::new();
            let mut frame = |event, data: Value| {
                parse_sse_frame(
                    &format!("event: response.{event}\ndata: {data}\n\n"),
                    &mut Vec::new(),
                    &mut tools,
                    &mut false,
                    &mut None,
                );
            };
            let item = |c, i, n, a| json!({"item":{"type":"function_call","call_id":c,"id":i,"name":n,"arguments":a}});
            for _ in 0..copies {
                frame("output_item.added", item("a", "item_a", "lookup", ""));
            }
            frame("output_item.added", item("b", "item_b", "lookup", ""));
            if !prior.is_empty() {
                frame(
                    "function_call_arguments.delta",
                    json!({"item_id":"item_a","delta":prior}),
                );
            }
            frame(
                "output_item.done",
                item("b", "item_b", "lookup", "{\"b\":2}"),
            );
            frame("output_item.done", item(call_id, id, name, args));
            assert_eq!(tools.len(), copies + 1);
            for call in &tools[..copies] {
                assert_eq!(
                    call.3, expected,
                    "completion identity ({call_id}, {id}, {name})"
                );
            }
            assert_eq!(tools[copies].3, "{\"b\":2}");
        }
    }

    #[test]
    fn flush_preserves_completion_fill_and_reports_empty_input() {
        use serde_json::json;
        let mut calls = Vec::new();
        let mut events = Vec::new();
        let mut warnings = Vec::new();
        let item = |id, name, arguments| json!({"item":{"type":"function_call","call_id":id,"id":id,"name":name,"arguments":arguments}});
        let mut completed = false;
        let mut error = None;
        for (kind, data) in [
            ("output_item.added", item("filled", "lookup", "")),
            ("output_item.added", item("empty", "search", "")),
            ("output_item.done", item("empty", "wrong_name", "{}")),
            ("output_item.done", item("filled", "lookup", "{}")),
            (
                "function_call_arguments.delta",
                json!({"item_id":"filled","delta":"{}"}),
            ),
            ("completed", json!({})),
        ] {
            parse_sse_frame_with_warnings(
                &format!("event: response.{kind}\ndata: {data}\n\n"),
                &mut events,
                &mut calls,
                &mut completed,
                &mut error,
                &mut warnings,
            );
        }
        assert!(completed && error.is_none());
        assert_eq!(
            String::from_utf8(warnings.clone()).unwrap().lines().count(),
            1
        );
        assert!(String::from_utf8(warnings)
            .unwrap()
            .contains("filled tool call \"filled\""));
        let mut warnings = Vec::new();
        flush_tool_calls(calls, &mut events, &mut warnings);
        assert_eq!(String::from_utf8(warnings).unwrap(), "[chatgpt-codex] warning: tool call \"empty\" (\"search\") has no recovered arguments\n");
        assert!(
            matches!(events.as_slice(), [AssistantEvent::ToolUse { id: a, input: x, .. }, AssistantEvent::ToolUse { id: b, input: y, .. }] if a == "filled" && x == "{}" && b == "empty" && y.is_empty())
        );
    }

    #[test]
    fn interleaved_parallel_tool_calls_keep_arguments_separate() {
        // Regression (multi-agent review R2): argument deltas keyed by
        // item_id/call_id, NOT "append to last". Two interleaved calls must
        // each accumulate exactly their own arguments.
        let mut events = Vec::new();
        let mut tools = Vec::new();
        let mut completed = false;
        let mut err: Option<String> = None;

        parse_sse_frame(
            "event: response.output_item.added\ndata: {\"item\":{\"type\":\"function_call\",\"call_id\":\"call_a\",\"name\":\"get_weather\"}}\n\n",
            &mut events, &mut tools, &mut completed, &mut err,
        );
        parse_sse_frame(
            "event: response.output_item.added\ndata: {\"item\":{\"type\":\"function_call\",\"call_id\":\"call_b\",\"name\":\"get_time\"}}\n\n",
            &mut events, &mut tools, &mut completed, &mut err,
        );
        // Interleaved deltas: a, b, a, b.
        parse_sse_frame(
            "event: response.function_call_arguments.delta\ndata: {\"item_id\":\"call_a\",\"delta\":\"{\\\"ci\"}\n\n",
            &mut events, &mut tools, &mut completed, &mut err,
        );
        parse_sse_frame(
            "event: response.function_call_arguments.delta\ndata: {\"item_id\":\"call_b\",\"delta\":\"{\\\"zo\"}\n\n",
            &mut events, &mut tools, &mut completed, &mut err,
        );
        parse_sse_frame(
            "event: response.function_call_arguments.delta\ndata: {\"item_id\":\"call_a\",\"delta\":\"ty\\\":\\\"NYC\\\"}\"}\n\n",
            &mut events, &mut tools, &mut completed, &mut err,
        );
        parse_sse_frame(
            "event: response.function_call_arguments.delta\ndata: {\"item_id\":\"call_b\",\"delta\":\"ne\\\":\\\"UTC\\\"}\"}\n\n",
            &mut events, &mut tools, &mut completed, &mut err,
        );

        assert_eq!(tools.len(), 2);
        let a = tools
            .iter()
            .find(|(call_id, ..)| call_id == "call_a")
            .unwrap();
        let b = tools
            .iter()
            .find(|(call_id, ..)| call_id == "call_b")
            .unwrap();
        assert_eq!(a.2, "get_weather"); // name
        assert_eq!(a.3, "{\"city\":\"NYC\"}"); // input
        assert_eq!(b.2, "get_time");
        assert_eq!(b.3, "{\"zone\":\"UTC\"}");
    }

    #[test]
    fn unkeyed_delta_with_two_open_calls_is_dropped_not_guessed() {
        // No item_id + two open calls: ambiguous. The old code would append to
        // whichever was last; the fix drops it with a warning instead of
        // guessing (multi-agent review R2).
        let mut events = Vec::new();
        let mut tools = Vec::new();
        let mut completed = false;
        let mut err: Option<String> = None;
        parse_sse_frame(
            "event: response.output_item.added\ndata: {\"item\":{\"type\":\"function_call\",\"call_id\":\"c1\",\"name\":\"n1\"}}\n\n",
            &mut events, &mut tools, &mut completed, &mut err,
        );
        parse_sse_frame(
            "event: response.output_item.added\ndata: {\"item\":{\"type\":\"function_call\",\"call_id\":\"c2\",\"name\":\"n2\"}}\n\n",
            &mut events, &mut tools, &mut completed, &mut err,
        );
        parse_sse_frame(
            "event: response.function_call_arguments.delta\ndata: {\"delta\":\"nope\"}\n\n",
            &mut events,
            &mut tools,
            &mut completed,
            &mut err,
        );
        assert!(tools.iter().all(|(_, _, _, input, _)| input.is_empty()));
    }

    #[test]
    fn crlf_framing_and_prefix_whitespace_parse() {
        // Regression (multi-agent review R2): a CRLF-delimited stream must
        // still split frames, and `event:` with no space / trailing \r must
        // still match.
        let mut events = Vec::new();
        let mut tools = Vec::new();
        let mut completed = false;
        let mut err: Option<String> = None;
        parse_sse_frame(
            "event:response.output_text.delta\r\ndata: {\"delta\":\"hi\"}\r\n\r\n",
            &mut events,
            &mut tools,
            &mut completed,
            &mut err,
        );
        assert_eq!(events, vec![AssistantEvent::TextDelta("hi".into())]);

        // Boundary helper itself: \r\n\r\n found at the right offset.
        let buf = b"data: x\r\n\r\ndata: y".to_vec();
        let (pos, len) = next_sse_boundary(&buf).expect("boundary");
        assert_eq!(len, 4);
        assert_eq!(&buf[..pos], b"data: x");
    }

    #[test]
    fn error_events_surface_reason_not_silence() {
        // Regression (multi-agent review R2): response.failed / error /
        // response.incomplete must record the reason, not fall into `_ => {}`.
        for event_type in ["response.failed", "error", "response.incomplete"] {
            let mut events = Vec::new();
            let mut tools = Vec::new();
            let mut completed = false;
            let mut err: Option<String> = None;
            parse_sse_frame(
                &format!(
                    "event: {event_type}\ndata: {{\"response\":{{\"error\":{{\"code\":\"quota\",\"message\":\"out of quota\"}}}}}}\n\n"
                ),
                &mut events, &mut tools, &mut completed, &mut err,
            );
            let reason = err.expect("error event must be recorded");
            assert!(reason.contains("out of quota"), "{reason}");
            assert!(reason.contains(event_type), "{reason}");
            assert!(!completed);
        }
    }

    #[test]
    fn malformed_function_call_item_is_skipped() {
        // Missing call_id/name must not forward ToolUse { id: "", name: "" }
        // into the agent loop (multi-agent review R2 suggestion).
        let mut events = Vec::new();
        let mut tools = Vec::new();
        let mut completed = false;
        let mut err: Option<String> = None;
        parse_sse_frame(
            "event: response.output_item.added\ndata: {\"item\":{\"type\":\"function_call\"}}\n\n",
            &mut events,
            &mut tools,
            &mut completed,
            &mut err,
        );
        assert!(tools.is_empty());
    }

    #[test]
    fn parse_completed_event_extracts_usage() {
        let mut events = Vec::new();
        let mut tools = Vec::new();
        let mut completed = false;
        let mut err: Option<String> = None;
        parse_sse_frame(
            "event: response.completed\ndata: {\"response\":{\"usage\":{\"input_tokens\":100,\"output_tokens\":40,\"input_tokens_details\":{\"cached_tokens\":30}}}}\n\n",
            &mut events,
            &mut tools,
            &mut completed,
            &mut err,
        );
        assert!(completed);
        let AssistantEvent::Usage(usage) = &events[0] else {
            panic!("expected Usage event, got {:?}", events);
        };
        assert_eq!(usage.input_tokens, 70);
        assert_eq!(usage.cache_read_input_tokens, 30);
        assert_eq!(usage.output_tokens, 40);
        assert!(
            err.is_none(),
            "happy path must not record an error: {err:?}"
        );
    }
}
