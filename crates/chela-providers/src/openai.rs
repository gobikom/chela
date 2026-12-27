//! OpenAI Chat Completions provider — streaming client for GPT models.
//!
//! Wire format: POST {base_url}/chat/completions with SSE streaming.
//! Tool calls use the function-calling envelope.

use std::collections::{BTreeMap, HashSet};
use std::hash::{Hash, Hasher};
use std::time::{Duration, Instant};

use chela_kernel::{AssistantEvent, TokenUsage};
use reqwest::header::{
    HeaderMap, HeaderName, HeaderValue, AUTHORIZATION, CONTENT_TYPE, USER_AGENT,
};
use serde::{Deserialize, Serialize};
use serde_json::Value;

use chela_context::redactor::SecretRedactor;

use crate::error::ApiError;
use crate::secret::Credential;
use crate::types::ToolDefinition;

const DEFAULT_BASE_URL: &str = "https://api.openai.com/v1";
const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
pub(crate) const READ_TIMEOUT: Duration = Duration::from_secs(60);

/// OpenAI Chat Completions API client.
pub struct OpenAIClient {
    http: reqwest::Client,
    api_key: Credential,
    base_url: String,
    redactor: Option<SecretRedactor>,
    /// chela#1239: bounds `.send()` and a non-success error body. A success body stream is not cut.
    pub attempt_deadline: Option<Instant>,
    paid_guard: Option<crate::paid_send::PaidGuard>,
    /// Provider label rendered in API errors (`"deepseek returned 503"`).
    provider_label: &'static str,
    /// Stable for this client's conversation; sent as `x-opencode-session` to OpenCode only.
    session_id: String,
    /// chela#10: hashes of (model, image) from refused requests, left out for that model.
    refused_images: std::sync::Mutex<HashSet<u64>>,
}

/// A process-unique id: wall-clock nanos, pid and a counter, hex (no RNG dependency).
fn new_session_id() -> String {
    use std::sync::atomic::{AtomicU64, Ordering};
    static COUNTER: AtomicU64 = AtomicU64::new(0);
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    format!(
        "chela-{nanos:x}-{:x}-{:x}",
        std::process::id(),
        COUNTER.fetch_add(1, Ordering::Relaxed)
    )
}

impl OpenAIClient {
    /// Label API errors for `kind` (`openai`, `zai`, `deepseek`, `opencode`).
    #[must_use]
    pub fn with_provider_label(mut self, kind: crate::ProviderKind) -> Self {
        self.provider_label = kind.label();
        self
    }

    pub fn set_send_guard(
        &mut self,
        kind: crate::ProviderKind,
        guard: Option<std::sync::Arc<dyn chela_context::paid_budget::SendGuard>>,
    ) {
        use crate::{
            paid_send::PaidGuard,
            provider::{is_paid_api, ProviderAuth},
        };
        let auth = ProviderAuth::ApiKey(self.api_key.clone());
        self.paid_guard = guard
            .filter(|_| is_paid_api(kind, &auth, &self.base_url))
            .map(PaidGuard::new);
    }

    /// Whether this client's endpoint is a flat subscription (OpenCode Go): calls cost 0.
    #[must_use]
    pub fn is_flat_rate(&self, kind: crate::ProviderKind) -> bool {
        crate::provider::is_flat_rate(kind, &self.base_url)
    }

    pub fn new(api_key: Credential) -> Self {
        let http = chela_rpc::tls::client_builder()
            .connect_timeout(CONNECT_TIMEOUT)
            .read_timeout(READ_TIMEOUT)
            .build()
            .unwrap_or_else(|e| panic!("could not build HTTP client: {e}"));
        Self {
            http,
            api_key,
            base_url: DEFAULT_BASE_URL.to_string(),
            redactor: None,
            attempt_deadline: None,
            paid_guard: None,
            provider_label: "openai",
            session_id: new_session_id(),
            refused_images: std::sync::Mutex::default(),
        }
    }

    /// The conversation id sent to OpenCode, so a rebuilt client (credential reload) can keep it.
    #[must_use]
    pub fn session_id(&self) -> &str {
        &self.session_id
    }

    #[must_use]
    pub fn with_session_id(mut self, id: impl Into<String>) -> Self {
        self.session_id = id.into();
        self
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

    /// Stream a chat completion, collecting all chunks into AssistantEvents.
    pub async fn stream_chat(
        &self,
        request: &OpenAIChatRequest,
    ) -> Result<(Vec<AssistantEvent>, bool), ApiError> {
        self.stream_chat_with(request, &mut chela_kernel::NoLiveSink)
            .await
    }

    /// [`Self::stream_chat`], handing each non-empty `delta.content` to `sink` as its frame is
    /// parsed (chela#1192 K1). The returned events are the same either way. A chat stream is
    /// never retried inside this call, so an error leaves nothing for `sink.discard()` here:
    /// the caller's retraction (the fallback layer, or the kernel on a failed call) covers it.
    ///
    /// chela#10: a refused image would be in every later request too, so an image rejection is
    /// retried once without the images, and those images are not sent again.
    pub async fn stream_chat_with(
        &self,
        request: &OpenAIChatRequest,
        sink: &mut dyn chela_kernel::LiveSink,
    ) -> Result<(Vec<AssistantEvent>, bool), ApiError> {
        let known = self.refused_images.lock().expect("refused images").clone();
        let filtered = without_images(request, |url| {
            known.contains(&image_key(&request.model, url))
        });
        let request = filtered.as_ref().map_or(request, |(request, _)| request);
        let error = match self.send_chat(request, sink).await {
            Err(error) if is_image_rejection(&error) => error,
            other => return other,
        };
        let Some((retry, dropped)) = without_images(request, |_| true) else {
            return Err(error);
        };
        let mut result = self.send_chat(&retry, sink).await?;
        self.refused_images
            .lock()
            .expect("refused images")
            .extend(dropped);
        result.0.insert(
            0,
            AssistantEvent::ProviderWarning(format!(
                "{}: the provider refused the request's images; they are no longer sent",
                self.provider_label
            )),
        );
        Ok(result)
    }

    async fn send_chat(
        &self,
        request: &OpenAIChatRequest,
        sink: &mut dyn chela_kernel::LiveSink,
    ) -> Result<(Vec<AssistantEvent>, bool), ApiError> {
        let url = format!("{}/chat/completions", self.base_url);

        let mut headers = HeaderMap::new();
        headers.insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));
        let mut auth_value =
            HeaderValue::from_str(&format!("Bearer {}", self.api_key.expose_secret())).map_err(
                |_| {
                    ApiError::Auth(
                        "the credential for the Authorization header cannot be sent as \
                         an HTTP header value (its value is deliberately not reported)"
                            .to_string(),
                    )
                },
            )?;
        auth_value.set_sensitive(true);
        headers.insert(AUTHORIZATION, auth_value);
        // OpenCode routes on the session and wants the client to identify itself (its Go docs:
        // own user agent, stable x-opencode-session per conversation). No other provider gets these.
        if self.provider_label == crate::ProviderKind::OpenCode.label() {
            headers.insert(
                USER_AGENT,
                HeaderValue::from_static(concat!("chela/", env!("CARGO_PKG_VERSION"))),
            );
            if let Ok(value) = HeaderValue::from_str(&self.session_id) {
                headers.insert(HeaderName::from_static("x-opencode-session"), value);
            }
        }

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
        let body = serde_json::to_string(req_ref).map_err(ApiError::Json)?;

        let mut hold = self
            .paid_guard
            .as_ref()
            .map(|guard| {
                guard.reserve(
                    &request.model,
                    body.len(),
                    request
                        .max_completion_tokens
                        .or(request.max_tokens)
                        .ok_or_else(|| {
                            guard.refusal(chela_context::paid_budget::BudgetError::MissingInput(
                                "max_completion_tokens or max_tokens",
                            ))
                        })?,
                )
            })
            .transpose()?;
        let http = if hold.is_some() {
            crate::paid_send::http()
        } else {
            &self.http
        };
        let deadline = self.attempt_deadline;
        // A non-success body is inside the deadline. A success body stream stays outside it.
        let stalled = std::sync::Mutex::new(None);
        let response = crate::error::bound_response_headers(deadline, &stalled, async {
            let response = match http.post(&url).headers(headers).body(body).send().await {
                Ok(response) => response,
                Err(error) => {
                    return Err(match hold.take() {
                        Some(hold) => hold.transport_error(error),
                        None => ApiError::Http(error),
                    })
                }
            };
            if response.status().is_success() {
                return Ok(response);
            }
            let status = response.status();
            let retry_after = crate::error::retry_after_from_headers(response.headers());
            let label = Some(self.provider_label);
            let placeholder = crate::error::stalled_body_error(status, retry_after, label, None);
            *stalled.lock().expect("stalled") = Some(placeholder);
            // chela#901: a decode failure is surfaced, never an empty body.
            let body_text =
                crate::error::read_error_body_with_hold(response, hold.take(), label).await;
            stalled.lock().expect("stalled").take();
            let code = crate::error::parse_error_code(&body_text);
            Err(ApiError::Api {
                status,
                error_type: None,
                message: Some(body_text.clone()),
                body: body_text,
                retryable: status.is_server_error(),
                provider: Some(self.provider_label.to_string()),
                rate_limit: Box::new(crate::error::RateLimitInfo { code, retry_after }),
            })
        })
        .await?;

        // Read SSE stream — byte-buffer at event boundaries (thClaws pattern)
        let mut buffer = Vec::new();
        let mut chunks = Vec::new();
        let mut stream = response.bytes_stream();

        use futures_util::StreamExt;
        let mut ended = false;
        let mut malformed = 0usize; // chela#1296: D4-malformed payloads dropped in this call
        let mut failure = None; // chela#1296: a failed read ends at the one finish point below
        'read: while !ended {
            match stream.next().await {
                Some(Ok(bytes)) => buffer.extend_from_slice(&bytes),
                Some(Err(error)) => {
                    failure = Some(ApiError::Http(error));
                    break 'read;
                }
                None => ended = true,
            }
            // chela#869 R3 (codex AC3): frames end at `\n\n` or `\r\n\r\n` (the SSE spec's line
            // endings, as the Anthropic and Codex parsers split); a final frame with no blank
            // line after it still counts once the body ends.
            loop {
                let frame: Vec<u8> = match crate::responses_api::next_sse_boundary(&buffer) {
                    Some((pos, len)) => buffer.drain(..pos + len).collect(),
                    None if ended && !buffer.is_empty() => std::mem::take(&mut buffer),
                    None => break,
                };
                let frame_str = String::from_utf8_lossy(&frame);

                for line in frame_str.lines() {
                    if let Some(data) = line.strip_prefix("data:") {
                        let data = data.trim();
                        if data == "[DONE]" {
                            break;
                        }
                        if let Some(error) = stream_error_frame(data) {
                            failure = Some(error);
                            break 'read;
                        }
                        // chela#1296: only an object is a chunk; serde would read an array
                        // positionally into the struct (`[null,[],null]`), skipping D4.
                        let typed = serde_json::from_str::<OpenAIStreamChunk>(data)
                            .ok()
                            .filter(|_| data.starts_with('{'));
                        match typed {
                            Some(chunk) => {
                                // Same text, same order as `openai_chunks_to_events` keeps.
                                for choice in &chunk.choices {
                                    if let Some(text) =
                                        choice.delta.content.as_deref().filter(|t| !t.is_empty())
                                    {
                                        sink.delta(text);
                                    }
                                }
                                chunks.push(chunk);
                            }
                            None if is_malformed_chunk(data) => malformed += 1,
                            None => {}
                        }
                    }
                }
            }
        }

        let terminal_usage = chunks
            .last()
            .is_some_and(|chunk| chunk.choices.is_empty() && chunk.usage.is_some());
        let serving = chunks.iter().find_map(|chunk| chunk.model.clone());
        // Secret-free: the count and the provider, never chunk content.
        let warning = (malformed > 0).then(|| {
            format!(
                "{}: skipped {malformed} malformed stream chunk(s) \
                 with no choices, usage or error",
                self.provider_label
            )
        });
        if let Some(error) = failure {
            // chela#1296: a failed attempt has no events to carry it, so the sink does, once.
            if let Some(text) = warning {
                sink.warn(&text);
            }
            return Err(error);
        }
        let mut result = tagged_events(chunks, &request.model);
        if let Some(text) = warning {
            result.0.insert(0, AssistantEvent::ProviderWarning(text));
        }
        // Reasoning is kept only for requests that echo it (thinking on): any other provider
        // would never send it back, so storing it would only bloat the session and estimate.
        if request.thinking.is_none() {
            result
                .0
                .retain(|e| !matches!(e, AssistantEvent::ReasoningDelta(_)));
        }
        let guard = hold.filter(|_| terminal_usage);
        let usage = result.0.iter().find_map(|event| match event {
            AssistantEvent::Usage(usage) => Some(*usage),
            _ => None,
        });
        if let (Some(hold), Some(usage)) = (guard, usage) {
            hold.model_usage(&request.model, serving.as_deref(), usage);
        }
        Ok(result)
    }
}

/// Stands for an image the provider refused.
const IMAGE_REFUSED: &str = "[image not shown: the provider refused it]";

/// A request error that names the image input. Other 400s (length, schema) do not.
fn is_image_rejection(error: &ApiError) -> bool {
    matches!(error, ApiError::Api { status, body, .. }
        if matches!(status.as_u16(), 400 | 413 | 422) && body.to_ascii_lowercase().contains("image"))
}

fn image_key(model: &str, url: &str) -> u64 {
    let mut hasher = std::collections::hash_map::DefaultHasher::new();
    (model, url).hash(&mut hasher);
    hasher.finish()
}

fn parts(message: &OpenAIMessage) -> Option<&Vec<Value>> {
    message.content.as_ref()?.as_array()
}

/// `request` without the images `refused` names, plus their keys; `None` when it names none.
fn without_images(
    request: &OpenAIChatRequest,
    refused: impl Fn(&str) -> bool,
) -> Option<(OpenAIChatRequest, Vec<u64>)> {
    let url_of = |part: &Value| part["image_url"]["url"].as_str().map(str::to_string);
    let is_refused = |part: &Value| url_of(part).is_some_and(|url| refused(&url));
    if !request
        .messages
        .iter()
        .any(|message| parts(message).is_some_and(|parts| parts.iter().any(is_refused)))
    {
        return None;
    }
    let mut request = request.clone();
    let mut keys = Vec::new();
    for message in &mut request.messages {
        let Some(mut content) = parts(message).cloned() else {
            continue;
        };
        let before = keys.len();
        content.retain(|part| {
            let drop = is_refused(part);
            if drop {
                keys.extend(url_of(part).map(|url| image_key(&request.model, &url)));
            }
            !drop
        });
        if keys.len() == before {
            continue;
        }
        message.content = Some(if content.iter().any(|part| url_of(part).is_some()) {
            content.push(serde_json::json!({ "type": "text", "text": IMAGE_REFUSED }));
            Value::Array(content)
        } else {
            Value::String(IMAGE_REFUSED.to_string())
        });
    }
    Some((request, keys))
}

/// chela#1003: the stream's events, with the call recorded at the model the response's
/// chunks name when that is not the `requested` one ([`crate::tag_serving_model`]).
fn tagged_events(chunks: Vec<OpenAIStreamChunk>, requested: &str) -> (Vec<AssistantEvent>, bool) {
    let named = chunks.iter().find_map(|chunk| chunk.model.clone());
    let (mut events, finished) = openai_chunks_to_events(chunks);
    crate::tag_serving_model(&mut events, requested, named.as_deref());
    (events, finished)
}

/// chela#1296 (D4): a dropped payload is malformed when it is JSON with none of `choices`,
/// `usage`, `error`. A usage-only chunk is not; non-JSON is not counted (D4).
fn is_malformed_chunk(data: &str) -> bool {
    serde_json::from_str::<serde_json::Value>(data).is_ok_and(|v| {
        !["choices", "usage", "error"]
            .iter()
            .any(|k| v.get(k).is_some())
    })
}

/// chela#871 R2 (codex AC3/AC4): an HTTP 200 stream can still fail with a `data: {"error": …}`
/// frame. It is a stream error (so the attempt counts as usage-missing), never a silent drop.
fn stream_error_frame(data: &str) -> Option<ApiError> {
    let value: serde_json::Value = serde_json::from_str(data).ok()?;
    let error = value.get("error").filter(|e| !e.is_null())?;
    let field = |k: &str| error.get(k).and_then(serde_json::Value::as_str);
    Some(ApiError::StreamError {
        error_type: field("type")
            .or_else(|| field("code"))
            .unwrap_or("error")
            .to_string(),
        message: field("message").map_or_else(|| error.to_string(), str::to_string),
    })
}

// ---- Request types ----

#[derive(Debug, Clone, Serialize)]
pub struct OpenAIChatRequest {
    pub model: String,
    pub messages: Vec<OpenAIMessage>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tools: Option<Vec<OpenAITool>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub max_tokens: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub max_completion_tokens: Option<u32>,
    pub stream: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub stream_options: Option<StreamOptions>,
    /// Provider-specific `thinking` body param (DeepSeek/OpenCode); `None` for OpenAI/GLM.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub thinking: Option<Value>,
}

impl OpenAIChatRequest {
    pub fn redact_secrets(&mut self, redactor: &SecretRedactor) {
        if redactor.is_empty() {
            return;
        }
        for msg in &mut self.messages {
            if let Some(content) = &mut msg.content {
                redactor.redact_value(content, &["content", "text", "output"]);
            }
            if let Some(reasoning) = &mut msg.reasoning_content {
                *reasoning = redactor.redact(reasoning);
            }
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct StreamOptions {
    pub include_usage: bool,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct OpenAIMessage {
    pub role: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub content: Option<Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tool_calls: Option<Vec<OpenAIToolCall>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tool_call_id: Option<String>,
    /// DeepSeek/OpenCode: the assistant turn's reasoning, which a thinking tool loop must echo.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reasoning_content: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OpenAIToolCall {
    pub id: String,
    #[serde(rename = "type")]
    pub call_type: String,
    pub function: OpenAIFunctionCall,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OpenAIFunctionCall {
    pub name: String,
    pub arguments: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct OpenAITool {
    #[serde(rename = "type")]
    pub tool_type: String,
    pub function: OpenAIFunctionDef,
}

#[derive(Debug, Clone, Serialize)]
pub struct OpenAIFunctionDef {
    pub name: String,
    pub description: String,
    pub parameters: Value,
}

// ---- Response types ----

#[derive(Debug, Deserialize)]
pub struct OpenAIStreamChunk {
    /// chela#1003: the model the response says served the call.
    #[serde(default)]
    pub model: Option<String>,
    pub choices: Vec<OpenAIChoice>,
    #[serde(default)]
    pub usage: Option<OpenAIUsage>,
}

#[derive(Debug, Deserialize)]
pub struct OpenAIChoice {
    pub delta: OpenAIDelta,
    #[serde(default)]
    pub finish_reason: Option<String>,
}

#[derive(Debug, Deserialize)]
pub struct OpenAIDelta {
    #[serde(default)]
    pub content: Option<String>,
    /// DeepSeek/OpenCode reasoning, a sibling of `content`.
    #[serde(default)]
    pub reasoning_content: Option<String>,
    #[serde(default)]
    pub tool_calls: Option<Vec<OpenAIToolCallDelta>>,
}

#[derive(Debug, Deserialize)]
pub struct OpenAIToolCallDelta {
    pub index: u32,
    #[serde(default)]
    pub id: Option<String>,
    #[serde(default)]
    pub function: Option<OpenAIFunctionDelta>,
}

#[derive(Debug, Deserialize)]
pub struct OpenAIFunctionDelta {
    #[serde(default)]
    pub name: Option<String>,
    #[serde(default)]
    pub arguments: Option<String>,
}

#[derive(Debug, Deserialize)]
pub struct OpenAIUsage {
    pub prompt_tokens: u32,
    pub completion_tokens: u32,
    #[allow(dead_code)]
    #[serde(default)]
    pub total_tokens: u32,
    /// chela#576: implicit-cache hits (`prompt_tokens_details.cached_tokens`).
    #[serde(default)]
    pub prompt_tokens_details: Option<OpenAIPromptTokensDetails>,
}

#[derive(Debug, Deserialize)]
pub struct OpenAIPromptTokensDetails {
    #[serde(default)]
    pub cached_tokens: Option<u32>,
}

// ---- Conversion helpers ----

/// Convert chela ToolDefinitions to OpenAI function-calling format.
pub fn tools_to_openai(tools: &[ToolDefinition]) -> Vec<OpenAITool> {
    tools
        .iter()
        .map(|t| OpenAITool {
            tool_type: "function".to_string(),
            function: OpenAIFunctionDef {
                name: t.name.clone(),
                description: t.description.clone().unwrap_or_default(),
                parameters: t.input_schema.clone(),
            },
        })
        .collect()
}

/// Convert chela conversation messages to OpenAI format. `echo_reasoning` (DeepSeek/OpenCode
/// thinking requests only) sends `reasoning_content` on EVERY assistant message: its reasoning
/// for the current tool loop (after the last user prompt), else `""` (older turns, or none
/// stored); every other request drops it, so OpenAI/GLM bodies carry no such key.
pub fn messages_to_openai(
    system: Option<&str>,
    messages: &[chela_context::ConversationMessage],
    task_state: Option<&str>,
    echo_reasoning: bool,
) -> Vec<OpenAIMessage> {
    messages_to_openai_with_images(system, messages, task_state, echo_reasoning, false)
}

/// chela#10: [`messages_to_openai`] for a model that may take images (`vision`). A tool
/// message cannot carry one, so a run of tool messages is followed by one user message
/// holding their images; a note takes the place of an image that is not sent.
pub fn messages_to_openai_with_images(
    system: Option<&str>,
    messages: &[chela_context::ConversationMessage],
    task_state: Option<&str>,
    echo_reasoning: bool,
    vision: bool,
) -> Vec<OpenAIMessage> {
    let mut result = Vec::new();
    let loop_start = chela_context::echoed_reasoning_start(messages);
    let mut plan = crate::types::ImagePlan::new(messages, vision);
    let mut images: Vec<Value> = Vec::new();

    if let Some(sys) = system {
        result.push(OpenAIMessage {
            role: "system".to_string(),
            content: Some(Value::String(sys.to_string())),
            ..Default::default()
        });
    }

    for (index, msg) in messages.iter().enumerate() {
        if msg.role != chela_context::MessageRole::Tool {
            flush_tool_images(&mut result, &mut images);
        }
        match msg.role {
            chela_context::MessageRole::User => {
                let text: String = msg
                    .blocks
                    .iter()
                    .filter_map(|b| match b {
                        chela_context::ContentBlock::Text { text } => Some(text.as_str()),
                        _ => None,
                    })
                    .collect::<Vec<_>>()
                    .join("\n");
                result.push(OpenAIMessage {
                    role: "user".to_string(),
                    content: Some(Value::String(text)),
                    ..Default::default()
                });
            }
            chela_context::MessageRole::Assistant => {
                let mut text_parts = Vec::new();
                let mut tool_calls = Vec::new();
                // DeepSeek 400s unless EVERY assistant message of an echo request carries the
                // key; `""` is accepted, so a turn with no reasoning sends an empty one.
                let mut reasoning = echo_reasoning.then(String::new);

                for block in &msg.blocks {
                    match block {
                        chela_context::ContentBlock::Text { text } => {
                            text_parts.push(text.as_str());
                        }
                        chela_context::ContentBlock::Reasoning { text } => {
                            if let Some(joined) = reasoning.as_mut().filter(|_| index >= loop_start)
                            {
                                joined.push_str(text);
                            }
                        }
                        chela_context::ContentBlock::ToolUse { id, name, input } => {
                            tool_calls.push(OpenAIToolCall {
                                id: id.clone(),
                                call_type: "function".to_string(),
                                function: OpenAIFunctionCall {
                                    name: name.clone(),
                                    arguments: input.clone(),
                                },
                            });
                        }
                        chela_context::ContentBlock::ToolResult { .. }
                        | chela_context::ContentBlock::Image(_) => {}
                    }
                }

                result.push(OpenAIMessage {
                    role: "assistant".to_string(),
                    content: if text_parts.is_empty() {
                        None
                    } else {
                        Some(Value::String(text_parts.join("\n")))
                    },
                    tool_calls: if tool_calls.is_empty() {
                        None
                    } else {
                        Some(tool_calls)
                    },
                    tool_call_id: None,
                    reasoning_content: reasoning,
                });
            }
            chela_context::MessageRole::System => {}
            chela_context::MessageRole::Tool => {
                for block in &msg.blocks {
                    match block {
                        chela_context::ContentBlock::ToolResult {
                            tool_use_id,
                            output,
                            ..
                        } => result.push(OpenAIMessage {
                            role: "tool".to_string(),
                            content: Some(Value::String(output.clone())),
                            tool_call_id: Some(tool_use_id.clone()),
                            ..Default::default()
                        }),
                        chela_context::ContentBlock::Image(image) => match plan.next(image) {
                            Ok(image) => images.push(serde_json::json!({
                                "type": "image_url",
                                "image_url": { "url": image.data_url() },
                            })),
                            Err(note) => {
                                if let Some(Value::String(text)) =
                                    result.last_mut().and_then(|m| m.content.as_mut())
                                {
                                    text.push('\n');
                                    text.push_str(note);
                                }
                            }
                        },
                        _ => {}
                    }
                }
            }
        }
    }
    flush_tool_images(&mut result, &mut images);

    // chela#862: send state after the full conversation, not inside the cached prefix.
    if let Some(state) = task_state {
        result.push(OpenAIMessage {
            role: "user".to_string(),
            content: Some(Value::String(chela_kernel::wrap_task_state(state))),
            ..Default::default()
        });
    }
    result
}

/// chela#10: the images of the tool messages just written, as one user message.
fn flush_tool_images(result: &mut Vec<OpenAIMessage>, images: &mut Vec<Value>) {
    if images.is_empty() {
        return;
    }
    let mut content = vec![serde_json::json!({ "type": "text", "text": TOOL_IMAGES_LABEL })];
    content.append(images);
    result.push(OpenAIMessage {
        role: "user".to_string(),
        content: Some(Value::Array(content)),
        ..Default::default()
    });
}

/// chela#10: heads the user message that carries tool images (OpenAI, Responses).
pub const TOOL_IMAGES_LABEL: &str = "Images returned by the tool results above:";

/// Convert OpenAI stream chunks to AssistantEvents.
fn openai_chunks_to_events(chunks: Vec<OpenAIStreamChunk>) -> (Vec<AssistantEvent>, bool) {
    let mut events = Vec::new();
    let mut pending_tools: BTreeMap<u32, (String, String, String)> = BTreeMap::new();
    let mut saw_stop = false;
    let mut finish: Option<String> = None;
    let mut usage: Option<TokenUsage> = None;

    for chunk in chunks {
        if let Some(u) = chunk.usage {
            let raw = u
                .prompt_tokens_details
                .as_ref()
                .and_then(|d| d.cached_tokens);
            let cached = raw.unwrap_or(0).min(u.prompt_tokens);
            if raw.is_some_and(|r| r > u.prompt_tokens) {
                chela_transport::feprintln!(
                    "[chela] WARNING: provider cached_tokens {raw:?} > prompt_tokens {}; clamped",
                    u.prompt_tokens
                );
            }
            usage = Some(TokenUsage {
                input_tokens: u.prompt_tokens - cached,
                output_tokens: u.completion_tokens,
                cache_creation_input_tokens: 0,
                cache_read_input_tokens: cached,
            });
        }

        for choice in chunk.choices {
            if let Some(reasoning) = choice.delta.reasoning_content.filter(|r| !r.is_empty()) {
                events.push(AssistantEvent::ReasoningDelta(reasoning));
            }
            if let Some(content) = choice.delta.content {
                if !content.is_empty() {
                    events.push(AssistantEvent::TextDelta(content));
                }
            }

            if let Some(tool_calls) = choice.delta.tool_calls {
                for tc in tool_calls {
                    if let Some(id) = tc.id {
                        let name = tc
                            .function
                            .as_ref()
                            .and_then(|f| f.name.clone())
                            .unwrap_or_default();
                        pending_tools.insert(tc.index, (id, name, String::new()));
                    }
                    if let Some(func) = tc.function {
                        if let Some(args) = func.arguments {
                            if let Some((_, _, input)) = pending_tools.get_mut(&tc.index) {
                                input.push_str(&args);
                            }
                        }
                    }
                }
            }

            if choice.finish_reason.is_some() {
                saw_stop = true;
                finish = choice.finish_reason;
            }
        }
    }

    for (_, (id, name, input)) in pending_tools {
        events.push(AssistantEvent::ToolUse { id, name, input });
    }

    // Reasoning counts against `max_completion_tokens`, so a turn can end (often
    // `finish_reason=length`) with reasoning and nothing else. The kernel reports that as an
    // empty turn; say why here, in-band, only in that case.
    let reasoning_chars: usize = events
        .iter()
        .map(|e| match e {
            AssistantEvent::ReasoningDelta(r) => r.chars().count(),
            _ => 0,
        })
        .sum();
    let visible = events.iter().any(|e| {
        matches!(e, AssistantEvent::ToolUse { .. })
            || matches!(e, AssistantEvent::TextDelta(t) if !t.is_empty())
    });
    if reasoning_chars > 0 && !visible {
        events.push(AssistantEvent::ProviderWarning(format!(
            "turn carried only {reasoning_chars} chars of reasoning and no text or tool call (finish_reason={})",
            finish.as_deref().unwrap_or("none")
        )));
    }

    if let Some(usage) = usage {
        events.push(AssistantEvent::Usage(usage));
    }
    events.push(AssistantEvent::MessageStop);

    (events, saw_stop)
}

#[cfg(test)]
mod paid_wire_tests {
    use super::*;
    use chela_context::paid_budget::{estimate_micros, BudgetError, BudgetLedger, SendGuard};
    use std::io::{BufRead, BufReader, Read, Write};
    use std::net::TcpListener;
    use std::sync::Arc;
    use std::time::{Duration, Instant};

    #[test]
    fn paid_openai_wire_reserves_and_settles_conservatively() {
        let req = OpenAIChatRequest {
            model: "gpt-5.5".into(),
            messages: vec![],
            tools: None,
            max_tokens: Some(64),
            max_completion_tokens: None,
            stream: true,
            stream_options: None,
            thinking: None,
        };
        let body = serde_json::to_vec(&req).unwrap();
        let cap = estimate_micros(&req.model, None, body.len() as u32 + 256, 64).unwrap();
        let dir =
            std::env::temp_dir().join(format!("chela-openai-paid-wire-{}", std::process::id()));
        std::fs::create_dir(&dir).unwrap();
        struct Cleanup(std::path::PathBuf);
        impl Drop for Cleanup {
            fn drop(&mut self) {
                let _ = std::fs::remove_dir_all(&self.0);
            }
        }
        let dir = Cleanup(dir);
        let runtime = tokio::runtime::Runtime::new().unwrap();
        let mut missing = OpenAIClient::new(Credential::new("fixture"));
        missing.set_send_guard(
            crate::ProviderKind::OpenAI,
            Some(Arc::new(BudgetLedger::new(dir.0.join("unused"), cap))),
        );
        let result = runtime.block_on(missing.stream_chat(&OpenAIChatRequest {
            max_tokens: None,
            ..req.clone()
        }));
        assert!(result
            .err()
            .unwrap()
            .to_string()
            .contains("max_completion_tokens"));
        let done = "data: [DONE]\n\n";
        let partial_usage = "data: {\"model\":\"gpt-5.5\",\"choices\":[{\"delta\":{},\"finish_reason\":\"stop\"}],\"usage\":{\"prompt_tokens\":2,\"completion_tokens\":3}}\n\ndata: [DONE]\n\n";
        let final_usage = |model: &str| {
            format!(
            "data: {{\"model\":\"{model}\",\"choices\":[],\"usage\":{{\"prompt_tokens\":2,\"completion_tokens\":3}}}}\n\n{done}"
        )
        };
        // 2 input × 2.5 + 3 output × 10 = 35 micros at the built-in rate.
        for (i, (status, payload, spent)) in [
            (Some("502 Bad Gateway"), "{}", cap),
            (Some("401 Unauthorized"), "{}", 0),
            (Some("200 OK"), done, cap),
            (Some("200 OK"), partial_usage, cap),
            (Some("200 OK"), &final_usage("gpt-5.5-2026-01-02"), 35),
            (Some("200 OK"), &final_usage("gpt-4o"), 35),
            (Some("200 OK"), &final_usage("fixture-unknown"), cap),
            (Some("200 OK"), &final_usage("claude-opus-5"), cap),
            (None, "", cap), // request read, then drop before status
            (None, "", 0),   // connection refused before sending
        ]
        .into_iter()
        .enumerate()
        {
            let listener = TcpListener::bind("127.0.0.1:0").unwrap();
            let mut client = OpenAIClient::new(Credential::new("fixture"))
                .with_base_url(format!("http://{}", listener.local_addr().unwrap()));
            let ledger = Arc::new(BudgetLedger::new(dir.0.join(format!("{i}.db")), cap));
            client.set_send_guard(crate::ProviderKind::OpenAI, Some(ledger.clone()));
            let mut probe = Some(listener.try_clone().unwrap());
            let server = if i == 9 {
                drop(probe.take());
                drop(listener);
                None
            } else {
                let body = body.clone();
                let payload = payload.to_owned();
                let ledger = ledger.clone();
                Some(std::thread::spawn(move || {
                    let (mut socket, _) = listener.accept().unwrap();
                    socket
                        .set_read_timeout(Some(Duration::from_secs(3)))
                        .unwrap();
                    let mut reader = BufReader::new(&mut socket);
                    let mut line = String::new();
                    while reader.read_line(&mut line).unwrap() != 0 && line != "\r\n" {
                        line.clear();
                    }
                    let mut wire = vec![0; body.len()];
                    reader.read_exact(&mut wire).unwrap();
                    assert_eq!(wire, body);
                    assert!(
                        matches!(ledger.reserve(1), Err(BudgetError::Exhausted)),
                        "hold must already exist at the wire"
                    );
                    if let Some(status) = status {
                        write!(socket, "HTTP/1.1 {status}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{payload}", payload.len()).unwrap();
                    }
                }))
            };
            client.attempt_deadline = Some(Instant::now() + Duration::from_secs(3));
            let result = runtime.block_on(client.stream_chat(&req));
            if let Some(server) = server {
                server.join().unwrap();
            }
            match status {
                Some("200 OK") => {
                    result.unwrap();
                }
                Some("401 Unauthorized") => assert!(result.unwrap_err().is_auth_failure()),
                Some("502 Bad Gateway") => assert!(
                    matches!(result, Err(ApiError::Api { status, .. }) if status.as_u16() == 502)
                ),
                _ => assert!(
                    matches!(result, Err(ApiError::Http(error)) if error.is_connect() == (i == 9))
                ),
            }
            if i == 0 {
                client.attempt_deadline = Some(Instant::now() + Duration::from_secs(1));
                let retry = runtime.block_on(client.stream_chat(&req));
                assert!(matches!(
                    retry,
                    Err(ApiError::PaidBudget(BudgetError::Exhausted, ..))
                ));
                let probe = probe.unwrap();
                probe.set_nonblocking(true).unwrap();
                assert!(
                    matches!(probe.accept(), Err(e) if e.kind() == std::io::ErrorKind::WouldBlock)
                );
            }
            assert!(
                matches!(ledger.reserve(cap - spent + 1), Err(BudgetError::Exhausted)),
                "case {i}"
            );
            let _reservation = ledger
                .reserve(cap - spent)
                .unwrap_or_else(|e| panic!("case {i}: {e}"));
        }
    }
}

#[cfg(test)]
mod serving_model_tests {
    use super::*;

    /// One call's chunks as the wire sends them: a text delta, a stop, then the usage chunk.
    fn stream(model: &str) -> Vec<OpenAIStreamChunk> {
        let model = if model.is_empty() {
            String::new()
        } else {
            format!(r#""model":"{model}","#)
        };
        [
            r#""choices":[{"index":0,"delta":{"content":"hi"},"finish_reason":null}]"#,
            r#""choices":[{"index":0,"delta":{},"finish_reason":"stop"}]"#,
            r#""choices":[],"usage":{"prompt_tokens":1000,"completion_tokens":200,"total_tokens":1200}"#,
        ]
        .iter()
        .map(|body| serde_json::from_str(&format!("{{{model}{body}}}")).expect("chunk"))
        .collect()
    }

    /// A recorded call: its model and its (input, output) usage.
    type Call<'a> = (Option<&'a str>, Option<(u32, u32)>);

    fn calls(events: &[AssistantEvent]) -> Vec<Call<'_>> {
        events
            .iter()
            .filter_map(|event| match event {
                AssistantEvent::SubprocessCall { model, usage } => Some((
                    model.as_deref(),
                    usage.map(|u| (u.input_tokens, u.output_tokens)),
                )),
                _ => None,
            })
            .collect()
    }

    /// chela#1003 (C3): a chat-completions stream whose chunks name another model than the
    /// request is one call at that model with the stream's usage, before the stop.
    #[test]
    fn a_stream_naming_another_model_is_a_call_at_that_model() {
        let (events, finished) = tagged_events(stream("glm-5.3-turbo"), "glm-5.2");
        assert!(finished);
        assert_eq!(calls(&events), [(Some("glm-5.3-turbo"), Some((1000, 200)))]);
        let at = |want: fn(&AssistantEvent) -> bool| events.iter().position(want);
        let call = at(|e| matches!(e, AssistantEvent::SubprocessCall { .. }));
        assert!(
            call < at(|e| matches!(e, AssistantEvent::MessageStop)),
            "{events:?}"
        );
    }

    /// The requested model, or no model at all, adds no call: the active model stands.
    #[test]
    fn a_stream_naming_the_requested_model_or_none_adds_no_call() {
        for named in ["glm-5.2", "GLM-5.2", ""] {
            let (events, _) = tagged_events(stream(named), "glm-5.2");
            assert_eq!(calls(&events), [], "{named:?}");
        }
    }
}

#[cfg(test)]
mod cached_tokens_tests {
    use super::*;

    fn usage_of(json: &str) -> TokenUsage {
        let chunk: OpenAIStreamChunk = serde_json::from_str(json).unwrap();
        let (events, _) = openai_chunks_to_events(vec![chunk]);
        events
            .into_iter()
            .find_map(|e| match e {
                AssistantEvent::Usage(u) => Some(u),
                _ => None,
            })
            .expect("usage event")
    }

    #[test]
    fn cached_tokens_split_from_prompt_tokens() {
        let u = usage_of(
            r#"{"choices":[],"usage":{"prompt_tokens":1234,"completion_tokens":5,"total_tokens":1239,"prompt_tokens_details":{"cached_tokens":1000}}}"#,
        );
        assert_eq!((u.input_tokens, u.cache_read_input_tokens), (234, 1000));
    }

    #[test]
    fn absent_or_null_cached_tokens_keeps_full_input() {
        for j in [
            r#"{"choices":[],"usage":{"prompt_tokens":1234,"completion_tokens":5}}"#,
            r#"{"choices":[],"usage":{"prompt_tokens":1234,"completion_tokens":5,"prompt_tokens_details":null}}"#,
            r#"{"choices":[],"usage":{"prompt_tokens":1234,"completion_tokens":5,"prompt_tokens_details":{"cached_tokens":null}}}"#,
        ] {
            let u = usage_of(j);
            assert_eq!((u.input_tokens, u.cache_read_input_tokens), (1234, 0));
        }
    }

    #[test]
    fn cached_tokens_above_prompt_is_clamped() {
        let u = usage_of(
            r#"{"choices":[],"usage":{"prompt_tokens":100,"completion_tokens":5,"prompt_tokens_details":{"cached_tokens":500}}}"#,
        );
        assert_eq!((u.input_tokens, u.cache_read_input_tokens), (0, 100));
    }
}

#[cfg(test)]
mod plan_note_tests {
    use super::*;
    use chela_context::{ContentBlock, ConversationMessage};

    #[test]
    fn openai_messages_task_state_last_and_prefix_stable() {
        let user = [ConversationMessage::user_text("go")];
        let plain = messages_to_openai(Some("sys"), &user, None, false);
        let first = messages_to_openai(Some("sys"), &user, Some("[ ] AC1"), false);
        let second = messages_to_openai(Some("sys"), &user, Some("[x] AC1"), false);
        assert_eq!(
            serde_json::to_value(&first[..plain.len()]).unwrap(),
            serde_json::to_value(&plain).unwrap()
        );
        assert_eq!(
            serde_json::to_value(&first[..first.len() - 1]).unwrap(),
            serde_json::to_value(&second[..second.len() - 1]).unwrap()
        );
        assert_eq!(first.last().unwrap().role, "user");
        assert!(first
            .last()
            .unwrap()
            .content
            .as_ref()
            .unwrap()
            .as_str()
            .unwrap()
            .starts_with("[chela control plane:"));
        let tool = [ConversationMessage::tool_result("t1", "bash", "ok", false)];
        let with_tool = messages_to_openai(None, &tool, Some("state"), false);
        assert_eq!(with_tool[0].role, "tool");
        assert_eq!(with_tool[1].role, "user");
        assert_eq!(messages_to_openai(None, &[], Some("state"), false).len(), 1);
    }

    /// chela#651 P1d-2 B18 (OpenAI): a plan note after a tool batch reaches the
    /// request as its own `user` message after the `tool` message (a block inside
    /// the tool message would be dropped).
    #[test]
    fn a_plan_note_after_tool_results_is_its_own_user_message() {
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
        let out = messages_to_openai(None, &messages, None, false);
        let roles: Vec<&str> = out.iter().map(|m| m.role.as_str()).collect();
        assert_eq!(roles, ["assistant", "tool", "user"]);
        assert_eq!(
            out[2].content,
            Some(Value::String(
                "[plan] plan-1-a: the user cancelled the plan; stop executing its steps.".into()
            ))
        );
    }
}

#[cfg(test)]
mod reasoning_tests {
    use super::*;
    use chela_context::{ContentBlock, ConversationMessage};

    const SSE: &str = concat!(
        "data: {\"model\":\"m\",\"choices\":[{\"delta\":{\"reasoning_content\":\"think \"}}]}\n\n",
        "data: {\"model\":\"m\",\"choices\":[{\"delta\":{\"reasoning_content\":\"hard\"}}]}\n\n",
        "data: {\"model\":\"m\",\"choices\":[{\"delta\":{\"content\":\"Hi\"}}]}\n\n",
        "data: {\"model\":\"m\",\"choices\":[{\"delta\":{\"tool_calls\":[{\"index\":0,\"id\":\"c1\",\"function\":{\"name\":\"t\",\"arguments\":\"{}\"}}]},\"finish_reason\":\"tool_calls\"}]}\n\n",
        "data: [DONE]\n\n",
    );

    struct Collect<'a>(&'a mut Vec<String>);
    impl chela_kernel::LiveSink for Collect<'_> {
        fn delta(&mut self, text: &str) {
            self.0.push(text.to_string());
        }
        fn discard(&mut self) {}
    }

    /// Serve `SSE` once; return what the client saw (events, live deltas).
    fn stream(thinking: Option<Value>) -> (Vec<AssistantEvent>, Vec<String>) {
        use std::io::{Read, Write};
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
        let addr = listener.local_addr().expect("addr");
        let server = std::thread::spawn(move || {
            let (mut conn, _) = listener.accept().expect("accept");
            let _ = conn.read(&mut [0u8; 8192]);
            let head = format!(
                "HTTP/1.1 200 OK\r\ncontent-type: text/event-stream\r\n\
                 content-length: {}\r\nconnection: close\r\n\r\n",
                SSE.len()
            );
            let _ = conn.write_all(head.as_bytes());
            let _ = conn.write_all(SSE.as_bytes());
        });
        let client =
            OpenAIClient::new(Credential::new("key")).with_base_url(format!("http://{addr}"));
        let request = OpenAIChatRequest {
            model: "m".to_string(),
            messages: vec![],
            tools: None,
            max_tokens: None,
            max_completion_tokens: None,
            stream: true,
            stream_options: None,
            thinking,
        };
        let mut deltas = Vec::new();
        let (events, _) = tokio::runtime::Runtime::new()
            .expect("rt")
            .block_on(client.stream_chat_with(&request, &mut Collect(&mut deltas)))
            .expect("stream");
        server.join().expect("server");
        (events, deltas)
    }

    /// T1 + T5 (sink): reasoning, then text, then a tool call are three kinds of event, and
    /// only the text reaches the live sink.
    #[test]
    fn reasoning_content_is_its_own_event_and_never_a_text_delta() {
        let (events, deltas) = stream(Some(serde_json::json!({"type": "enabled"})));
        assert_eq!(
            &events[..4],
            [
                AssistantEvent::ReasoningDelta("think ".into()),
                AssistantEvent::ReasoningDelta("hard".into()),
                AssistantEvent::TextDelta("Hi".into()),
                AssistantEvent::ToolUse {
                    id: "c1".into(),
                    name: "t".into(),
                    input: "{}".into()
                },
            ]
        );
        assert_eq!(deltas, ["Hi"], "reasoning must not reach the live sink");
    }

    /// A request that does not echo reasoning (no `thinking`) does not keep it either.
    #[test]
    fn reasoning_is_dropped_when_the_request_does_not_echo_it() {
        let (events, deltas) = stream(None);
        assert!(!events
            .iter()
            .any(|e| matches!(e, AssistantEvent::ReasoningDelta(_))));
        assert_eq!(deltas, ["Hi"]);
    }

    fn history() -> Vec<ConversationMessage> {
        vec![
            ConversationMessage::user_text("go"),
            ConversationMessage::assistant(vec![
                ContentBlock::Reasoning {
                    text: "secret chain".into(),
                },
                ContentBlock::ToolUse {
                    id: "t1".into(),
                    name: "bash".into(),
                    input: "{}".into(),
                },
            ]),
            ConversationMessage::tool_result("t1", "bash", "ok", false),
        ]
    }

    /// T4: the echo is opt-in; every other request carries no `reasoning_content` key.
    #[test]
    fn reasoning_is_echoed_only_when_asked_and_only_on_the_assistant_message() {
        let off = serde_json::to_string(&messages_to_openai(None, &history(), None, false))
            .expect("json");
        assert!(!off.contains("reasoning_content") && !off.contains("secret chain"));
        let on = messages_to_openai(None, &history(), None, true);
        let roles: Vec<(&str, Option<&str>)> = on
            .iter()
            .map(|m| (m.role.as_str(), m.reasoning_content.as_deref()))
            .collect();
        assert_eq!(
            roles,
            [
                ("user", None),
                ("assistant", Some("secret chain")),
                ("tool", None)
            ]
        );
    }

    /// A turn with no Reasoning block (another provider's turn after a `/model` switch, or a
    /// turn that streamed none) still carries `reasoning_content: ""` on an echo request.
    #[test]
    fn an_assistant_turn_without_reasoning_echoes_an_empty_string() {
        let mut messages = history();
        messages[1].blocks.remove(0);
        let on = serde_json::to_value(messages_to_openai(None, &messages, None, true)).unwrap();
        assert_eq!(on[1]["role"], "assistant");
        assert_eq!(on[1]["reasoning_content"], "");
        assert!(
            on[0].get("reasoning_content").is_none() && on[2].get("reasoning_content").is_none()
        );
        let off = serde_json::to_string(&messages_to_openai(None, &messages, None, false)).unwrap();
        assert!(!off.contains("reasoning_content"));
    }

    /// L2: only assistant turns after the last user prompt (the current tool loop) echo their
    /// reasoning; every older one still carries the key, as `""`.
    #[test]
    fn only_the_current_tool_loop_echoes_its_reasoning() {
        let turn = |reasoning: &str, id: &str| {
            ConversationMessage::assistant(vec![
                ContentBlock::Reasoning {
                    text: reasoning.into(),
                },
                ContentBlock::ToolUse {
                    id: id.into(),
                    name: "bash".into(),
                    input: "{}".into(),
                },
            ])
        };
        let messages = vec![
            ConversationMessage::user_text("first"),
            turn("old-1", "t1"),
            ConversationMessage::tool_result("t1", "bash", "ok", false),
            turn("old-2", "t2"),
            ConversationMessage::tool_result("t2", "bash", "ok", false),
            ConversationMessage::user_text("second"),
            turn("cur-1", "t3"),
            ConversationMessage::tool_result("t3", "bash", "ok", false),
            turn("cur-2", "t4"),
            ConversationMessage::tool_result("t4", "bash", "ok", false),
        ];
        let on = messages_to_openai(None, &messages, None, true);
        let echoed: Vec<&str> = on
            .iter()
            .filter(|m| m.role == "assistant")
            .map(|m| {
                m.reasoning_content
                    .as_deref()
                    .expect("every turn has the key")
            })
            .collect();
        assert_eq!(echoed, ["", "", "cur-1", "cur-2"]);
        let body = serde_json::to_string(&on).unwrap();
        assert!(!body.contains("old-1") && !body.contains("old-2"), "{body}");
        // No user message at all: nothing marks an older loop, so every turn echoes.
        let echoed: Vec<_> = messages_to_openai(None, &messages[1..5], None, true)
            .iter()
            .filter(|m| m.role == "assistant")
            .map(|m| m.reasoning_content.clone().unwrap())
            .collect();
        assert_eq!(echoed, ["old-1", "old-2"]);
    }

    /// chela#1288 F2: a user message the kernel injected mid-loop (here a plan note) goes out
    /// as a normal user message but does not end the loop, so `cur-1` still echoes. The next
    /// genuine prompt does end it.
    #[test]
    fn an_injected_user_message_keeps_the_tool_loop_open() {
        let turn = |reasoning: &str, id: &str| {
            ConversationMessage::assistant(vec![
                ContentBlock::Reasoning {
                    text: reasoning.into(),
                },
                ContentBlock::ToolUse {
                    id: id.into(),
                    name: "bash".into(),
                    input: "{}".into(),
                },
            ])
        };
        let echoed_and_users = |messages: &[ConversationMessage]| {
            let wire = messages_to_openai(None, messages, None, true);
            let echoed: Vec<String> = wire
                .iter()
                .filter(|m| m.role == "assistant")
                .map(|m| m.reasoning_content.clone().expect("every turn has the key"))
                .collect();
            let users: Vec<Option<Value>> = wire
                .iter()
                .filter(|m| m.role == "user")
                .map(|m| m.content.clone())
                .collect();
            (echoed, users)
        };
        let mut messages = vec![
            ConversationMessage::user_text("first"),
            turn("cur-1", "t1"),
            ConversationMessage::tool_result("t1", "bash", "ok", false),
            ConversationMessage::injected_text("[plan] note"),
            turn("cur-2", "t2"),
            ConversationMessage::tool_result("t2", "bash", "ok", false),
        ];
        let (echoed, users) = echoed_and_users(&messages);
        assert_eq!(echoed, ["cur-1", "cur-2"]);
        assert_eq!(
            users,
            [
                Some(Value::String("first".into())),
                Some(Value::String("[plan] note".into()))
            ]
        );
        messages.push(ConversationMessage::user_text("second"));
        messages.push(turn("new-1", "t3"));
        messages.push(ConversationMessage::tool_result("t3", "bash", "ok", false));
        let (echoed, _) = echoed_and_users(&messages);
        assert_eq!(echoed, ["", "", "new-1"]);
    }

    #[test]
    fn several_reasoning_blocks_are_joined_not_overwritten() {
        let mut messages = history();
        messages[1].blocks.insert(
            1,
            ContentBlock::Reasoning {
                text: " and more".into(),
            },
        );
        let on = messages_to_openai(None, &messages, None, true);
        assert_eq!(
            on[1].reasoning_content.as_deref(),
            Some("secret chain and more")
        );
    }

    fn chunks(json: &[&str]) -> Vec<OpenAIStreamChunk> {
        json.iter()
            .map(|j| serde_json::from_str(j).unwrap())
            .collect()
    }

    /// A turn of reasoning and nothing else says why, naming the finish reason.
    #[test]
    fn a_reasoning_only_turn_warns_with_its_finish_reason() {
        for reason in ["length", "stop"] {
            let reasoning = r#"{"choices":[{"delta":{"reasoning_content":"abcde"}}]}"#;
            let finish = format!(r#"{{"choices":[{{"delta":{{}},"finish_reason":"{reason}"}}]}}"#);
            let (events, _) = openai_chunks_to_events(chunks(&[reasoning, &finish]));
            assert!(
                events.iter().any(|e| matches!(e, AssistantEvent::ProviderWarning(w)
                    if w == &format!("turn carried only 5 chars of reasoning and no text or tool call (finish_reason={reason})"))),
                "{events:?}"
            );
        }
    }

    #[test]
    fn a_reasoning_turn_with_text_or_a_tool_call_does_not_warn() {
        let reasoning = r#"{"choices":[{"delta":{"reasoning_content":"abcde"}}]}"#;
        let text = r#"{"choices":[{"delta":{"content":"hi"},"finish_reason":"stop"}]}"#;
        let (events, _) = openai_chunks_to_events(chunks(&[reasoning, text]));
        assert!(!events
            .iter()
            .any(|e| matches!(e, AssistantEvent::ProviderWarning(_))));
    }

    #[test]
    fn echoed_reasoning_is_redacted_like_content() {
        let redactor = SecretRedactor::new(&std::collections::HashMap::from([(
            "K".to_string(),
            "sk-live-123".to_string(),
        )]));
        let mut request = OpenAIChatRequest {
            model: "m".to_string(),
            messages: vec![OpenAIMessage {
                role: "assistant".to_string(),
                reasoning_content: Some("the key is sk-live-123".to_string()),
                ..Default::default()
            }],
            tools: None,
            max_tokens: None,
            max_completion_tokens: None,
            stream: true,
            stream_options: None,
            thinking: None,
        };
        request.redact_secrets(&redactor);
        assert!(!request.messages[0]
            .reasoning_content
            .as_deref()
            .unwrap()
            .contains("sk-live-123"));
    }
}

#[cfg(test)]
mod live_tests {
    use super::*;

    struct Collect<'a>(&'a mut Vec<String>);
    impl chela_kernel::LiveSink for Collect<'_> {
        fn delta(&mut self, text: &str) {
            self.0.push(text.to_string());
        }
        fn discard(&mut self) {}
    }

    /// chela#1192 K1: the live deltas are the `TextDelta` events' text, in order; an empty
    /// `content` and a tool-call chunk hand out nothing; the sink changes no event.
    #[test]
    fn live_deltas_equal_the_final_text_and_change_no_event() {
        use std::io::{Read, Write};
        const SSE: &str = concat!(
            "data: {\"model\":\"m\",\"choices\":[{\"delta\":{\"content\":\"Hel\"}}]}\n\n",
            "data: {\"choices\":[{\"delta\":{\"content\":\"\"}}]}\n\n",
            "data: {\"choices\":[{\"delta\":{\"tool_calls\":[{\"index\":0,\"id\":\"c1\",",
            "\"function\":{\"name\":\"bash\",\"arguments\":\"{}\"}}]}}]}\n\n",
            "data: {\"choices\":[{\"delta\":{\"content\":\"lo\"},\"finish_reason\":\"stop\"}]}\n\n",
            "data: [DONE]\n\n",
        );
        let run = |live: bool| {
            let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
            let addr = listener.local_addr().expect("addr");
            let server = std::thread::spawn(move || {
                let (mut conn, _) = listener.accept().expect("accept");
                let mut buffer = [0u8; 8192];
                let _ = conn.read(&mut buffer);
                let head = format!(
                    "HTTP/1.1 200 OK\r\ncontent-type: text/event-stream\r\n\
                     content-length: {}\r\nconnection: close\r\n\r\n",
                    SSE.len()
                );
                let _ = conn.write_all(head.as_bytes());
                let _ = conn.write_all(SSE.as_bytes());
                let _ = conn.flush();
            });
            let client =
                OpenAIClient::new(Credential::new("key")).with_base_url(format!("http://{addr}"));
            let request = OpenAIChatRequest {
                model: "m".to_string(),
                messages: vec![],
                tools: None,
                max_tokens: None,
                max_completion_tokens: None,
                stream: true,
                stream_options: None,
                thinking: None,
            };
            let runtime = tokio::runtime::Runtime::new().expect("rt");
            let mut deltas = Vec::new();
            let outcome = if live {
                runtime.block_on(client.stream_chat_with(&request, &mut Collect(&mut deltas)))
            } else {
                runtime.block_on(client.stream_chat(&request))
            };
            server.join().expect("server");
            (outcome.expect("stream"), deltas)
        };
        let ((live_events, live_done), deltas) = run(true);
        let ((plain_events, plain_done), none) = run(false);
        let final_text: String = live_events
            .iter()
            .filter_map(|e| match e {
                AssistantEvent::TextDelta(t) => Some(t.as_str()),
                _ => None,
            })
            .collect();
        assert_eq!(deltas, ["Hel", "lo"]);
        assert_eq!(deltas.concat(), final_text);
        assert!(none.is_empty());
        assert_eq!(live_events, plain_events);
        assert_eq!((live_done, plain_done), (true, true));
    }

    /// chela#1192 K1 (R1 Medium): an HTTP 200 stream that fails with an error frame AFTER a
    /// delta returns the error; the delta was handed out and the caller retracts it.
    #[test]
    fn an_error_frame_after_a_delta_is_an_error_with_the_delta_handed_out() {
        use std::io::{Read, Write};
        const SSE: &str = concat!(
            "data: {\"model\":\"m\",\"choices\":[{\"delta\":{\"content\":\"Hel\"}}]}\n\n",
            "data: {\"error\":{\"type\":\"overloaded\",\"message\":\"try later\"}}\n\n",
        );
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
        let addr = listener.local_addr().expect("addr");
        let server = std::thread::spawn(move || {
            let (mut conn, _) = listener.accept().expect("accept");
            let mut buffer = [0u8; 8192];
            let _ = conn.read(&mut buffer);
            let head = format!(
                "HTTP/1.1 200 OK\r\ncontent-type: text/event-stream\r\n\
                 content-length: {}\r\nconnection: close\r\n\r\n",
                SSE.len()
            );
            let _ = conn.write_all(head.as_bytes());
            let _ = conn.write_all(SSE.as_bytes());
            let _ = conn.flush();
        });
        let client =
            OpenAIClient::new(Credential::new("key")).with_base_url(format!("http://{addr}"));
        let request = OpenAIChatRequest {
            model: "m".to_string(),
            messages: vec![],
            tools: None,
            max_tokens: None,
            max_completion_tokens: None,
            stream: true,
            stream_options: None,
            thinking: None,
        };
        let runtime = tokio::runtime::Runtime::new().expect("rt");
        let mut deltas = Vec::new();
        let outcome =
            runtime.block_on(client.stream_chat_with(&request, &mut Collect(&mut deltas)));
        server.join().expect("server");
        assert!(outcome.is_err(), "the error frame is an error");
        assert_eq!(deltas, ["Hel"]);
    }
}

/// chela#1262: a 500 whose body never arrives ends at the attempt deadline, not `READ_TIMEOUT`.
/// chela#1263: it keeps its status and class.
#[cfg(test)]
mod error_body_deadline {
    use super::*;
    use std::io::{Read, Write};
    use std::net::TcpListener;
    use std::sync::mpsc;
    use std::time::{Duration, Instant};

    const STALLED_500_HEAD: &str = "HTTP/1.1 500 Internal Server Error\r\n\
        content-type: text/plain\r\ncontent-length: 64\r\n\r\n";

    /// Loopback server: reads the request, writes `head` (status line and headers), then stalls.
    fn stall_after_headers(head: &'static str) -> std::net::SocketAddr {
        let listener = TcpListener::bind(("127.0.0.1", 0)).expect("bind");
        let addr = listener.local_addr().expect("addr");
        std::thread::spawn(move || {
            if let Ok((mut stream, _)) = listener.accept() {
                let mut buffer = [0_u8; 4096];
                let _ = stream.read(&mut buffer);
                let _ = stream.write_all(head.as_bytes());
                let _ = stream.flush();
                std::thread::sleep(Duration::from_secs(30));
            }
        });
        addr
    }

    /// Run one `stream_chat` against `addr` with a 300 ms attempt deadline, bounded at 2 s.
    fn stalled_stream_chat(addr: std::net::SocketAddr) -> (ApiError, Duration) {
        let (tx, rx) = mpsc::channel();
        std::thread::spawn(move || {
            let runtime = tokio::runtime::Runtime::new().expect("runtime");
            let mut client =
                OpenAIClient::new(Credential::new("key")).with_base_url(format!("http://{addr}"));
            client.http = chela_rpc::tls::client_builder()
                .connect_timeout(CONNECT_TIMEOUT)
                .read_timeout(READ_TIMEOUT)
                .no_proxy()
                .build()
                .expect("http");
            client.attempt_deadline = Some(Instant::now() + Duration::from_millis(300));
            let request = OpenAIChatRequest {
                model: "m".to_string(),
                messages: vec![],
                tools: None,
                max_tokens: None,
                max_completion_tokens: None,
                stream: true,
                stream_options: None,
                thinking: None,
            };
            let started = Instant::now();
            let result = runtime.block_on(client.stream_chat(&request));
            let _ = tx.send((result.map(|_| ()), started.elapsed()));
        });
        let (result, elapsed) = rx
            .recv_timeout(Duration::from_secs(2))
            .expect("attempt deadline did not fire");
        (
            result.expect_err("a stalled error body must hit the deadline"),
            elapsed,
        )
    }

    #[test]
    fn stalled_500_error_body_keeps_its_status() {
        let (error, elapsed) = stalled_stream_chat(stall_after_headers(STALLED_500_HEAD));
        // chela#1239: the attempt used its whole deadline, so it is not retryable (no new budget).
        assert!(!error.is_retryable(), "{error:?}");
        assert_eq!(
            error.to_string(),
            "openai returned 500 Internal Server Error: \
             <500 Internal Server Error error body not read before the attempt deadline>"
        );
        assert!(
            elapsed < READ_TIMEOUT && elapsed < Duration::from_secs(2),
            "{elapsed:?}"
        );
    }

    #[test]
    fn stalled_429_error_body_keeps_status_and_retry_after() {
        let (error, _) = stalled_stream_chat(stall_after_headers(
            "HTTP/1.1 429 Too Many Requests\r\nretry-after: 7\r\ncontent-length: 64\r\n\r\n",
        ));
        let ApiError::Api {
            status,
            body,
            rate_limit,
            ..
        } = &error
        else {
            panic!("{error:?}")
        };
        assert_eq!(
            (status.as_u16(), body.as_str(), rate_limit.retry_after),
            (
                429,
                "<429 Too Many Requests error body not read before the attempt deadline>",
                Some(Duration::from_secs(7))
            )
        );
        assert!(error.is_rate_limited());
    }

    /// One-shot loopback server: reads the request, answers `status` with `payload`.
    fn serve_once(
        status: &'static str,
        payload: &'static str,
    ) -> (String, std::thread::JoinHandle<()>) {
        use std::io::{Read, Write};
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
        let url = format!("http://{}", listener.local_addr().expect("addr"));
        let handle = std::thread::spawn(move || {
            let (mut conn, _) = listener.accept().expect("accept");
            let mut buffer = [0u8; 8192];
            let _ = conn.read(&mut buffer);
            let head = format!(
                "HTTP/1.1 {status}\r\ncontent-type: text/event-stream\r\n\
                 content-length: {}\r\nconnection: close\r\n\r\n",
                payload.len()
            );
            let _ = conn.write_all(head.as_bytes());
            let _ = conn.write_all(payload.as_bytes());
        });
        (url, handle)
    }

    fn deepseek_request() -> OpenAIChatRequest {
        OpenAIChatRequest {
            model: "deepseek-flash".to_string(),
            messages: vec![],
            tools: None,
            max_tokens: None,
            max_completion_tokens: Some(64),
            stream: true,
            stream_options: None,
            thinking: None,
        }
    }

    fn labelled_error(kind: crate::ProviderKind, status: &'static str) -> ApiError {
        let (url, server) = serve_once(status, "{}");
        let client = OpenAIClient::new(Credential::new("key"))
            .with_provider_label(kind)
            .with_base_url(url);
        let runtime = tokio::runtime::Runtime::new().expect("rt");
        let error = runtime
            .block_on(client.stream_chat(&deepseek_request()))
            .expect_err("an error status");
        server.join().expect("server");
        error
    }

    /// A DeepSeek/OpenCode client labels its API errors, so the `deepseek returned ` and
    /// `opencode returned ` status contexts are what production actually renders.
    #[test]
    fn api_errors_carry_the_provider_label() {
        use crate::ProviderKind::{DeepSeek, OpenAI, OpenCode, GLM};
        let rate_limited = labelled_error(DeepSeek, "429 Too Many Requests");
        assert!(
            rate_limited
                .to_string()
                .starts_with("deepseek returned 429"),
            "{rate_limited}"
        );
        assert!(rate_limited.is_rate_limited());
        let down = labelled_error(DeepSeek, "503 Service Unavailable");
        assert!(
            down.to_string().starts_with("deepseek returned 503"),
            "{down}"
        );
        assert!(matches!(
            down,
            ApiError::Api {
                retryable: true,
                ..
            }
        ));
        for (kind, label) in [(OpenCode, "opencode"), (GLM, "zai"), (OpenAI, "openai")] {
            let error = labelled_error(kind, "503 Service Unavailable");
            assert!(
                error
                    .to_string()
                    .starts_with(&format!("{label} returned 503")),
                "{error}"
            );
        }
        // An unlabelled client keeps the historical default.
        let (url, server) = serve_once("503 Service Unavailable", "{}");
        let client = OpenAIClient::new(Credential::new("key")).with_base_url(url);
        let runtime = tokio::runtime::Runtime::new().expect("rt");
        let error = runtime
            .block_on(client.stream_chat(&deepseek_request()))
            .unwrap_err();
        server.join().expect("server");
        assert!(
            error.to_string().starts_with("openai returned 503"),
            "{error}"
        );
    }

    /// DeepSeek/OpenCode HTTP 402 is out-of-credit; the status plus the label is the signal.
    #[test]
    fn deepseek_and_opencode_402_is_credits_exhausted() {
        use crate::ProviderKind::{DeepSeek, OpenAI, OpenCode};
        assert!(labelled_error(DeepSeek, "402 Payment Required").is_credits_exhausted());
        assert!(labelled_error(OpenCode, "402 Payment Required").is_credits_exhausted());
        assert!(!labelled_error(OpenAI, "402 Payment Required").is_credits_exhausted());
        assert!(!labelled_error(DeepSeek, "401 Unauthorized").is_credits_exhausted());
    }

    /// The c8a8c0b bug path: with a paid ledger, a `deepseek-flash` send is reserved and then
    /// settled at actual usage, not refused for unknown pricing.
    #[test]
    fn paid_deepseek_send_is_reserved_and_settled() {
        let request = deepseek_request();
        let body = serde_json::to_vec(&request).unwrap();
        let cap = chela_context::paid_budget::estimate_micros(
            &request.model,
            None,
            body.len() as u32 + 256,
            64,
        )
        .unwrap();
        let dir = std::env::temp_dir().join(format!("chela-deepseek-paid-{}", std::process::id()));
        std::fs::create_dir(&dir).unwrap();
        struct Cleanup(std::path::PathBuf);
        impl Drop for Cleanup {
            fn drop(&mut self) {
                let _ = std::fs::remove_dir_all(&self.0);
            }
        }
        let dir = Cleanup(dir);
        let ledger = std::sync::Arc::new(chela_context::paid_budget::BudgetLedger::new(
            dir.0.join("ds.db"),
            cap + 100,
        ));
        let runtime = tokio::runtime::Runtime::new().unwrap();
        // The ledger holds one reservation plus 100 micro-USD: the second send only fits if
        // the first settled near its actual cost (2 in + 3 out is a few micro-USD), not at the
        // reservation.
        assert!(cap > 100, "{cap}");
        for _ in 0..2 {
            let (url, server) = serve_once(
                "200 OK",
                "data: {\"model\":\"deepseek-flash\",\"choices\":[],\"usage\":{\"prompt_tokens\":2,\"completion_tokens\":3}}\n\ndata: [DONE]\n\n",
            );
            let mut client = OpenAIClient::new(Credential::new("fixture")).with_base_url(url);
            client.set_send_guard(crate::ProviderKind::DeepSeek, Some(ledger.clone()));
            runtime
                .block_on(client.stream_chat(&request))
                .expect("a priced paid send is not refused");
            server.join().unwrap();
        }
    }
}

/// chela#1288 F3: `set_send_guard` installs the paid guard for a metered endpoint and none for
/// OpenCode Go (flat subscription); a guard is never installed by a `None`.
#[cfg(test)]
mod send_guard_install {
    use super::*;
    use crate::ProviderKind;
    use chela_context::paid_budget::{BudgetError, Reservation, SendGuard, Settlement};
    use std::sync::Arc;

    struct Refuse;
    impl SendGuard for Refuse {
        fn reserve(&self, _estimate_micros: i64) -> Result<Reservation, BudgetError> {
            Err(BudgetError::Exhausted)
        }
        fn settle(&self, _: Reservation, _: Settlement) -> Result<bool, BudgetError> {
            Ok(false)
        }
    }

    fn installed(kind: ProviderKind, base_url: &str, guard: bool) -> bool {
        let mut client = OpenAIClient::new(Credential::new("fixture")).with_base_url(base_url);
        let guard: Option<Arc<dyn SendGuard>> = guard.then(|| Arc::new(Refuse) as _);
        client.set_send_guard(kind, guard);
        client.paid_guard.is_some()
    }

    #[test]
    fn go_gets_no_guard_and_zen_keeps_one() {
        let go = "https://opencode.ai/inference/go/v1";
        let zen = "https://opencode.ai/zen/v1";
        assert!(
            !installed(ProviderKind::OpenCode, go, true),
            "Go is a flat subscription"
        );
        assert!(
            installed(ProviderKind::OpenCode, zen, true),
            "Zen is metered"
        );
        assert!(
            installed(ProviderKind::DeepSeek, go, true),
            "Go's path never un-meters DeepSeek"
        );
        assert!(
            !installed(ProviderKind::OpenCode, zen, false),
            "no guard given, none installed"
        );
    }

    #[test]
    fn flat_rate_follows_the_endpoint_not_the_model() {
        let flat = |kind, url: &str| {
            OpenAIClient::new(Credential::new("fixture"))
                .with_base_url(url)
                .is_flat_rate(kind)
        };
        assert!(flat(
            ProviderKind::OpenCode,
            "https://opencode.ai/inference/go/v1"
        ));
        assert!(!flat(ProviderKind::OpenCode, "https://opencode.ai/zen/v1"));
        assert!(!flat(
            ProviderKind::DeepSeek,
            "https://opencode.ai/inference/go/v1"
        ));
    }
}

/// chela#1296 (D4, table B1-B11): one `ProviderWarning` per call that dropped JSON chunks with
/// none of `choices`, `usage`, `error`.
#[cfg(test)]
mod malformed_chunks {
    use super::*;

    const B1: &str = r#"{"choices":[{"index":0,"delta":{"content":"hi"},"finish_reason":null}]}"#;
    const B2: &str = r#"{"choices":[],"usage":{"prompt_tokens":5,"completion_tokens":3}}"#;
    const B5: &str = r#"{"id":"c1","object":"chat.completion.chunk"}"#;

    /// Serve each payload list (as `data:` frames plus `[DONE]`) to one call, in order.
    fn serve(calls: Vec<Vec<&'static str>>) -> (String, std::thread::JoinHandle<()>) {
        use std::io::{Read, Write};
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
        let url = format!("http://{}", listener.local_addr().expect("addr"));
        let handle = std::thread::spawn(move || {
            for payloads in calls {
                let (mut conn, _) = listener.accept().expect("accept");
                let _ = conn.read(&mut [0u8; 8192]);
                let mut body: String = payloads.iter().map(|p| format!("data: {p}\n\n")).collect();
                body.push_str("data: [DONE]\n\n");
                let head = format!(
                    "HTTP/1.1 200 OK\r\ncontent-type: text/event-stream\r\n\
                     content-length: {}\r\nconnection: close\r\n\r\n",
                    body.len()
                );
                let _ = conn.write_all(head.as_bytes());
                let _ = conn.write_all(body.as_bytes());
            }
        });
        (url, handle)
    }

    fn request() -> OpenAIChatRequest {
        OpenAIChatRequest {
            model: "m".to_string(),
            messages: vec![],
            tools: None,
            max_tokens: None,
            max_completion_tokens: None,
            stream: true,
            stream_options: None,
            thinking: None,
        }
    }

    /// One result per call, against one client.
    fn run(calls: Vec<Vec<&'static str>>) -> Vec<Result<Vec<AssistantEvent>, ApiError>> {
        run_as(crate::ProviderKind::OpenAI, calls)
    }

    /// [`run`] with a client labelled as `kind`.
    fn run_as(
        kind: crate::ProviderKind,
        calls: Vec<Vec<&'static str>>,
    ) -> Vec<Result<Vec<AssistantEvent>, ApiError>> {
        run_sinked(kind, calls)
            .into_iter()
            .map(|(result, _)| result)
            .collect()
    }

    /// Records what an attempt hands its live sink as a warning (the failed-call channel).
    struct WarnSink(Vec<String>);
    impl chela_kernel::LiveSink for WarnSink {
        fn delta(&mut self, _text: &str) {}
        fn discard(&mut self) {}
        fn warn(&mut self, message: &str) {
            self.0.push(message.to_string());
        }
    }

    type Sinked = (Result<Vec<AssistantEvent>, ApiError>, Vec<String>);

    /// One (result, sink warnings) per call, against one client labelled as `kind`.
    fn run_sinked(kind: crate::ProviderKind, calls: Vec<Vec<&'static str>>) -> Vec<Sinked> {
        let count = calls.len();
        let (url, server) = serve(calls);
        let client = OpenAIClient::new(Credential::new("key"))
            .with_provider_label(kind)
            .with_base_url(url);
        let runtime = tokio::runtime::Runtime::new().expect("rt");
        let results = (0..count)
            .map(|_| {
                let mut sink = WarnSink(Vec::new());
                let result = runtime
                    .block_on(client.stream_chat_with(&request(), &mut sink))
                    .map(|(events, _)| events);
                (result, sink.0)
            })
            .collect();
        server.join().expect("server");
        results
    }

    fn warnings(events: &[AssistantEvent]) -> Vec<String> {
        events
            .iter()
            .filter_map(|event| match event {
                AssistantEvent::ProviderWarning(text) => Some(text.clone()),
                _ => None,
            })
            .collect()
    }

    fn one_call(payloads: Vec<&'static str>) -> Vec<AssistantEvent> {
        run(vec![payloads]).remove(0).expect("stream")
    }

    fn warning(count: usize) -> String {
        format!("openai: skipped {count} malformed stream chunk(s) with no choices, usage or error")
    }

    /// B1, B2, B10: good chunks keep their events; `[DONE]` ends the stream; no warning.
    #[test]
    fn malformed_count_ignores_well_formed_chunks() {
        let events = one_call(vec![B1, B2]);
        assert_eq!(warnings(&events), Vec::<String>::new());
        assert!(
            events.contains(&AssistantEvent::TextDelta("hi".into())),
            "{events:?}"
        );
        assert!(
            events.iter().any(|e| matches!(e, AssistantEvent::Usage(_))),
            "{events:?}"
        );
    }

    /// B3: a usage-only chunk with no `choices` key is not malformed (dropped as today, Q9 A).
    #[test]
    fn a_usage_only_chunk_without_choices_is_not_malformed() {
        let events = one_call(vec![
            B1,
            r#"{"usage":{"prompt_tokens":5,"completion_tokens":3}}"#,
        ]);
        assert_eq!(warnings(&events), Vec::<String>::new());
    }

    /// B4: an error frame is still the stream error, never a counted chunk.
    #[test]
    fn malformed_count_ignores_error_frames() {
        const ERR: &str = r#"{"error":{"type":"x","message":"m"}}"#;
        // tester r2 (AC7): a call that dropped a malformed chunk and then ends in a stream
        // error still warns, exactly once, through the sink; the error itself is unchanged.
        // Every attempt is its own call (retries included), so each failed attempt warns once.
        let calls = run_sinked(
            crate::ProviderKind::DeepSeek,
            vec![vec![B5, ERR], vec![B5, ERR], vec![ERR]],
        );
        let shapes: Vec<(String, Vec<String>)> = calls
            .into_iter()
            .map(|(result, warned)| match result {
                Err(error @ ApiError::StreamError { .. }) => (error.to_string(), warned),
                other => panic!("{other:?}"),
            })
            .collect();
        let warned = vec![
            "deepseek: skipped 1 malformed stream chunk(s) with no choices, usage or error"
                .to_string(),
        ];
        assert_eq!(
            shapes,
            [
                ("stream error (x): m".to_string(), warned.clone()),
                ("stream error (x): m".to_string(), warned),
                ("stream error (x): m".to_string(), vec![]), // error-only control
            ]
        );
    }

    /// tester r2: a successful call reports its warning in-band only, never also via the sink.
    #[test]
    fn a_successful_call_warns_in_band_only() {
        let (result, sinked) =
            run_sinked(crate::ProviderKind::OpenAI, vec![vec![B5, B1]]).remove(0);
        assert_eq!(warnings(&result.expect("stream")), [warning(1)]);
        assert_eq!(sinked, Vec::<String>::new());
    }

    /// B5, B6, B9: one warning per call, naming how many were dropped; non-object JSON counts.
    #[test]
    fn one_warning_names_the_malformed_count() {
        let once = one_call(vec![B5, B1]);
        assert_eq!(warnings(&once), [warning(1)]);
        assert!(once.contains(&AssistantEvent::TextDelta("hi".into())));
        assert_eq!(warnings(&one_call(vec![B5, B1, B5])), [warning(2)]);
        assert_eq!(warnings(&one_call(vec!["[1]", "7", B1])), [warning(2)]);
    }

    /// B7: the count is per call, not per client or process.
    #[test]
    fn the_malformed_warning_is_per_call() {
        let results = run(vec![vec![B5, B1], vec![B1]]);
        let warned: Vec<Vec<String>> = results
            .iter()
            .map(|r| warnings(r.as_ref().expect("stream")))
            .collect();
        assert_eq!(warned, [vec![warning(1)], vec![]]);
    }

    /// tester r1 (AC7): a top-level JSON value that is not an object (an array, which serde
    /// would otherwise read positionally into the chunk struct, or a scalar) is never a chunk:
    /// it is D4-malformed, counted once, and the text after it is still delivered.
    #[test]
    fn a_non_object_payload_is_never_a_chunk() {
        for payload in ["[null,[],null]", "[1]", r#""str""#] {
            let events = run_as(crate::ProviderKind::DeepSeek, vec![vec![payload, B1]])
                .remove(0)
                .expect("stream");
            assert_eq!(
                warnings(&events),
                ["deepseek: skipped 1 malformed stream chunk(s) with no choices, usage or error"],
                "{payload}"
            );
            assert!(
                events.contains(&AssistantEvent::TextDelta("hi".into())),
                "{payload}"
            );
        }
    }

    /// B8: a non-JSON payload is dropped but not counted (D4 literal, Q8 A).
    #[test]
    fn non_json_payload_is_not_counted_under_d4() {
        assert_eq!(
            warnings(&one_call(vec!["not json", B1])),
            Vec::<String>::new()
        );
    }

    /// B11: a chunk that has a `choices` key but fails the typed parse is not counted.
    #[test]
    fn a_choices_key_is_never_counted() {
        assert_eq!(
            warnings(&one_call(vec![r#"{"choices":null}"#, B1])),
            Vec::<String>::new()
        );
    }
}
