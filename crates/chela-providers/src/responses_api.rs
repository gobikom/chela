//! OpenAI Responses API streaming client for API keys and Codex/Grok subscriptions.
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
//! The platform endpoint (API key) takes `max_output_tokens` and gets no `session_id` header.
//! Constraints of the subscription endpoint: `store: false` is REQUIRED
//! (400 otherwise), and `max_output_tokens` / `previous_response_id` are
//! REJECTED (400 "Unsupported parameter") — neither is ever sent.
//!
//! Every request also carries a per-process cache-routing key (chela#905):
//! `prompt_cache_key` in the body and, except on the platform endpoint, the same
//! value as the `session_id` header, from [`session_cache_key`], so one chela
//! session sticks to one prompt-cache shard instead of re-billing the whole
//! context on a miss.

use std::io::Write;
use std::sync::OnceLock;
use std::time::{Duration, Instant};

use chela_kernel::{AssistantEvent, TokenUsage};
use reqwest::header::{HeaderMap, HeaderValue, AUTHORIZATION, CONTENT_TYPE};
use serde_json::{json, Value};

use chela_context::redactor::SecretRedactor;

use crate::error::ApiError;
use crate::request_settings::{InvalidSetting, RequestSettings};
use crate::secret::Credential;
use crate::types::ToolDefinition;

const DEFAULT_BASE_URL: &str = "https://chatgpt.com/backend-api/codex/responses";
const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
/// agent-devops#1476 F3: 120 -> 60 s so 3 kernel attempts x (call budget + this) fit the 600 s
/// pool deadline.
pub(crate) const READ_TIMEOUT: Duration = Duration::from_secs(60);
const MODEL_PREFIX: &str = "chatgpt-codex/";

/// Select the platform Responses route, never assuming a compatible server supports it.
#[must_use]
pub fn use_openai_responses(kind: crate::ProviderKind, model: &str, base_url: &str) -> bool {
    if kind != crate::ProviderKind::OpenAI
        || base_url.strip_suffix('/').unwrap_or(base_url) != kind.default_base_url()
    {
        return false;
    }
    let model = model.trim_end_matches("[1m]");
    let Some(id) = model.strip_prefix("gpt-") else {
        return false;
    };
    let (version, suffix) = id.split_once('-').unwrap_or((id, ""));
    if id.ends_with('-')
        || !suffix
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-')
    {
        return false;
    }
    let mut parts = version.split('.');
    let number = |s: &str| {
        s.parse::<u32>()
            .ok()
            .filter(|_| s.bytes().all(|b| b.is_ascii_digit()))
    };
    let major = parts.next().and_then(number);
    let minor = parts.next().map_or(Some(0), number);
    matches!(major.zip(minor), Some(version) if version >= (5, 4))
        && parts.all(|part| number(part).is_some())
}

/// Which Responses endpoint a [`ResponsesApiClient`] speaks. Codex is the default, so every
/// existing construction site stays on the ChatGPT subscription path (chela#1240).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub enum ResponsesFlavor {
    #[default]
    Codex,
    /// `version` is `grok_auth::client_version` — sent as `x-grok-client-version` and in the
    /// User-Agent. It is not a secret.
    Grok { version: String },
    /// The platform accepts an output limit; the subscription endpoints do not.
    OpenAI { max_output_tokens: u32 },
}

impl ResponsesFlavor {
    /// Stderr prefix: `[chatgpt-codex]` or `[grok-sub]`.
    #[must_use]
    pub fn label(&self) -> &'static str {
        match self {
            Self::Codex => "chatgpt-codex",
            Self::Grok { .. } => "grok-sub",
            Self::OpenAI { .. } => "openai",
        }
    }

    /// Routing prefix stripped before the wire model id is sent.
    #[must_use]
    pub fn model_prefix(&self) -> &'static str {
        match self {
            Self::Codex => MODEL_PREFIX,
            Self::Grok { .. } => "grok-sub/",
            Self::OpenAI { .. } => "",
        }
    }

    /// `ApiError` provider label. Codex stays `"codex"` so existing error text is unchanged.
    #[must_use]
    pub fn provider_name(&self) -> &'static str {
        match self {
            Self::Codex => "codex",
            Self::Grok { .. } => "grok",
            Self::OpenAI { .. } => "openai",
        }
    }

    #[must_use]
    pub fn default_base_url(&self) -> &'static str {
        match self {
            Self::Codex => DEFAULT_BASE_URL,
            Self::Grok { .. } => "https://cli-chat-proxy.grok.com/v1/responses",
            Self::OpenAI { .. } => "https://api.openai.com/v1/responses",
        }
    }
}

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
    session_cache_key_for(ResponsesFlavor::Codex.label())
}

/// [`session_cache_key`] whose urandom-failure warning uses `label` (`chatgpt-codex` or
/// `grok-sub`). The key itself is process-wide: the first caller initialises it.
#[must_use]
pub fn session_cache_key_for(label: &str) -> &'static str {
    SESSION_CACHE_KEY.get_or_init(|| match crate::oauth::generate_state() {
        Ok(key) => key,
        Err(e) => {
            let _ = writeln!(
                chela_transport::scrub::FinalMaskWriter::new(std::io::stderr()),
                "[{label}] warning: /dev/urandom unavailable ({e}); \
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
    flavor: ResponsesFlavor,
    /// chela#24: effort and verbosity for the Codex and OpenAI flavors. An invalid env
    /// value is kept here and fails the request before it is sent.
    settings: Result<RequestSettings, InvalidSetting>,
    paid_guard: Option<crate::paid_send::PaidGuard>,
    /// chela#1239: bounds `.send()` and a non-success error body. A success body stream is not cut.
    pub attempt_deadline: Option<Instant>,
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
    /// Sent as body `prompt_cache_key` on every request, and as header `session_id`
    /// except on the platform endpoint — a keyless request is unrepresentable (chela#920 R1 M2).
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
        let http = chela_rpc::tls::client_builder()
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
            flavor: ResponsesFlavor::Codex,
            settings: RequestSettings::from_env(),
            paid_guard: None,
            attempt_deadline: None,
        }
    }

    /// Build the platform endpoint from the base already checked by the routing decision.
    pub fn new_openai(api_key: Credential, base_url: &str, max_output_tokens: u32) -> Self {
        Self::new(api_key, String::new())
            .with_flavor(ResponsesFlavor::OpenAI { max_output_tokens })
            .with_base_url(format!("{}/responses", base_url.trim_end_matches('/')))
    }

    pub fn replace_openai_key(&mut self, api_key: Credential) {
        assert!(matches!(self.flavor, ResponsesFlavor::OpenAI { .. }));
        self.access_token = api_key;
    }

    pub fn set_send_guard(
        &mut self,
        guard: Option<std::sync::Arc<dyn chela_context::paid_budget::SendGuard>>,
    ) {
        // The platform API-key route is always metered; subscription flavors are unchanged.
        if matches!(self.flavor, ResponsesFlavor::OpenAI { .. }) {
            self.paid_guard = guard.map(crate::paid_send::PaidGuard::new);
        }
    }

    /// Select the wire flavor. Default is Codex, so existing callers are unchanged.
    #[must_use]
    pub fn with_flavor(mut self, flavor: ResponsesFlavor) -> Self {
        self.flavor = flavor;
        self
    }

    #[must_use]
    pub fn flavor(&self) -> &ResponsesFlavor {
        &self.flavor
    }

    /// chela#1000: a test client that ignores any proxy in the environment, so a request
    /// to a loopback mock cannot be routed elsewhere. Production `new` is unchanged.
    #[cfg(test)]
    fn without_system_proxy(mut self) -> Self {
        self.http = chela_rpc::tls::client_builder()
            .connect_timeout(CONNECT_TIMEOUT)
            .read_timeout(READ_TIMEOUT)
            .no_proxy()
            .build()
            .expect("HTTP client");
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

    /// chela#927: a non-reversible fingerprint of the access token, so the
    /// auth-backoff loop can tell whether a credential reload changed it.
    #[must_use]
    pub fn credential_fingerprint(&self) -> String {
        self.access_token.concurrency_fingerprint()
    }

    /// Stream a Responses API call, collecting all chunks into
    /// [`AssistantEvent`]s. Returns the events and whether the server
    /// signalled completion (`response.completed`).
    pub async fn stream(
        &self,
        request: &ResponsesApiRequest,
    ) -> Result<(Vec<AssistantEvent>, bool), ApiError> {
        self.stream_with(request, &mut chela_kernel::NoLiveSink)
            .await
    }

    /// [`Self::stream`], handing each `response.output_text.delta` text to `on_delta` as its
    /// frame is parsed (chela#1192 K1). The returned events are the same either way.
    pub async fn stream_with(
        &self,
        request: &ResponsesApiRequest,
        sink: &mut dyn chela_kernel::LiveSink,
    ) -> Result<(Vec<AssistantEvent>, bool), ApiError> {
        // Grok only. Codex's prefix is `chatgpt-codex/`, not empty, and its callers
        // send a bare id (`gpt-5.5`). The same check would reject every Codex request.
        if matches!(self.flavor, ResponsesFlavor::Grok { .. })
            && !request.model.starts_with(self.flavor.model_prefix())
        {
            return Err(ApiError::Auth(format!(
                "model {} does not belong to the {} provider",
                request.model,
                self.flavor.label()
            )));
        }
        // A bare routing prefix (`chatgpt-codex/`) strips to an empty wire
        // model — reject it here rather than sending `"model": ""` and
        // relying on the server's 400 (plan edge case, chela#222). Kept
        // before any header work so this error always surfaces first.
        let prefix = self.flavor.model_prefix();
        if strip_model_prefix(&request.model, Some(prefix)).is_empty() {
            return Err(ApiError::Auth(format!(
                "model {:?} has no model id after the routing prefix",
                request.model
            )));
        }

        // Never for Grok.
        let settings = match self.flavor {
            ResponsesFlavor::Grok { .. } => None,
            ResponsesFlavor::Codex | ResponsesFlavor::OpenAI { .. } => Some(self.settings?),
        };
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
        let mut body = build_body_for(req_ref, Some(prefix), settings);
        let max_output_tokens = match self.flavor {
            ResponsesFlavor::OpenAI { max_output_tokens } => {
                body["max_output_tokens"] = json!(max_output_tokens);
                // The platform makes every property required when `strict` is left out; Chat
                // Completions does not. Keep optional tool arguments optional.
                let tools = body.get_mut("tools").and_then(Value::as_array_mut);
                for tool in tools.into_iter().flatten() {
                    tool["strict"] = json!(false);
                }
                Some(max_output_tokens)
            }
            _ => None,
        };
        let body = serde_json::to_string(&body).map_err(ApiError::Json)?;
        let mut hold = self
            .paid_guard
            .as_ref()
            .zip(max_output_tokens)
            .map(|(guard, limit)| guard.reserve(&request.model, body.len(), limit))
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
            let response = match http
                .post(&self.base_url)
                .headers(headers)
                .body(body)
                .send()
                .await
            {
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
            // The Grok proxy's 401 is a plain string (`{"error":"..."}`) with no `code`,
            // so the Codex `token_expired` classifier would never fire. Every 401 is that
            // case: the access token is dead and a reload is the only useful next step.
            // A real `code` in the body, if the proxy ever sends one, is kept.
            let grok_401 = status == reqwest::StatusCode::UNAUTHORIZED
                && matches!(self.flavor, ResponsesFlavor::Grok { .. });
            let expired = grok_401.then(|| "token_expired".to_string());
            let provider = Some(self.flavor.provider_name());
            let placeholder =
                crate::error::stalled_body_error(status, retry_after, provider, expired.clone());
            *stalled.lock().expect("stalled") = Some(placeholder);
            // chela#901: a decode failure is surfaced, never an empty body.
            let body_text = if max_output_tokens.is_some() {
                crate::error::read_error_body_with_hold(response, hold.take(), provider).await
            } else {
                crate::error::read_error_body(response).await
            };
            stalled.lock().expect("stalled").take();
            let code = crate::error::parse_error_code(&body_text).or(expired);
            Err(ApiError::Api {
                status,
                error_type: None,
                message: Some(body_text.clone()),
                body: body_text,
                retryable: status.is_server_error(),
                provider: Some(self.flavor.provider_name().to_string()),
                rate_limit: Box::new(crate::error::RateLimitInfo { code, retry_after }),
            })
        })
        .await?;

        // SSE: split on blank-line boundaries with a byte buffer so a UTF-8
        // sequence split across chunks cannot corrupt a frame.
        let mut buffer = Vec::new();
        let mut events = Vec::new();
        let mut tool_calls: Vec<PendingCall> = Vec::new();
        let mut completed = false;
        // First server-side error event seen (response.failed/error/incomplete):
        // reported after the loop so the user sees the CAUSE, not just a
        // generic "may be truncated" warning (multi-agent review R2).
        let mut context = FrameContext {
            label: self.flavor.label(),
            platform: max_output_tokens.is_some(),
            serving: None,
        };
        let mut stream_error: Option<String> = None;
        use futures_util::{stream, StreamExt};
        // The last event counts without its blank line: some servers close right after it.
        let end = stream::iter([Ok("\n\n".into())]);
        let mut stream = response.bytes_stream().chain(end);

        // A warning can quote the server, and this writer does not know the configured
        // secrets: the platform flavor returns its error only, as Chat Completions does.
        let report_dropped = |events: &[AssistantEvent]| {
            if max_output_tokens.is_none() {
                report_dropped_warnings_for(
                    events,
                    &mut chela_transport::scrub::FinalMaskWriter::new(std::io::stderr()),
                    self.flavor.label(),
                );
            }
        };

        'read: while let Some(result) = stream.next().await {
            let bytes = result.map_err(|error| {
                report_dropped(&events);
                ApiError::Http(error)
            })?;
            buffer.extend_from_slice(&bytes);

            while let Some((pos, sep_len)) = next_sse_boundary(&buffer) {
                let frame: Vec<u8> = buffer.drain(..pos + sep_len).collect();
                let frame_text = String::from_utf8_lossy(&frame);
                let seen = events.len();
                parse_sse_frame_for(
                    &frame_text,
                    &mut events,
                    &mut tool_calls,
                    &mut completed,
                    &mut stream_error,
                    &mut context,
                );
                for event in &events[seen..] {
                    // No boundary here: this stream's `ToolUse` events exist only after the
                    // loop (`flush_tool_calls`), so a Codex call is one text block (#1201 item 1).
                    if let AssistantEvent::TextDelta(delta) = event {
                        sink.delta(delta);
                    }
                }
                // The first end of a metered turn counts: a broken connection or a second end
                // after it must not replace its error or its usage.
                if context.platform && (completed || stream_error.is_some()) {
                    break 'read;
                }
            }
        }

        flush_tool_calls(tool_calls, &mut events);
        if completed {
            events.push(AssistantEvent::MessageStop);
        }

        if let Some(reason) = stream_error {
            report_dropped(&events);
            return Err(ApiError::Api {
                status: reqwest::StatusCode::BAD_GATEWAY,
                error_type: Some("responses_stream_error".to_string()),
                message: Some(reason.clone()),
                body: reason,
                retryable: false,
                provider: Some(self.flavor.provider_name().to_string()),
                rate_limit: Box::new(crate::error::RateLimitInfo::default()),
            });
        }

        if let Some(hold) = hold.filter(|_| completed) {
            if let Some(usage) = events.iter().rev().find_map(|event| match event {
                AssistantEvent::Usage(usage) => Some(*usage),
                _ => None,
            }) {
                hold.model_usage(&request.model, context.serving.as_deref(), usage);
            }
        }
        crate::tag_serving_model(&mut events, &request.model, context.serving.as_deref());
        Ok((events, completed))
    }

    /// Build the request headers. Pure in everything but the credential —
    /// testable without a network. Built from the ORIGINAL request (not the
    /// redacted clone): both carry the same `prompt_cache_key`, but the
    /// header must not depend on redaction being configured (chela#905).
    fn request_headers(&self, request: &ResponsesApiRequest) -> Result<HeaderMap, ApiError> {
        match &self.flavor {
            ResponsesFlavor::Codex => self.codex_headers(request),
            ResponsesFlavor::Grok { version } => self.grok_headers(request, version),
            ResponsesFlavor::OpenAI { .. } => self.platform_headers(),
        }
    }

    /// `Authorization: Bearer`, marked sensitive. One call site for all flavors.
    fn bearer_authorization(&self) -> Result<HeaderValue, ApiError> {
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
        Ok(auth_value)
    }

    fn platform_headers(&self) -> Result<HeaderMap, ApiError> {
        let mut headers = HeaderMap::new();
        headers.insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));
        headers.insert(AUTHORIZATION, self.bearer_authorization()?);
        Ok(headers)
    }

    /// ChatGPT/Codex headers. Unchanged from the pre-flavor client.
    fn codex_headers(&self, request: &ResponsesApiRequest) -> Result<HeaderMap, ApiError> {
        let mut headers = self.platform_headers()?;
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

    /// cli-chat-proxy headers. `chatgpt-account-id` is never sent.
    /// The Bearer value comes from `bearer_authorization`, the one audited
    /// exposure on this client (chela#222).
    fn grok_headers(
        &self,
        request: &ResponsesApiRequest,
        version: &str,
    ) -> Result<HeaderMap, ApiError> {
        let wire = strip_model_prefix(&request.model, Some(self.flavor.model_prefix()));
        proxy_headers(self.bearer_authorization()?, version, Some(wire))
    }
}

/// cli-chat-proxy headers. `x-grok-model-override` is sent only when `wire_model` is `Some`.
pub fn grok_proxy_headers(
    bearer: &str,
    version: &str,
    wire_model: Option<&str>,
) -> Result<HeaderMap, ApiError> {
    let mut authorization = HeaderValue::from_str(&format!("Bearer {bearer}")).map_err(|_| {
        ApiError::Auth(
            "the credential for the Authorization header cannot be sent as \
             an HTTP header value (its value is deliberately not reported)"
                .to_string(),
        )
    })?;
    authorization.set_sensitive(true);
    proxy_headers(authorization, version, wire_model)
}

fn proxy_headers(
    authorization: HeaderValue,
    version: &str,
    wire_model: Option<&str>,
) -> Result<HeaderMap, ApiError> {
    let mut headers = HeaderMap::new();
    headers.insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));
    headers.insert(AUTHORIZATION, authorization);
    let user_agent = format!(
        "chela/{version} ({}; {})",
        std::env::consts::OS,
        std::env::consts::ARCH
    );
    insert_header(&mut headers, "user-agent", &user_agent)?;
    headers.insert(
        "x-grok-client-identifier",
        HeaderValue::from_static("chela"),
    );
    insert_header(&mut headers, "x-grok-client-version", version)?;
    headers.insert(
        "x-grok-client-mode",
        HeaderValue::from_static("interactive"),
    );
    headers.insert("x-xai-token-auth", HeaderValue::from_static("xai-grok-cli"));
    headers.insert(
        "x-authenticateresponse",
        HeaderValue::from_static("authenticate-response"),
    );
    if let Some(wire) = wire_model {
        insert_header(&mut headers, "x-grok-model-override", wire)?;
    }
    Ok(headers)
}

fn insert_header(headers: &mut HeaderMap, name: &'static str, value: &str) -> Result<(), ApiError> {
    headers.insert(
        name,
        HeaderValue::from_str(value).map_err(|_| {
            ApiError::Auth(format!(
                "{name} is not a valid header value (its value is deliberately not reported)"
            ))
        })?,
    );
    Ok(())
}

/// Strip the routing prefix — the server wants the bare model id.
/// Either known prefix (`chatgpt-codex/` or `grok-sub/`) is removed.
#[must_use]
pub fn wire_model(model: &str) -> &str {
    strip_model_prefix(model, None)
}

/// Strip `prefix` when given, otherwise whichever known routing prefix is present.
fn strip_model_prefix<'a>(model: &'a str, prefix: Option<&str>) -> &'a str {
    match prefix {
        Some(prefix) => model.strip_prefix(prefix).unwrap_or(model),
        None => [MODEL_PREFIX, "grok-sub/"]
            .into_iter()
            .find_map(|prefix| model.strip_prefix(prefix))
            .unwrap_or(model),
    }
}

/// Build the request body. `store: false` is pinned for the subscription
/// endpoint; `max_output_tokens`/`previous_response_id` are never included.
#[must_use]
pub fn build_body(request: &ResponsesApiRequest) -> Value {
    build_body_for(request, None, None)
}

fn build_body_for(
    request: &ResponsesApiRequest,
    prefix: Option<&str>,
    settings: Option<RequestSettings>,
) -> Value {
    let mut body = json!({
        "model": strip_model_prefix(&request.model, prefix),
        "input": request.input,
        "stream": true,
        "store": false,
    });
    if !request.tools.is_empty() {
        body["tools"] = Value::Array(request.tools.clone());
    }
    body["prompt_cache_key"] = Value::String(request.prompt_cache_key.clone());
    if let Some(settings) = settings {
        settings.apply(&mut body);
    }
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
    messages_to_responses_input_with_images(system, messages, task_state, false)
}

/// chela#10: [`messages_to_responses_input`] for a model that may take images (`vision`).
/// User pictures stay in their user item. A run of tool results is followed by one user
/// item holding their images. A skipped image is replaced by a note in its original context.
#[must_use]
pub fn messages_to_responses_input_with_images(
    system: Option<&str>,
    messages: &[chela_context::ConversationMessage],
    task_state: Option<&str>,
    vision: bool,
) -> Vec<Value> {
    use chela_context::{ContentBlock, MessageRole};

    let mut plan = crate::types::ImagePlan::new(messages, vision);
    let mut images: Vec<Value> = Vec::new();
    let flush = |input: &mut Vec<Value>, images: &mut Vec<Value>| {
        if !images.is_empty() {
            let label = json!({ "type": "input_text", "text": crate::openai::TOOL_IMAGES_LABEL });
            let content: Vec<Value> = std::iter::once(label).chain(images.drain(..)).collect();
            input.push(json!({ "role": "user", "content": content }));
        }
    };
    let mut input = Vec::new();
    if let Some(system) = system {
        if !system.is_empty() {
            input.push(json!({ "role": "system", "content": system }));
        }
    }

    for message in messages {
        if message.role != MessageRole::Tool {
            flush(&mut input, &mut images);
        }
        if message.role == MessageRole::User
            && message
                .blocks
                .iter()
                .any(|b| matches!(b, ContentBlock::Image(_)))
        {
            let content: Vec<_> = message
                .blocks
                .iter()
                .filter_map(|block| match block {
                    ContentBlock::Text { text } => {
                        Some(json!({ "type": "input_text", "text": text }))
                    }
                    ContentBlock::Image(image) => Some(match plan.next(image) {
                        Ok(image) => {
                            json!({ "type": "input_image", "image_url": image.data_url() })
                        }
                        Err(note) => json!({ "type": "input_text", "text": note }),
                    }),
                    _ => None,
                })
                .collect();
            input.push(json!({ "role": "user", "content": content }));
            continue;
        }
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
                // DeepSeek/OpenCode only; the Responses API has no such field.
                ContentBlock::Reasoning { .. } => {}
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
                ContentBlock::Image(image) => match plan.next(image) {
                    Ok(image) => images.push(json!({
                        "type": "input_image",
                        "image_url": image.data_url(),
                    })),
                    Err(note) => {
                        if let Some(Value::String(output)) =
                            input.last_mut().and_then(|item| item.get_mut("output"))
                        {
                            output.push('\n');
                            output.push_str(note);
                        }
                    }
                },
            }
        }
    }
    flush(&mut input, &mut images);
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
pub(crate) fn next_sse_boundary(buffer: &[u8]) -> Option<(usize, usize)> {
    (0..buffer.len()).find_map(|at| {
        [&b"\n\n"[..], b"\r\n\r\n"]
            .into_iter()
            .find(|end| buffer[at..].starts_with(end))
            .map(|end| (at, end.len()))
    })
}

type PendingCall = (String, String, String, String, bool); // call ID, item ID, name, input, filled by done

fn flush_tool_calls(calls: Vec<PendingCall>, events: &mut Vec<AssistantEvent>) {
    for (id, _, name, input, _) in calls {
        if input.is_empty() {
            warn(
                events,
                format!("tool call {id:?} ({name:?}) has no recovered arguments"),
            );
        }
        events.push(AssistantEvent::ToolUse { id, name, input });
    }
}

/// chela#957: every parser diagnostic is emitted in-band as
/// [`AssistantEvent::ProviderWarning`]. chela#1000: the parser writes nothing itself —
/// the consumer of the events (the turn observer, or compaction) is the ONE stderr
/// writer, so text mode shows each warning once. [`report_dropped_warnings`] covers the
/// exits where no consumer will ever see the events.
fn warn(events: &mut Vec<AssistantEvent>, message: String) {
    // chela#1014: the server-supplied text is folded onto one control/bidi-free line ONCE,
    // so every consumer of the in-band warning gets the same clean text.
    events.push(AssistantEvent::ProviderWarning(one_line(&message)));
}

/// chela#1050 (N7): server text folded onto one scrubbed line; a text that is only control
/// characters names itself rather than printing an empty diagnostic (as
/// `fallback.rs::one_line` does for provider errors).
fn one_line(text: &str) -> String {
    let line = chela_transport::scrub::scrub_one_line(text);
    match line.trim() {
        "" => "<unprintable error text>".to_string(),
        _ => line,
    }
}

/// The warnings in `events`, written to `sink` (best-effort) — for a stream that ends
/// in an error: its events are dropped, so no observer would report them (chela#1000).
/// Codex label. Production streams call [`report_dropped_warnings_for`].
#[cfg(test)]
fn report_dropped_warnings(events: &[AssistantEvent], sink: &mut impl Write) {
    report_dropped_warnings_for(events, sink, ResponsesFlavor::Codex.label());
}

/// The usage of a metered turn, all of it or nothing: what cannot be read exactly keeps the
/// paid hold. Typed from the event's text like Chat Completions' usage, so neither a wrong
/// JSON type nor a repeated key passes; `value` is the same event, already parsed.
fn platform_usage(data: &str, value: &Value) -> Option<TokenUsage> {
    #[derive(serde::Deserialize)]
    struct Event {
        response: Response,
    }
    #[derive(serde::Deserialize)]
    struct Response {
        #[serde(rename = "model")]
        _model: Option<String>,
        usage: Usage,
    }
    #[derive(serde::Deserialize)]
    struct Usage {
        input_tokens: u32,
        output_tokens: u32,
        #[serde(rename = "total_tokens", default)]
        _total_tokens: u32,
        input_tokens_details: Option<Details>,
    }
    #[derive(serde::Deserialize, Default)]
    struct Details {
        cached_tokens: Option<u32>,
        cache_write_tokens: Option<u32>,
    }
    let value = value.pointer("/response/usage")?;
    // serde would also read an array, by position.
    if value.is_array()
        || value
            .get("input_tokens_details")
            .is_some_and(Value::is_array)
    {
        return None;
    }
    let usage = serde_json::from_str::<Event>(data).ok()?.response.usage;
    let details = usage.input_tokens_details.unwrap_or_default();
    let cached = details.cached_tokens.unwrap_or(0);
    let written = details.cache_write_tokens.unwrap_or(0);
    // `input_tokens` includes both cache counts; `output_tokens` includes the reasoning.
    let fresh = usage
        .input_tokens
        .checked_sub(cached.checked_add(written)?)?;
    Some(TokenUsage {
        input_tokens: fresh,
        output_tokens: usage.output_tokens,
        cache_creation_input_tokens: written,
        cache_read_input_tokens: cached,
    })
}

fn report_dropped_warnings_for(events: &[AssistantEvent], sink: &mut impl Write, label: &str) {
    for event in events {
        if let AssistantEvent::ProviderWarning(message) = event {
            let _ = writeln!(sink, "[{label}] warning: {message}");
        }
    }
}

/// chela#947: a `.done` event whose `call_id` and `item_id` each resolve to a
/// pending call, but to DIFFERENT calls, contradicts itself — finalizing
/// either one could attribute arguments to the wrong call.
fn contradictory_done(call_id: &str, item_id: &str, tool_calls: &[PendingCall]) -> bool {
    let by_call = tool_calls.iter().position(|(c, ..)| c == call_id);
    let by_item = tool_calls.iter().position(|(_, i, ..)| i == item_id);
    matches!((by_call, by_item), (Some(a), Some(b)) if a != b)
}

/// Codex label. Production streams call [`parse_sse_frame_for`].
#[cfg(test)]
fn parse_sse_frame(
    frame: &str,
    events: &mut Vec<AssistantEvent>,
    tool_calls: &mut Vec<PendingCall>,
    completed: &mut bool,
    stream_error: &mut Option<String>,
) {
    parse_sse_frame_for(
        frame,
        events,
        tool_calls,
        completed,
        stream_error,
        &mut FrameContext::subscription(ResponsesFlavor::Codex.label()),
    );
}

struct FrameContext<'a> {
    label: &'a str,
    platform: bool,
    serving: Option<String>,
}

#[cfg(test)]
impl<'a> FrameContext<'a> {
    fn subscription(label: &'a str) -> Self {
        Self {
            label,
            platform: false,
            serving: None,
        }
    }
}

fn parse_sse_frame_for(
    frame: &str,
    events: &mut Vec<AssistantEvent>,
    tool_calls: &mut Vec<PendingCall>,
    completed: &mut bool,
    stream_error: &mut Option<String>,
    context: &mut FrameContext<'_>,
) {
    parse_sse_frame_with_warnings_for(
        frame,
        events,
        tool_calls,
        completed,
        stream_error,
        &mut chela_transport::scrub::FinalMaskWriter::new(std::io::stderr()),
        context,
    );
}

/// Codex label. Production streams call [`parse_sse_frame_with_warnings_for`].
#[cfg(test)]
fn parse_sse_frame_with_warnings(
    frame: &str,
    events: &mut Vec<AssistantEvent>,
    tool_calls: &mut Vec<PendingCall>,
    completed: &mut bool,
    stream_error: &mut Option<String>,
    warnings: &mut impl Write,
) {
    parse_sse_frame_with_warnings_for(
        frame,
        events,
        tool_calls,
        completed,
        stream_error,
        warnings,
        &mut FrameContext::subscription(ResponsesFlavor::Codex.label()),
    );
}

fn parse_sse_frame_with_warnings_for(
    frame: &str,
    events: &mut Vec<AssistantEvent>,
    tool_calls: &mut Vec<PendingCall>,
    completed: &mut bool,
    stream_error: &mut Option<String>,
    warnings: &mut impl Write,
    context: &mut FrameContext<'_>,
) {
    let flavor_label = context.label;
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
        let n = data.len();
        warn(
            events,
            format!("discarding non-JSON SSE frame (event {event_type:?}, {n} bytes)"),
        );
        return;
    };
    // chela#871 R2 (codex AC3/AC4): a data-only frame (no `event:` line) names its kind in
    // `type`; a bare `{"error": …}` frame is an error, never a silently dropped frame.
    if event_type.is_empty() {
        event_type = match value.get("type").and_then(Value::as_str) {
            Some(kind) => kind,
            None if value.get("error").is_some_and(|e| !e.is_null()) => "error",
            None => "",
        };
    }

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
                        warn(
                            events,
                            "function_call output item missing call_id or name — skipping \
                             malformed item"
                                .to_string(),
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
            let Some(kind) = item.as_object().and_then(|o| o.get("type")?.as_str()) else {
                let message = "output_item.done has no item object with a string type — dropped";
                warn(events, message.to_string());
                return;
            };
            if kind != "function_call" {
                return;
            }
            let [call, id, name] =
                ["call_id", "id", "name"].map(|key| item[key].as_str().filter(|s| !s.is_empty()));
            // The contradiction check runs before the name requirement, so a
            // nameless frame whose ids name two calls reports that, too.
            if let (Some(call), Some(id)) = (call, id) {
                if contradictory_done(call, id, tool_calls) {
                    warn(
                        events,
                        format!("output_item.done call_id {call:?} and id {id:?} name different calls — dropped"),
                    );
                    return;
                }
            }
            let (Some(call), Some(id), Some(name)) = (call, id, name) else {
                let message =
                    "output_item.done function_call is missing call_id, id or name — dropped";
                warn(events, message.to_string());
                return;
            };
            // Match every identity field before considering argument recovery.
            let mut matches = tool_calls
                .iter_mut()
                .filter(|(c, i, n, _, _)| c == call && i == id && n == name);
            let (found, several) = (matches.next(), matches.next().is_some());
            let Some((_, _, _, input, filled)) = found.filter(|_| !several) else {
                let count = if several { "several" } else { "no" };
                let message = format!(
                    "output_item.done for {call:?} matches {count} pending calls — dropped"
                );
                warn(events, message);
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
                warn(
                    events,
                    format!("output_item.done for {call:?} has no valid arguments object"),
                );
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
                let open = tool_calls.len();
                match idx.and_then(|i| tool_calls.get_mut(i)) {
                    Some((id, _, _, _, true)) => {
                        let message = format!(
                            "ignoring argument delta after completion filled tool call {id:?}"
                        );
                        warn(events, message);
                    }
                    Some((_, _, _, input, false)) => input.push_str(delta),
                    None => warn(
                        events,
                        format!(
                            "function_call argument delta could not be attributed to an \
                             open call ({open} open) — dropped"
                        ),
                    ),
                }
            }
        }
        // chela#947: FILL-ONLY stays with output_item.done (#956); this shape
        // only gains the contradiction warning so it is never a silent drop.
        "response.function_call_arguments.done" => {
            // A real event usually carries only item_id; either id suffices.
            let [call, item] =
                ["call_id", "item_id"].map(|key| value[key].as_str().filter(|s| !s.is_empty()));
            let by_call = call.map(|c| tool_calls.iter().position(|(x, ..)| x == c));
            let by_item = item.map(|i| tool_calls.iter().position(|(_, x, ..)| x == i));
            let problem = match (by_call, by_item) {
                (None, None) => "carries neither call_id nor item_id",
                (Some(None), _) | (_, Some(None)) => "names an unknown call",
                (Some(Some(a)), Some(Some(b))) if a != b => "has ids that name different calls",
                _ => return,
            };
            let message = format!(
                "function_call_arguments.done (call_id {call:?}, item_id {item:?}) {problem} — dropped"
            );
            warn(events, message);
        }
        // Like Chat Completions' finish_reason=length, a platform output cap is a
        // normal stop with any partial text and reported usage, not a provider outage.
        "response.completed" | "response.incomplete"
            if event_type == "response.completed"
                || (context.platform
                    && value
                        .pointer("/response/incomplete_details/reason")
                        .and_then(Value::as_str)
                        == Some("max_output_tokens")) =>
        {
            *completed = true;
            if context.platform {
                context.serving = value
                    .pointer("/response/model")
                    .and_then(Value::as_str)
                    .map(str::to_owned);
                events.extend(platform_usage(data, &value).map(AssistantEvent::Usage));
                return;
            }
            // chela#869 R5/R17: a missing output count or any invalid count means usage is
            // missing, not zero. Input and cache counts can be absent.
            let readable = |v: Option<&Value>| {
                v.is_none_or(|v| {
                    v.is_null() || v.as_u64().is_some_and(|n| n <= u64::from(u32::MAX))
                })
            };
            if let Some((usage, output_tokens)) = value.pointer("/response/usage").and_then(|u| {
                let output = u.get("output_tokens")?.as_u64()?;
                (output <= u64::from(u32::MAX)
                    && readable(u.get("input_tokens"))
                    && readable(u.pointer("/input_tokens_details/cached_tokens")))
                .then_some((u, output))
            }) {
                let input_tokens = usage
                    .get("input_tokens")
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
        "response.failed" | "error" | "response.incomplete" => {
            // Server-side failures (quota, content policy, 5xx surfaced as
            // events) MUST NOT vanish into `_ => {}`: the user would see only
            // a generic "may be truncated" warning with the cause discarded
            // (multi-agent review R2). Extract and surface the reason.
            let reason = [
                "/response/error/message",
                "/error/message",
                "/error",
                "/message",
                "/response/incomplete_details/reason",
            ]
            .into_iter()
            .filter_map(|path| value.pointer(path).and_then(Value::as_str))
            .find(|text| !text.trim().is_empty())
            .unwrap_or("no message in error event");
            let code = value
                .pointer("/response/error/code")
                .or_else(|| value.pointer("/error/code"))
                .or_else(|| value.get("code").filter(|_| context.platform))
                .and_then(Value::as_str)
                .unwrap_or(event_type);
            // chela#1075: a `code` that is empty or prints as nothing is no label; the event
            // type names the line instead of an `(<unprintable error text>)` placeholder.
            let label = if chela_transport::scrub::scrub_one_line(code)
                .trim()
                .is_empty()
            {
                event_type
            } else {
                code
            };
            // The platform error is shown once, by the caller, which knows the configured
            // secrets; this writer does not.
            if !context.platform {
                let _ = writeln!(
                    warnings,
                    "[{flavor_label}] stream error event ({}): {}",
                    one_line(label),
                    one_line(reason)
                );
            }
            if stream_error.is_none() {
                // As on Chat Completions, the caller gets the platform text as sent: folded
                // here, a configured secret with a line break would no longer match.
                *stream_error = Some(if context.platform {
                    format!("{event_type} ({label}): {reason}")
                } else {
                    format!("{event_type} ({}): {}", one_line(label), one_line(reason))
                });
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
            bridge_tools: Vec::new(),
            id: 0,
            origin: chela_context::MessageOrigin::Prompt,
            mail_ids: Vec::new(),
            role,
            blocks,
            usage: None,
        }
    }

    #[test]
    fn wire_model_strips_prefix() {
        assert_eq!(wire_model("chatgpt-codex/gpt-5.5"), "gpt-5.5");
        assert_eq!(wire_model("gpt-5.5"), "gpt-5.5");
        assert_eq!(wire_model("grok-sub/grok-4.7"), "grok-4.7");
    }

    #[test]
    fn grok_request_headers_identify_chela_and_omit_codex_headers() {
        let client = ResponsesApiClient::new(Credential::new("fake-token"), "acct".to_string())
            .with_flavor(ResponsesFlavor::Grok {
                version: "1.2.3".to_string(),
            });
        let request = ResponsesApiRequest {
            model: "grok-sub/grok-4.7".into(),
            input: vec![],
            tools: vec![],
            prompt_cache_key: "k".to_string(),
        };
        let headers = client.request_headers(&request).expect("headers");
        assert_eq!(
            headers
                .get("x-grok-client-identifier")
                .map(|v| v.as_bytes()),
            Some(b"chela".as_ref())
        );
        assert_eq!(
            headers.get("x-grok-client-version").map(|v| v.as_bytes()),
            Some(b"1.2.3".as_ref())
        );
        let user_agent = headers
            .get("user-agent")
            .and_then(|v| v.to_str().ok())
            .expect("user-agent");
        assert!(user_agent.starts_with("chela/1.2.3 ("), "{user_agent}");
        assert!(user_agent.contains(std::env::consts::OS), "{user_agent}");
        assert!(user_agent.contains(std::env::consts::ARCH), "{user_agent}");
        assert!(headers.get("chatgpt-account-id").is_none());
        assert!(headers.get("originator").is_none());
        assert!(headers.get("openai-beta").is_none());
        assert_eq!(
            headers.get("x-grok-model-override").map(|v| v.as_bytes()),
            Some(b"grok-4.7".as_ref())
        );
        assert_eq!(
            headers.get("x-xai-token-auth").map(|v| v.as_bytes()),
            Some(b"xai-grok-cli".as_ref())
        );
        assert!(headers.get(AUTHORIZATION).expect("auth").is_sensitive());
        assert_eq!(client.flavor().label(), "grok-sub");
        let shared = grok_proxy_headers("fake-token", "1.2.3", Some("grok-4.7")).expect("headers");
        assert_eq!(shared, headers);
        assert!(shared.get(AUTHORIZATION).expect("auth").is_sensitive());
        let bare = grok_proxy_headers("fake-token", "1.2.3", None).expect("headers");
        assert!(bare.get("x-grok-model-override").is_none());
        assert!(bare.get("chatgpt-account-id").is_none());
        assert!(bare.get("originator").is_none());
        assert!(bare.get("openai-beta").is_none());
        assert_eq!(
            bare.get("x-grok-client-identifier").map(|v| v.as_bytes()),
            Some(b"chela".as_ref())
        );
        assert!(bare.get(AUTHORIZATION).expect("auth").is_sensitive());
    }

    #[test]
    fn grok_warning_prefix_is_grok_sub() {
        let mut sink = Vec::new();
        report_dropped_warnings_for(
            &[AssistantEvent::ProviderWarning("slow".into())],
            &mut sink,
            ResponsesFlavor::Grok {
                version: "1.2.3".into(),
            }
            .label(),
        );
        assert_eq!(
            String::from_utf8(sink).unwrap(),
            "[grok-sub] warning: slow\n"
        );
        let mut warnings = Vec::new();
        parse_sse_frame_with_warnings_for(
            "event: error\ndata: {\"error\":\"boom\"}\n\n",
            &mut Vec::new(),
            &mut Vec::new(),
            &mut false,
            &mut None,
            &mut warnings,
            &mut FrameContext::subscription("grok-sub"),
        );
        let line = String::from_utf8(warnings).unwrap();
        assert!(line.starts_with("[grok-sub] stream error event"), "{line}");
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

    #[test]
    fn openai_responses_route_table() {
        use crate::ProviderKind::{OpenAI, OpenCode};
        let official = OpenAI.default_base_url();
        for (model, expected) in [
            ("gpt-5", false),
            ("gpt-5.3-x", false),
            ("gpt-5.4-mini", true),
            ("gpt-5.10", true),
            ("gpt-6", true),
            ("gpt-6.1-terra", true),
            ("gpt-5.4-2026-04-14", true),
            ("gpt-6.1-terra[1m]", true),
            ("o3", false),
            ("gpt-4.1", false),
            ("garbage", false),
            ("gpt-6.nope", false),
            ("gpt-6-", false),
            ("gpt-5.4mini", false),
        ] {
            assert_eq!(
                use_openai_responses(OpenAI, model, official),
                expected,
                "{model}"
            );
        }
        assert!(use_openai_responses(
            OpenAI,
            "gpt-6",
            "https://api.openai.com/v1/"
        ));
        assert!(!use_openai_responses(
            OpenAI,
            "gpt-6",
            "http://127.0.0.1:1/v1"
        ));
        assert!(!use_openai_responses(OpenCode, "gpt-6", official));
    }

    /// Refs #24: the caller shows a platform error and knows the configured secrets, so the
    /// parser prints nothing; the code at the top level of an `error` event is kept.
    #[test]
    fn openai_responses_stream_error_is_returned_not_printed() {
        let frame = concat!(
            "event: error\ndata: {\"type\":\"error\",\"code\":\"context_length_exceeded\",",
            "\"message\":\"made-up\\nsecret\"}\n\n",
        );
        let run = |platform| {
            let (mut error, mut printed) = (None, Vec::new());
            let mut context = FrameContext::subscription("openai");
            context.platform = platform;
            parse_sse_frame_with_warnings_for(
                frame,
                &mut Vec::new(),
                &mut Vec::new(),
                &mut false,
                &mut error,
                &mut printed,
                &mut context,
            );
            (error.unwrap(), String::from_utf8(printed).unwrap())
        };
        let (error, printed) = run(true);
        assert_eq!(error, "error (context_length_exceeded): made-up\nsecret");
        assert_eq!(printed, "");
        // The subscription flavors keep their line and label.
        let (error, printed) = run(false);
        assert_eq!(error, "error (error): made-up secret");
        assert!(printed.contains("made-up secret"), "{printed}");
    }

    #[test]
    fn openai_responses_only_sends_bearer_and_content_type() {
        let client = ResponsesApiClient::new(Credential::new("fixture"), "not-for-openai".into())
            .with_flavor(ResponsesFlavor::OpenAI {
                max_output_tokens: 123,
            });
        let headers = client.request_headers(&request_with_key("key")).unwrap();
        assert_eq!(headers.len(), 2, "{headers:?}");
        assert_eq!(headers[CONTENT_TYPE], "application/json");
        assert_eq!(headers[AUTHORIZATION], "Bearer fixture");
        assert!(headers[AUTHORIZATION].is_sensitive());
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

    /// DeepSeek reasoning has no Responses API form: it is skipped, never sent.
    #[test]
    fn reasoning_blocks_are_not_sent_to_the_responses_api() {
        let messages = vec![message(
            MessageRole::Assistant,
            vec![
                ContentBlock::Reasoning {
                    text: "secret chain".into(),
                },
                ContentBlock::Text { text: "hi".into() },
            ],
        )];
        let input = messages_to_responses_input(None, &messages, None);
        assert_eq!(input.len(), 1);
        assert!(!serde_json::to_string(&input)
            .unwrap()
            .contains("secret chain"));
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

    /// #927: a real 401 `token_expired` body, served over the wire through
    /// `stream`, is detected; a 401 without that code is not.
    #[test]
    fn token_expired_401_from_the_wire_is_detected() {
        use std::io::{Read, Write};
        /// Restores the variable on drop (the `EnvGuard` shape of chela-tools' tests).
        struct EnvVar(&'static str, Option<std::ffi::OsString>);
        impl Drop for EnvVar {
            fn drop(&mut self) {
                match self.1.take() {
                    Some(old) => std::env::set_var(self.0, old),
                    None => std::env::remove_var(self.0),
                }
            }
        }
        // chela#1000 (W4): the request goes to a loopback mock, so a proxy in the
        // environment must not be able to take it. A closed port stands in for the
        // proxy: a client that honoured it would fail to connect, not see the 401.
        let closed = {
            let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
            format!("http://{}", listener.local_addr().expect("addr"))
        };
        let client = || {
            // reqwest reads the proxy environment when the client is built, so the
            // variables are set only for that long, under the shared env lock.
            let _lock = crate::test_env_lock();
            let _vars: Vec<EnvVar> = [
                ("HTTP_PROXY", closed.as_str()),
                ("http_proxy", closed.as_str()),
                ("ALL_PROXY", closed.as_str()),
                ("all_proxy", closed.as_str()),
                ("NO_PROXY", ""),
                ("no_proxy", ""),
            ]
            .into_iter()
            .map(|(name, value)| {
                let old = std::env::var_os(name);
                std::env::set_var(name, value);
                EnvVar(name, old)
            })
            .collect();
            ResponsesApiClient::new(Credential::new("token"), "account".to_string())
                .without_system_proxy()
        };
        let serve = |body: &'static str| -> ApiError {
            let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
            let addr = listener.local_addr().expect("addr");
            let server = std::thread::spawn(move || {
                let (mut conn, _) = listener.accept().expect("accept");
                let mut buffer = [0u8; 8192];
                let _ = conn.read(&mut buffer);
                let head = format!(
                    "HTTP/1.1 401 Unauthorized\r\ncontent-type: application/json\r\n\
                     content-length: {}\r\nconnection: close\r\n\r\n",
                    body.len()
                );
                let _ = conn.write_all(head.as_bytes());
                let _ = conn.write_all(body.as_bytes());
                let _ = conn.flush();
            });
            let client = client().with_base_url(format!("http://{addr}/responses"));
            let request = ResponsesApiRequest {
                model: "gpt-5.5".to_string(),
                input: vec![],
                tools: vec![],
                prompt_cache_key: "k".to_string(),
            };
            let runtime = tokio::runtime::Runtime::new().expect("rt");
            let outcome = runtime.block_on(client.stream(&request));
            // Before the join: a request that never reached the mock leaves it in `accept`.
            assert!(
                !matches!(outcome, Err(ApiError::Http(_))),
                "the request did not reach the loopback mock: {outcome:?}"
            );
            server.join().expect("server");
            outcome.expect_err("a 401 must be an error")
        };
        let expired = serve(
            r#"{"error":{"message":"Your authentication token has expired. Please try refreshing it.","code":"token_expired"}}"#,
        );
        assert!(expired.is_token_expired(), "{expired:?}");
        let plain = serve(r#"{"error":{"message":"Unauthorized"}}"#);
        assert!(!plain.is_token_expired(), "{plain:?}");
    }

    /// A Grok 401 whose body is a string (no `error.code`) is token-expired. A Codex 401
    /// without that code is not — covered above, and repeated here on the same body.
    #[test]
    fn grok_401_string_error_is_token_expired_and_codex_401_is_not() {
        use std::io::{Read, Write};
        let body = r#"{"error":"Invalid or expired credentials (reason=no auth context)"}"#;
        let serve = |grok: bool| -> ApiError {
            let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
            let addr = listener.local_addr().expect("addr");
            let server = std::thread::spawn(move || {
                let (mut conn, _) = listener.accept().expect("accept");
                let mut buffer = [0u8; 8192];
                let _ = conn.read(&mut buffer);
                let head = format!(
                    "HTTP/1.1 401 Unauthorized\r\ncontent-type: application/json\r\n\
                     content-length: {}\r\nconnection: close\r\n\r\n",
                    body.len()
                );
                let _ = conn.write_all(head.as_bytes());
                let _ = conn.write_all(body.as_bytes());
                let _ = conn.flush();
            });
            let mut client =
                ResponsesApiClient::new(Credential::new("fake-token"), "acct".to_string())
                    .without_system_proxy()
                    .with_base_url(format!("http://{addr}/responses"));
            if grok {
                client = client.with_flavor(ResponsesFlavor::Grok {
                    version: "1.2.3".into(),
                });
            }
            let request = ResponsesApiRequest {
                model: if grok {
                    "grok-sub/grok-4.7".into()
                } else {
                    "gpt-5.5".into()
                },
                input: vec![],
                tools: vec![],
                prompt_cache_key: "k".to_string(),
            };
            let outcome = tokio::runtime::Runtime::new()
                .expect("rt")
                .block_on(client.stream(&request));
            server.join().expect("server");
            outcome.expect_err("a 401 must be an error")
        };
        let grok = serve(true);
        assert!(grok.is_token_expired(), "{grok:?}");
        assert!(!format!("{grok}").contains("fake-token"), "{grok}");
        let codex = serve(false);
        assert!(!codex.is_token_expired(), "{codex:?}");
    }

    /// B7: a Grok stream whose model has no `grok-sub/` prefix is refused before any HTTP.
    #[test]
    fn grok_stream_rejects_a_foreign_model_before_http() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
        listener.set_nonblocking(true).expect("nonblocking");
        let port = listener.local_addr().expect("addr").port();
        let client = ResponsesApiClient::new(Credential::new("fake-token-not-real"), String::new())
            .without_system_proxy()
            .with_base_url(format!("http://127.0.0.1:{port}/v1/responses"))
            .with_flavor(ResponsesFlavor::Grok {
                version: "1.2.3".into(),
            });
        let request = ResponsesApiRequest {
            model: "gpt-6.2".into(),
            input: vec![],
            tools: vec![],
            prompt_cache_key: "k".into(),
        };
        let error = tokio::runtime::Runtime::new()
            .expect("runtime")
            .block_on(client.stream(&request))
            .expect_err("refused");
        let text = error.to_string();
        assert!(matches!(error, ApiError::Auth(_)), "{text}");
        assert!(
            text.contains("gpt-6.2") && text.contains("grok-sub"),
            "{text}"
        );
        assert!(!text.contains("fake-token-not-real"), "{text}");
        assert!(listener.accept().is_err(), "a request was sent");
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

    /// B16 T8 (AC8, chela#1050 N7): a warning whose text is only control characters names
    /// itself instead of printing an empty diagnostic — on both warn paths (the in-band
    /// `warn` and the stream-error event line).
    #[test]
    fn warn_paths_name_unprintable_text() {
        let mut events = Vec::new();
        warn(&mut events, "\u{1b}\u{7}\u{202E}\r\n \u{200B}".to_string());
        assert_eq!(
            events,
            [AssistantEvent::ProviderWarning(
                "<unprintable error text>".to_string()
            )]
        );
        let (mut calls, mut completed, mut error) = (Vec::new(), false, None);
        let mut warnings = Vec::new();
        let mut events = Vec::new();
        parse_sse_frame_with_warnings(
            "event: error\ndata: {\"error\":{\"code\":\"\\u0007\",\"message\":\"\\u001b\\u200b\"}}\n\n",
            &mut events,
            &mut calls,
            &mut completed,
            &mut error,
            &mut warnings,
        );
        let line = String::from_utf8(warnings).unwrap();
        assert_eq!(
            line,
            "[chatgpt-codex] stream error event (error): <unprintable error text>\n"
        );
        // An empty `code` gets the same label (chela#1075).
        let mut warnings = Vec::new();
        let mut stream_error = None;
        parse_sse_frame_with_warnings(
            "event: error\ndata: {\"error\":{\"code\":\"\",\"message\":\"boom\"}}\n\n",
            &mut Vec::new(),
            &mut Vec::new(),
            &mut false,
            &mut stream_error,
            &mut warnings,
        );
        assert_eq!(stream_error.as_deref(), Some("error (error): boom"));
        assert_eq!(
            String::from_utf8(warnings).unwrap(),
            "[chatgpt-codex] stream error event (error): boom\n"
        );
        // Ordinary text is kept, scrubbed and folded as before.
        let mut events = Vec::new();
        warn(&mut events, "429 slow\ndown".to_string());
        assert_eq!(
            events,
            [AssistantEvent::ProviderWarning("429 slow down".to_string())]
        );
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
        // The wrong-name done (no match) and the late delta both warn — in-band only
        // (chela#1000: the observer is the one stderr writer).
        assert!(warnings.is_empty(), "the parser wrote its own warning line");
        assert_eq!(in_band_warnings(&events).len(), 2);
        assert!(in_band_warnings(&events)
            .iter()
            .any(|warning| warning.contains("filled tool call \"filled\"")));
        flush_tool_calls(calls, &mut events);
        assert_eq!(
            in_band_warnings(&events)[2],
            "tool call \"empty\" (\"search\") has no recovered arguments"
        );
        // chela#957: the warnings are in-band; the tool calls are unchanged.
        let in_band: Vec<&str> = events
            .iter()
            .filter_map(|event| match event {
                AssistantEvent::ProviderWarning(message) => Some(message.as_str()),
                _ => None,
            })
            .collect();
        assert_eq!(in_band.len(), 3, "{in_band:?}");
        assert!(in_band[2].contains("has no recovered arguments"));
        let tool_uses: Vec<_> = events
            .iter()
            .filter(|event| matches!(event, AssistantEvent::ToolUse { .. }))
            .collect();
        assert!(
            matches!(tool_uses.as_slice(), [AssistantEvent::ToolUse { id: a, input: x, .. }, AssistantEvent::ToolUse { id: b, input: y, .. }] if a == "filled" && x == "{}" && b == "empty" && y.is_empty())
        );
    }

    fn in_band_warnings(events: &[AssistantEvent]) -> Vec<&str> {
        events
            .iter()
            .filter_map(|event| match event {
                AssistantEvent::ProviderWarning(message) => Some(message.as_str()),
                _ => None,
            })
            .collect()
    }

    /// chela#1000 (T-W2): one warning, one writer. The parser emits the warning in-band
    /// and writes nothing itself — the observer prints it once. Only when the events
    /// are dropped (the stream ends in an error) does the client write it, once.
    #[test]
    fn a_parser_warning_is_written_by_exactly_one_writer() {
        let (mut events, mut sink) = (Vec::new(), Vec::new());
        parse_sse_frame_with_warnings(
            "event: response.output_text.delta\ndata: {not json\n\n",
            &mut events,
            &mut Vec::new(),
            &mut false,
            &mut None,
            &mut sink,
        );
        let warnings = in_band_warnings(&events);
        assert_eq!(warnings.len(), 1, "{warnings:?}");
        assert!(
            sink.is_empty(),
            "the parser wrote: {:?}",
            String::from_utf8_lossy(&sink)
        );

        // The error exit: nobody will read `events`, so the client reports them.
        let mut dropped = Vec::new();
        report_dropped_warnings(&events, &mut dropped);
        assert_eq!(
            String::from_utf8(dropped).unwrap(),
            format!("[chatgpt-codex] warning: {}\n", warnings[0])
        );
        // No warning, no line.
        let mut none = Vec::new();
        report_dropped_warnings(&[AssistantEvent::MessageStop], &mut none);
        assert!(none.is_empty());
    }

    /// Runs `frames` through the parser with an in-memory sink; returns the
    /// in-band warnings and the sink text.
    fn run_frames(frames: &[(&str, Value)], tools: &mut Vec<PendingCall>) -> (Vec<String>, String) {
        let mut events = Vec::new();
        let mut sink = Vec::new();
        for (kind, data) in frames {
            parse_sse_frame_with_warnings(
                &format!("event: response.{kind}\ndata: {data}\n\n"),
                &mut events,
                tools,
                &mut false,
                &mut None,
                &mut sink,
            );
        }
        let warnings = events
            .into_iter()
            .filter_map(|event| match event {
                AssistantEvent::ProviderWarning(message) => Some(message),
                _ => None,
            })
            .collect();
        (warnings, String::from_utf8(sink).unwrap())
    }

    /// chela#947 item 1: a `.done` whose `call_id` and `item_id` name two
    /// DIFFERENT pending calls is dropped with a warning, in both completion
    /// shapes, and neither call changes. A consistent args.done stays silent.
    #[test]
    fn contradictory_done_ids_warn_and_change_neither_call() {
        use serde_json::json;
        let added = |c, i| json!({"item":{"type":"function_call","call_id":c,"id":i,"name":"lookup","arguments":""}});
        for done in [
            (
                "output_item.done",
                json!({"item":{"type":"function_call","call_id":"a","id":"item_b","name":"lookup","arguments":"{\"x\":1}"}}),
            ),
            (
                "function_call_arguments.done",
                json!({"call_id":"a","item_id":"item_b","arguments":"{\"x\":1}"}),
            ),
        ] {
            let mut tools = Vec::new();
            let frames = [
                ("output_item.added", added("a", "item_a")),
                ("output_item.added", added("b", "item_b")),
                done.clone(),
            ];
            let (warnings, sink) = run_frames(&frames, &mut tools);
            assert_eq!(warnings.len(), 1, "{}: {warnings:?}", done.0);
            assert!(warnings[0].contains("name different calls"), "{warnings:?}");
            assert!(sink.is_empty(), "the parser wrote its own copy: {sink}");
            assert!(
                tools
                    .iter()
                    .all(|(.., input, filled)| input.is_empty() && !filled),
                "{}: neither call may change: {tools:?}",
                done.0
            );
        }

        let mut tools = Vec::new();
        let (warnings, _) = run_frames(
            &[
                ("output_item.added", added("a", "item_a")),
                (
                    "function_call_arguments.done",
                    json!({"call_id":"a","item_id":"item_a","arguments":"{}"}),
                ),
            ],
            &mut tools,
        );
        assert!(warnings.is_empty(), "{warnings:?}");
        assert!(tools[0].3.is_empty(), "args.done stays fill-free (#956)");
    }

    /// chela#947 NO-SILENT-DROP: every drop exit of both done handlers warns;
    /// an args.done carrying only a known item_id (the real wire shape) does not.
    #[test]
    fn every_dropped_done_event_warns() {
        use serde_json::json;
        let fc = |c: &str, i: &str, n: &str| json!({"item":{"type":"function_call","call_id":c,"id":i,"name":n,"arguments":"{}"}});
        for (done, expected) in [
            (
                ("output_item.done", fc("", "item_a", "lookup")),
                "missing call_id, id or name",
            ),
            (
                ("output_item.done", fc("a", "item_a", "")),
                "missing call_id, id or name",
            ),
            (("output_item.done", json!({})), "no item object"),
            (("output_item.done", json!({"item":[]})), "no item object"),
            (
                (
                    "output_item.done",
                    json!({"item":{"call_id":"a","id":"item_d","name":"lookup"}}),
                ),
                "no item object",
            ),
            (
                // AC1/AC3 repro: nameless, and the ids name two different calls.
                ("output_item.done", fc("a", "item_d", "")),
                "name different calls",
            ),
            (
                ("output_item.done", fc("z", "item_z", "lookup")),
                "matches no pending calls",
            ),
            (
                ("output_item.done", fc("a", "item_a", "other")),
                "matches no pending calls",
            ),
            (
                ("output_item.done", fc("d", "item_d", "lookup")),
                "matches several pending calls",
            ),
            (
                ("function_call_arguments.done", json!({"arguments":"{}"})),
                "neither call_id nor item_id",
            ),
            (
                ("function_call_arguments.done", json!({"item_id":"item_z"})),
                "unknown call",
            ),
            (
                (
                    "function_call_arguments.done",
                    json!({"call_id":"z","item_id":"item_a"}),
                ),
                "unknown call",
            ),
        ] {
            let mut tools = Vec::new();
            let frames = [
                ("output_item.added", fc("a", "item_a", "lookup")),
                ("output_item.added", fc("d", "item_d", "lookup")),
                ("output_item.added", fc("d", "item_d", "lookup")),
                done.clone(),
            ];
            let (warnings, sink) = run_frames(&frames, &mut tools);
            assert_eq!(warnings.len(), 1, "{done:?}: {warnings:?}");
            assert!(warnings[0].contains(expected), "{done:?}: {warnings:?}");
            assert!(sink.is_empty(), "the parser wrote its own copy: {done:?}");
            assert_eq!(tools.len(), 3, "{done:?}");
            assert!(tools
                .iter()
                .all(|(.., input, filled)| input.is_empty() && !filled));
        }
        let mut tools = Vec::new();
        let (warnings, _) = run_frames(
            &[
                ("output_item.added", fc("a", "item_a", "lookup")),
                ("function_call_arguments.done", json!({"item_id":"item_a"})),
                (
                    "output_item.done",
                    json!({"item":{"type":"message","id":"msg_1"}}),
                ),
                ("output_item.done", json!({"item":{"type":"reasoning"}})),
            ],
            &mut tools,
        );
        assert!(warnings.is_empty(), "{warnings:?}");
    }

    /// T16 (chela#1014): server text in a stream-error event and in a warning
    /// reaches the stderr sink as ONE line with no control or bidi character.
    #[test]
    fn stderr_sinks_redact_credentials() {
        // chela#1014 addendum D (codex QA r1 #4): the SSE error arm and `warn` scrub a
        // canonical token and fold U+2028/9, U+00AD. Fake token shape built at runtime.
        let tok = format!("ghp_{}", "W".repeat(36));
        let hostile = format!("a\u{2028}{tok}\u{2029}b\u{00AD}c");
        let frame = format!(
            "event: error\ndata: {}\n\n",
            serde_json::json!({"error": {"code": tok, "message": hostile}})
        );
        let (mut events, mut sink) = (Vec::new(), Vec::new());
        parse_sse_frame_with_warnings(
            &frame,
            &mut events,
            &mut Vec::new(),
            &mut false,
            &mut None,
            &mut sink,
        );
        warn(&mut events, hostile.clone());
        report_dropped_warnings(&events, &mut sink);
        let out = String::from_utf8(sink).unwrap();
        assert_eq!(
            out,
            "[chatgpt-codex] stream error event ([REDACTED:github-token]): \
             a [REDACTED:github-token] bc\n\
             [chatgpt-codex] warning: a [REDACTED:github-token] bc\n"
        );
    }

    #[test]
    fn warn_writes_a_control_free_line() {
        let mut tools = Vec::new();
        let mut events = Vec::new();
        let mut sink = Vec::new();
        let mut stream_error = None;
        let hostile = "x\u{1b}]52;c;ZXZpbA==\u{7}\ry\nz\u{202E}gnp";
        let frame = format!(
            "event: error\ndata: {}\n\n",
            serde_json::json!({"error": {"code": "bad\u{1b}[2J", "message": hostile}})
        );
        parse_sse_frame_with_warnings(
            &frame,
            &mut events,
            &mut tools,
            &mut false,
            &mut stream_error,
            &mut sink,
        );
        // A warning carrying the same hostile text (written only when it is dropped).
        warn(&mut events, hostile.to_string());
        report_dropped_warnings(&events, &mut sink);
        let out = String::from_utf8(sink).unwrap();
        assert_eq!(
            out,
            "[chatgpt-codex] stream error event (bad[2J): x]52;c;ZXZpbA== y zgnp\n\
             [chatgpt-codex] warning: x]52;c;ZXZpbA== y zgnp\n"
        );
        assert!(
            stream_error.is_some(),
            "the in-band error is still recorded"
        );
        // Review item 1: the in-band ProviderWarning carries the SAME clean text.
        let warnings: Vec<&str> = events
            .iter()
            .filter_map(|event| match event {
                AssistantEvent::ProviderWarning(message) => Some(message.as_str()),
                _ => None,
            })
            .collect();
        assert_eq!(warnings, ["x]52;c;ZXZpbA== y zgnp"]);
    }

    /// chela#957: parser warnings are emitted in-band as ProviderWarning;
    /// chela#1000: the parser itself writes nothing.
    #[test]
    fn parser_warnings_are_emitted_in_band() {
        use serde_json::json;
        let mut tools = Vec::new();
        let mut events = Vec::new();
        let mut sink = Vec::new();
        parse_sse_frame_with_warnings(
            "event: response.output_text.delta\ndata: {not json\n\n",
            &mut events,
            &mut tools,
            &mut false,
            &mut None,
            &mut sink,
        );
        let (more, _) = run_frames(
            &[(
                "output_item.added",
                json!({"item":{"type":"function_call","name":"lookup"}}),
            )],
            &mut tools,
        );
        let [AssistantEvent::ProviderWarning(message)] = events.as_slice() else {
            panic!("expected one in-band warning, got {events:?}");
        };
        assert!(message.starts_with("discarding non-JSON SSE frame"));
        assert!(sink.is_empty(), "{:?}", String::from_utf8_lossy(&sink));
        assert_eq!(more.len(), 1);
        assert!(more[0].contains("missing call_id or name"));
    }

    /// chela#947 item 2: a sink that fails every write never panics the
    /// parser (the old `eprintln!` did), and the warnings still arrive in-band.
    #[test]
    fn parser_diagnostics_never_panic_on_a_failing_sink() {
        use serde_json::json;
        struct Broken;
        impl Write for Broken {
            fn write(&mut self, _: &[u8]) -> std::io::Result<usize> {
                Err(std::io::Error::other("closed"))
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Err(std::io::Error::other("closed"))
            }
        }
        let added =
            |c, i| json!({"item":{"type":"function_call","call_id":c,"id":i,"name":"lookup"}});
        let mut tools = Vec::new();
        let mut events = Vec::new();
        let mut stream_error = None;
        for (kind, data) in [
            ("output_item.added", added("a", "item_a")),
            ("output_item.added", added("b", "item_b")),
            (
                "output_item.added",
                json!({"item":{"type":"function_call"}}),
            ),
            ("function_call_arguments.delta", json!({"delta":"x"})),
            (
                "output_item.done",
                json!({"item":{"type":"function_call","call_id":"a","id":"item_a","name":"lookup","arguments":"[1]"}}),
            ),
            (
                "output_item.done",
                json!({"item":{"type":"function_call","call_id":"a","id":"item_b","name":"lookup","arguments":"{}"}}),
            ),
            (
                "failed",
                json!({"response":{"error":{"code":"boom","message":"bad"}}}),
            ),
        ] {
            parse_sse_frame_with_warnings(
                &format!("event: response.{kind}\ndata: {data}\n\n"),
                &mut events,
                &mut tools,
                &mut false,
                &mut stream_error,
                &mut Broken,
            );
        }
        parse_sse_frame_with_warnings(
            "data: {nope\n\n",
            &mut events,
            &mut tools,
            &mut false,
            &mut stream_error,
            &mut Broken,
        );
        flush_tool_calls(tools, &mut events);
        let warnings = events
            .iter()
            .filter(|event| matches!(event, AssistantEvent::ProviderWarning(_)))
            .count();
        // malformed item, unattributable delta, invalid args, contradiction,
        // non-JSON frame, and two empty inputs at flush.
        assert_eq!(warnings, 7, "{events:?}");
        assert!(stream_error.is_some_and(|e| e.contains("boom")));
    }

    /// chela#871 R2 (codex AC3/AC4): an error frame with no `event:` line is still a stream
    /// error, whether it names its kind in `type` or only carries `error`.
    #[test]
    fn data_only_error_frames_are_stream_errors() {
        for frame in [
            r#"data: {"error":{"code":"server_error","message":"boom"}}"#,
            r#"data: {"type":"error","error":{"code":"server_error","message":"boom"}}"#,
        ] {
            let mut stream_error = None;
            parse_sse_frame_with_warnings(
                &format!("{frame}\n\n"),
                &mut Vec::new(),
                &mut Vec::new(),
                &mut false,
                &mut stream_error,
                &mut std::io::sink(),
            );
            assert!(
                stream_error.as_deref().is_some_and(|e| e.contains("boom")),
                "{frame}: {stream_error:?}"
            );
        }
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
    fn incomplete_event_reports_the_reason_without_an_error_message() {
        let (_, completed, error) = replay_frames(concat!(
            "event: response.incomplete\n",
            "data: {\"response\":{\"incomplete_details\":{\"reason\":\"max_output_tokens\"}}}\n\n",
        ));
        assert!(!completed);
        let error = error.expect("incomplete response must remain an error");
        assert!(error.contains("max_output_tokens"), "{error}");
    }

    #[test]
    fn a_blank_error_message_does_not_hide_the_incomplete_reason() {
        let (_, _, error) = replay_frames(concat!(
            "event: response.incomplete\n",
            "data: {\"response\":{\"error\":{\"message\":\" \"},",
            "\"incomplete_details\":{\"reason\":\"max_output_tokens\"}}}\n\n",
        ));
        let error = error.expect("incomplete response must remain an error");
        assert!(error.contains("max_output_tokens"), "{error}");
    }

    #[test]
    fn the_first_event_end_wins_when_both_kinds_are_in_one_chunk() {
        assert_eq!(next_sse_boundary(b"a\r\n\r\nb\n\n"), Some((1, 4)));
        assert_eq!(next_sse_boundary(b"a\n\nb\r\n\r\n"), Some((1, 2)));
        assert_eq!(next_sse_boundary(b"a\r\nb\n"), None);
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

    /// chela#1192 K1: over a real loopback SSE response, `stream_with` hands each text delta to
    /// the sink as its frame arrives (a tool-argument delta is not text), and the returned
    /// events equal what plain `stream` returns.
    #[test]
    fn stream_with_hands_text_deltas_to_the_sink() {
        struct Collect<'a>(&'a mut Vec<String>);
        impl chela_kernel::LiveSink for Collect<'_> {
            fn delta(&mut self, text: &str) {
                self.0.push(text.to_string());
            }
            fn discard(&mut self) {}
        }
        use std::io::{Read, Write};
        const TEXT: &str = concat!(
            "event: response.output_text.delta\ndata: {\"delta\":\"Hel\"}\n\n",
            "event: response.function_call_arguments.delta\ndata: {\"delta\":\"{}\"}\n\n",
            "event: response.output_text.delta\ndata: {\"delta\":\"lo\"}\n\n",
        );
        const END: &str = "event: response.completed\ndata: {\"type\":\"response.completed\",\"response\":{}}\n\n";
        let run = |live: bool, end: &str| {
            let sse = format!("{TEXT}{end}");
            let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
            let addr = listener.local_addr().expect("addr");
            let server = std::thread::spawn(move || {
                let (mut conn, _) = listener.accept().expect("accept");
                let mut buffer = [0u8; 8192];
                let _ = conn.read(&mut buffer);
                let head = format!(
                    "HTTP/1.1 200 OK\r\ncontent-type: text/event-stream\r\n\
                     content-length: {}\r\nconnection: close\r\n\r\n",
                    sse.len()
                );
                let _ = conn.write_all(head.as_bytes());
                let _ = conn.write_all(sse.as_bytes());
                let _ = conn.flush();
            });
            let client = ResponsesApiClient::new(Credential::new("token"), "account".to_string())
                .without_system_proxy()
                .with_base_url(format!("http://{addr}/responses"));
            let request = ResponsesApiRequest {
                model: "gpt-5.5".to_string(),
                input: vec![],
                tools: vec![],
                prompt_cache_key: "k".to_string(),
            };
            let runtime = tokio::runtime::Runtime::new().expect("rt");
            let mut deltas = Vec::new();
            let outcome = if live {
                runtime.block_on(client.stream_with(&request, &mut Collect(&mut deltas)))
            } else {
                runtime.block_on(client.stream(&request))
            };
            server.join().expect("server");
            (outcome.expect("stream"), deltas)
        };
        let ((live_events, live_done), deltas) = run(true, END);
        let ((plain_events, plain_done), none) = run(false, END);
        let ((cut_events, cut_done), _) = run(false, "");
        for unterminated in [END.trim_end(), &END[..END.len() - 1]] {
            let ((events, done), _) = run(false, unterminated);
            assert!(
                done && events == plain_events,
                "{unterminated:?}: {events:?}"
            );
        }
        assert!(!cut_done);
        assert!(
            !cut_events.contains(&AssistantEvent::MessageStop),
            "EOF is not response.completed"
        );
        assert!(live_events.contains(&AssistantEvent::MessageStop));
        assert_eq!(deltas, ["Hel", "lo"]);
        assert!(none.is_empty());
        assert_eq!(
            live_events, plain_events,
            "the sink must not change the events"
        );
        assert_eq!((live_done, plain_done), (true, true));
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

    /// chela#869 R5/R6 (codex AC3/AC4): `usage` absent, `null`, `{}`, or with only
    /// `total_tokens` or detail sub-objects is no reported usage — never a zero-token one;
    /// explicit zero counts are.
    #[test]
    fn completed_without_token_counts_reports_no_usage() {
        for (response, has_usage) in [
            ("{}", false),
            (r#"{"usage":null}"#, false),
            (r#"{"usage":{}}"#, false),
            (r#"{"usage":{"total_tokens":42}}"#, false),
            (
                r#"{"usage":{"input_tokens_details":{"cached_tokens":3}}}"#,
                false,
            ),
            (r#"{"usage":{"input_tokens":0,"output_tokens":0}}"#, true),
            // chela#869 R17 (codex r16 `codex-range.py`): a present count that is no token
            // count (negative, beyond `u32`, not a number) is no usage, as on `agent/`.
            (r#"{"usage":{"input_tokens":-1,"output_tokens":0}}"#, false),
            (
                r#"{"usage":{"input_tokens":0,"output_tokens":4294967296}}"#,
                false,
            ),
            (r#"{"usage":{"input_tokens":"5","output_tokens":0}}"#, false),
            (
                r#"{"usage":{"input_tokens":5,"output_tokens":0,"input_tokens_details":{"cached_tokens":-1}}}"#,
                false,
            ),
            (r#"{"usage":{"input_tokens":5}}"#, false),
            (
                r#"{"usage":{"input_tokens":5,"output_tokens":null}}"#,
                false,
            ),
        ] {
            let (mut events, mut tools, mut completed, mut err) =
                (Vec::new(), Vec::new(), false, None);
            parse_sse_frame(
                &format!("event: response.completed\ndata: {{\"response\":{response}}}\n\n"),
                &mut events,
                &mut tools,
                &mut completed,
                &mut err,
            );
            assert!(completed, "{response}");
            let usage = events.iter().any(|e| matches!(e, AssistantEvent::Usage(_)));
            assert_eq!(usage, has_usage, "{response}: {events:?}");
        }
    }

    // ---- chela#1011 UX5a: capture one reasoning-summary stream (measure only) ----

    /// Keys whose values are ids, cache keys or opaque blobs. Replaced in memory
    /// before a captured stream is written.
    const UX5A_SCRUB_KEYS: &[&str] = &[
        "id",
        "item_id",
        "response_id",
        "previous_response_id",
        "prompt_cache_key",
        "user",
        "safety_identifier",
        "encrypted_content",
        "instructions",
    ];

    /// Objects emptied to `{}`: `metadata`, and `attribution`, whose map is
    /// keyed by item ids (a key is never rewritten by [`UX5A_SCRUB_KEYS`]).
    const UX5A_EMPTY_KEYS: &[&str] = &["metadata", "attribution"];

    /// True when `text` holds a server id shape that survived scrubbing:
    /// `msg_`, `resp_`, `rs_` or `fc_` followed by 16 or more hex digits,
    /// in a value or in a key.
    fn has_id_shaped_token(text: &str) -> bool {
        ["msg_", "resp_", "rs_", "fc_"].iter().any(|prefix| {
            text.match_indices(prefix).any(|(at, _)| {
                text[at + prefix.len()..]
                    .chars()
                    .take_while(char::is_ascii_hexdigit)
                    .count()
                    >= 16
            })
        })
    }

    fn scrub_value(value: &mut Value) {
        match value {
            Value::Object(map) => {
                for (key, inner) in map.iter_mut() {
                    if UX5A_EMPTY_KEYS.contains(&key.as_str()) {
                        *inner = json!({});
                    } else if UX5A_SCRUB_KEYS.contains(&key.as_str()) {
                        *inner = json!("<scrubbed>");
                    } else {
                        scrub_value(inner);
                    }
                }
            }
            Value::Array(items) => items.iter_mut().for_each(scrub_value),
            _ => {}
        }
    }

    /// Test-only scrubber for a captured SSE stream: keeps `event:` lines,
    /// rewrites each `data:` JSON with [`UX5A_SCRUB_KEYS`] replaced, drops every
    /// other line, and refuses (panics) when a held secret or an id-shaped
    /// token survives. `secrets` pairs a kind name with its value; the panic
    /// names the kind, never the value. An empty value is skipped (it would
    /// match everything).
    fn scrub_sse(raw: &str, secrets: &[(&str, &str)]) -> String {
        let mut out = String::new();
        for frame in raw.replace("\r\n", "\n").split("\n\n") {
            if frame.trim().is_empty() {
                continue;
            }
            for line in frame.lines() {
                if line.starts_with("event:") {
                    out.push_str(line);
                } else if let Some(rest) = line.strip_prefix("data:") {
                    match serde_json::from_str::<Value>(rest.trim_start()) {
                        Ok(mut value) => {
                            scrub_value(&mut value);
                            out.push_str("data: ");
                            out.push_str(&value.to_string());
                        }
                        Err(_) => out.push_str("data: \"<unparsed frame dropped>\""),
                    }
                } else {
                    continue;
                }
                out.push('\n');
            }
            out.push('\n');
        }
        for (kind, secret) in secrets {
            assert!(
                secret.is_empty() || !out.contains(secret),
                "scrubbed capture still contains the {kind} (value not printed)"
            );
        }
        assert!(
            !has_id_shaped_token(&out),
            "scrubbed capture still contains a server id (value not printed)"
        );
        out
    }

    #[test]
    fn scrub_sse_empties_an_id_keyed_attribution_map() {
        let raw = "event: response.completed\n\
                   data: {\"response\":{\"usage\":{\"output_tokens\":5,\"attribution\":{\"items\":{\"msg_00dfe3835f66aa11bb22\":{\"output_tokens\":5}}}}}}\n\n";
        let out = scrub_sse(raw, &[]);
        assert!(!out.contains("msg_"), "{out}");
        assert!(out.contains("\"attribution\":{}"), "{out}");
        assert!(out.contains("\"output_tokens\":5"), "{out}");
    }

    #[test]
    #[should_panic(expected = "still contains a server id (value not printed)")]
    fn scrub_sse_panics_when_an_id_survives_in_a_key() {
        let raw = "event: response.completed\n\
                   data: {\"other\":{\"rs_0123456789abcdef01\":1}}\n\n";
        scrub_sse(raw, &[]);
    }

    #[test]
    fn id_shape_needs_sixteen_hex_digits() {
        assert!(has_id_shaped_token("x msg_0123456789abcdef y"));
        assert!(!has_id_shaped_token("msg_0123456789abcde"));
        assert!(!has_id_shaped_token("resp_<scrubbed> fc_call"));
    }

    #[test]
    fn scrub_sse_removes_ids_and_refuses_a_leftover_secret() {
        let raw = "event: response.created\n\
                   data: {\"response\":{\"id\":\"resp_1\",\"metadata\":{\"k\":\"v\"}}}\n\n\
                   event: response.output_item.done\n\
                   data: {\"item\":{\"id\":\"rs_2\",\"encrypted_content\":\"blob\"},\"item_id\":\"rs_2\"}\n\n\
                   data: [DONE]\n\n";
        let out = scrub_sse(
            raw,
            &[("access token", "tok-secret"), ("refresh token", "")],
        );
        for gone in ["resp_1", "rs_2", "blob", "\"k\""] {
            assert!(!out.contains(gone), "{gone} survived: {out}");
        }
        assert_eq!(out.matches("\"<scrubbed>\"").count(), 4, "{out}");
        assert!(out.contains("\"metadata\":{}"), "{out}");
        assert!(out.contains("data: \"<unparsed frame dropped>\""), "{out}");
        assert!(out.contains("event: response.output_item.done\n"), "{out}");
    }

    #[test]
    #[should_panic(expected = "still contains the account id (value not printed)")]
    fn scrub_sse_panics_when_a_secret_is_left_in_free_text() {
        let raw = "event: response.output_text.delta\n\
                   data: {\"delta\":\"your account is acct-123\"}\n\n";
        scrub_sse(raw, &[("account id", "acct-123")]);
    }

    /// Event-type counts (from `event:` lines, else the JSON `type`) and the
    /// `usage` of `response.completed`, the only response data the capture prints.
    fn ux5a_summary(sse: &str) -> (std::collections::BTreeMap<String, usize>, Value) {
        let mut counts = std::collections::BTreeMap::new();
        let mut usage = Value::Null;
        for frame in sse.replace("\r\n", "\n").split("\n\n") {
            let mut kind = None;
            let mut data = None;
            for line in frame.lines() {
                if let Some(rest) = line.strip_prefix("event:") {
                    kind = Some(rest.trim().to_string());
                } else if let Some(rest) = line.strip_prefix("data:") {
                    data = serde_json::from_str::<Value>(rest.trim_start()).ok();
                }
            }
            let kind = kind.or_else(|| {
                data.as_ref()
                    .and_then(|d| d["type"].as_str().map(str::to_string))
            });
            let Some(kind) = kind else { continue };
            if kind == "response.completed" {
                if let Some(u) = data.as_ref().map(|d| &d["response"]["usage"]) {
                    usage = json!({
                        "input_tokens": u["input_tokens"],
                        "output_tokens": u["output_tokens"],
                        "input_tokens_details": u["input_tokens_details"],
                        "output_tokens_details": u["output_tokens_details"],
                    });
                }
            }
            *counts.entry(kind).or_insert(0) += 1;
        }
        (counts, usage)
    }

    /// chela#1011 UX5a: one live capture of the chatgpt-codex stream with
    /// `reasoning.summary = "auto"`, sending exactly what production sends
    /// (`request_headers` + `build_body`) plus that one field. Opt-in: needs
    /// `CHELA_UX5A_CAPTURE=1` and the stored subscription credential; it fails
    /// (never skips) without them, and never prints the credential, the
    /// headers, the request body or any response field other than event-type
    /// counts and `usage`. At most three calls (A with the field, B control
    /// without it, C with `effort` too only when A carried no summary event).
    #[test]
    #[ignore = "opt-in: one live chatgpt-codex call on the stored subscription credential — see chela#1011 UX5a"]
    fn capture_reasoning_summary_stream() {
        assert_eq!(
            std::env::var("CHELA_UX5A_CAPTURE").as_deref(),
            Ok("1"),
            "set CHELA_UX5A_CAPTURE=1 to run the live capture"
        );
        let profile = std::env::var("CHELA_UX5A_PROFILE").unwrap_or_else(|_| "default".to_string());
        let model = std::env::var("CHELA_UX5A_MODEL")
            .unwrap_or_else(|_| "chatgpt-codex/gpt-6.2-sol".to_string());
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("tokio runtime");
        let Ok(Some(auth)) =
            runtime.block_on(crate::codex_auth_store::resolve_for_profile(&profile))
        else {
            panic!("no Codex credential for profile {profile} (value never printed)");
        };
        let client = ResponsesApiClient::new(
            Credential::new(auth.access_token.clone()),
            auth.account_id.clone(),
        );
        let question = ConversationMessage::user_text(
            "A farmer has 17 sheep; all but 9 run away. How many are left? \
             Answer with one number.",
        );
        let request = ResponsesApiRequest {
            model: model.clone(),
            input: messages_to_responses_input(None, &[question], None),
            tools: vec![],
            prompt_cache_key: "ux5a-capture".to_string(),
        };
        let headers = client.request_headers(&request).expect("request headers");

        // Ok(body text) on 2xx; Err(error code) otherwise (the error body is not kept).
        let send = |reasoning: Option<Value>| -> (u16, Result<String, Option<String>>) {
            let mut body = build_body(&request);
            if let Some(reasoning) = reasoning {
                body["reasoning"] = reasoning;
            }
            runtime.block_on(async {
                let response = client
                    .http
                    .post(&client.base_url)
                    .headers(headers.clone())
                    .body(body.to_string())
                    .send()
                    .await
                    .expect("no response arrived from the Codex endpoint");
                let status = response.status();
                if status.is_success() {
                    let text = response.text().await.expect("read the 2xx stream");
                    (status.as_u16(), Ok(text))
                } else {
                    let body_text = crate::error::read_error_body(response).await;
                    (
                        status.as_u16(),
                        Err(crate::error::parse_error_code(&body_text)),
                    )
                }
            })
        };
        let has_summary = |counts: &std::collections::BTreeMap<String, usize>| {
            counts
                .keys()
                .any(|kind| kind.starts_with("response.reasoning_summary"))
        };
        let report =
            |run: &str, status: u16, outcome: &Result<String, Option<String>>| match outcome {
                Ok(text) => {
                    let (counts, usage) = ux5a_summary(text);
                    println!("run {run}: model {model} status {status}");
                    println!("run {run}: events {counts:?}");
                    println!("run {run}: usage {usage}");
                    has_summary(&counts)
                }
                Err(code) => {
                    println!("run {run}: model {model} status {status} error code {code:?}");
                    false
                }
            };

        let (status_a, run_a) = send(Some(json!({ "summary": "auto" })));
        let a_summary = report("A", status_a, &run_a);
        let (status_b, run_b) = send(None);
        report("B", status_b, &run_b);
        let mut chosen = run_a.as_ref().ok().map(|text| ("A", text.clone()));
        if run_a.is_ok() && !a_summary {
            let (status_c, run_c) = send(Some(json!({ "effort": "medium", "summary": "auto" })));
            if report("C", status_c, &run_c) {
                chosen = run_c.ok().map(|text| ("C", text));
            }
        }
        let Some((run, text)) = chosen else {
            println!("fixture: not written (run A rejected)");
            return;
        };
        let secrets = [
            ("access token", auth.access_token.as_str()),
            ("refresh token", auth.refresh_token.as_str()),
            ("account id", auth.account_id.as_str()),
            ("cache key", request.prompt_cache_key.as_str()),
        ];
        let scrubbed = scrub_sse(&text, &secrets);
        let path = concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/tests/fixtures/codex-reasoning-summary.sse"
        );
        std::fs::write(path, scrubbed).expect("write the fixture");
        println!("fixture: written from run {run}");
    }

    /// chela#1011 UX5a T3: the committed capture replays through today's parser
    /// frame by frame, split exactly as `stream()` splits it, and the parser
    /// ignores any reasoning summary the stream carries.
    #[test]
    fn fixture_replays_through_todays_parser() {
        let raw = include_str!("../tests/fixtures/codex-reasoning-summary.sse");
        // The committed fixture is already in scrubbed form: scrubbing it again
        // changes nothing and finds no surviving id.
        assert_eq!(scrub_sse(raw, &[]), raw, "fixture is not fully scrubbed");
        let (events, completed, stream_error) = replay_frames(raw);
        assert!(completed, "{events:?}");
        assert!(stream_error.is_none(), "{stream_error:?}");
        let text = text_of(&events);
        assert!(!text.is_empty(), "{events:?}");
        let usage = events
            .iter()
            .filter(|event| matches!(event, AssistantEvent::Usage(_)))
            .count();
        assert_eq!(usage, 1, "{events:?}");
        // Summary text the capture carries (none in the committed run) must not
        // reach the text the user sees.
        assert_eq!(
            summary_frames_checked(raw, &text),
            raw.split("\n\n")
                .filter(|f| f.contains("response.reasoning_summary"))
                .count()
        );
    }

    /// chela#1083: the leak check above never ran on the committed capture (it has no
    /// summary frame), so it is proven here on a synthetic one: the loop runs, and the
    /// summary canary never reaches the visible text.
    #[test]
    fn summary_leak_check_runs_on_a_synthetic_summary_frame() {
        let frame = |kind: &str, body: &str| {
            format!("event: {kind}\ndata: {{\"type\":\"{kind}\",{body}}}\n\n")
        };
        let raw = [
            frame("response.output_text.delta", r#""delta":"visible answer""#),
            frame(
                "response.reasoning_summary_text.delta",
                r#""delta":"SUMMARY-LEAK-CANARY""#,
            ),
            frame("response.output_text.delta", r#""delta":" done""#),
        ]
        .concat();
        let (events, _, _) = replay_frames(&raw);
        let text = text_of(&events);
        assert!(text.contains("visible answer"), "{events:?}");
        assert!(!text.contains("SUMMARY-LEAK-CANARY"), "{text}");
        assert!(
            summary_frames_checked(&raw, &text) >= 1,
            "the leak loop ran"
        );
    }

    type Replayed = (Vec<AssistantEvent>, bool, Option<String>);

    fn replay_frames(raw: &str) -> Replayed {
        let (mut events, mut tools, mut completed, mut stream_error) =
            (Vec::new(), Vec::new(), false, None);
        let mut buffer = raw.as_bytes().to_vec();
        while let Some((pos, sep_len)) = next_sse_boundary(&buffer) {
            let frame: Vec<u8> = buffer.drain(..pos + sep_len).collect();
            parse_sse_frame(
                &String::from_utf8_lossy(&frame),
                &mut events,
                &mut tools,
                &mut completed,
                &mut stream_error,
            );
        }
        (events, completed, stream_error.map(|e| format!("{e:?}")))
    }

    fn text_of(events: &[AssistantEvent]) -> String {
        events
            .iter()
            .filter_map(|event| match event {
                AssistantEvent::TextDelta(delta) => Some(delta.as_str()),
                _ => None,
            })
            .collect()
    }

    /// Asserts no reasoning-summary frame's text is in `text`; returns how many it checked.
    fn summary_frames_checked(raw: &str, text: &str) -> usize {
        let mut checked = 0;
        for frame in raw.split("\n\n") {
            if !frame.contains("response.reasoning_summary") {
                continue;
            }
            let Some(data) = frame.lines().find_map(|l| l.strip_prefix("data:")) else {
                continue;
            };
            checked += 1;
            let value: Value = serde_json::from_str(data.trim_start()).expect("fixture JSON");
            for key in ["delta", "text"] {
                if let Some(summary) = value[key].as_str().filter(|s| s.len() > 1) {
                    assert!(!text.contains(summary), "summary text leaked: {summary}");
                }
            }
        }
        checked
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

    /// Run one `stream` against `addr` with a 300 ms attempt deadline, bounded at 2 s.
    fn stalled_stream(addr: std::net::SocketAddr, grok: bool) -> (ApiError, Duration) {
        let (tx, rx) = mpsc::channel();
        std::thread::spawn(move || {
            let runtime = tokio::runtime::Runtime::new().expect("runtime");
            let mut client = ResponsesApiClient::new(Credential::new("token"), "acct".to_string())
                .with_base_url(format!("http://{addr}"));
            if grok {
                client = client.with_flavor(ResponsesFlavor::Grok {
                    version: "1.2.3".into(),
                });
            }
            client.http = chela_rpc::tls::client_builder()
                .connect_timeout(CONNECT_TIMEOUT)
                .read_timeout(READ_TIMEOUT)
                .no_proxy()
                .build()
                .expect("http");
            client.attempt_deadline = Some(Instant::now() + Duration::from_millis(300));
            let request = ResponsesApiRequest {
                model: if grok { "grok-sub/grok-4.7" } else { "gpt-5.5" }.to_string(),
                input: vec![],
                tools: vec![],
                prompt_cache_key: "k".to_string(),
            };
            let started = Instant::now();
            let result = runtime.block_on(client.stream(&request));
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
        let (error, elapsed) = stalled_stream(
            stall_after_headers(
                "HTTP/1.1 500 Internal Server Error\r\n\
                 content-type: text/plain\r\ncontent-length: 64\r\n\r\n",
            ),
            false,
        );
        assert_eq!(
            error.to_string(),
            "codex returned 500 Internal Server Error: \
             <500 Internal Server Error error body not read before the attempt deadline>"
        );
        assert!(!error.is_retryable(), "{error:?}");
        assert!(
            elapsed < READ_TIMEOUT && elapsed < Duration::from_secs(2),
            "{elapsed:?}"
        );
    }

    #[test]
    fn stalled_grok_401_error_body_keeps_token_expired() {
        let (error, _) = stalled_stream(
            stall_after_headers(
                "HTTP/1.1 401 Unauthorized\r\ncontent-type: application/json\r\n\
                 content-length: 64\r\n\r\n",
            ),
            true,
        );
        let ApiError::Api {
            status, rate_limit, ..
        } = &error
        else {
            panic!("{error:?}")
        };
        assert_eq!(
            (status.as_u16(), rate_limit.code.as_deref()),
            (401, Some("token_expired"))
        );
        assert!(error.is_auth_failure());
    }
}
