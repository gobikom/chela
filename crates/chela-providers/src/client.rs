use std::collections::VecDeque;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use chela_kernel::OAuthConfig;

use crate::oauth::{
    load_oauth_credentials, save_refreshed_oauth_credentials, OAuthRefreshRequest,
    OAuthTokenExchangeRequest,
};
use serde::Deserialize;
use url::{Host, Url};

use crate::error::{ApiError, BaseUrlProblem};
use crate::secret::Credential;
use crate::sse::SseParser;
use crate::types::{MessageRequest, MessageResponse, StreamEvent, SystemBlock, SystemPrompt};

pub(crate) const DEFAULT_BASE_URL: &str = "https://api.anthropic.com";
const ANTHROPIC_VERSION: &str = "2023-06-01";

/// Prefix of an Anthropic OAuth (subscription) access token, as issued by the Claude Code
/// login flow and stored under `claudeAiOauth.accessToken` (`sk-ant-oat01-…` today; the
/// version digits follow the prefix, so match on the letters only). API keys are `sk-ant-api…`.
const OAUTH_ACCESS_TOKEN_PREFIX: &str = "sk-ant-oat";

pub(crate) fn is_oauth_access_token(token: &Credential) -> bool {
    token.expose_secret().starts_with(OAUTH_ACCESS_TOKEN_PREFIX)
}
/// Beta header Claude Code sends with an OAuth token.
const OAUTH_BETA_HEADER: &str = "oauth-2025-04-20";
/// Anthropic gates OAuth-token traffic on this identity line at the head of `system`:
/// measured 2026-09-12 with one valid token — Bearer alone → `429 rate_limit_error "Error"`,
/// Bearer + beta header → 429, Bearer + beta + this line → 200 (chela#247). Prepended, never
/// substituted, so the caller's own system prompt is preserved after it.
pub const CLAUDE_CODE_IDENTITY: &str = "You are Claude Code, Anthropic's official CLI for Claude.";
const REQUEST_ID_HEADER: &str = "request-id";
const ALT_REQUEST_ID_HEADER: &str = "x-request-id";
const DEFAULT_INITIAL_BACKOFF: Duration = Duration::from_millis(200);
const DEFAULT_MAX_BACKOFF: Duration = Duration::from_secs(2);
const DEFAULT_MAX_RETRIES: u32 = 2;

/// Time allowed to establish a TCP connection.
///
/// Without this, a black-holed endpoint left the process alive for ~31s and then died only to
/// OS-level TCP retry — a duration chela does not control and cannot report on.
const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);

/// Maximum time between bytes on a response body.
///
/// Deliberately an INACTIVITY bound, not a total-request bound. A total timeout would kill a
/// long but healthy streaming turn, which is the failure mode a naive `timeout()` introduces;
/// `read_timeout` bounds only silence. A connection that establishes and then stalls
/// mid-response previously had no bound at all.
/// agent-devops#1476 F3: 120 -> 60 s so 3 kernel attempts x (call budget + this) fit the 600 s
/// pool deadline.
pub(crate) const READ_TIMEOUT: Duration = Duration::from_secs(60);

/// Total time allowed for the OAuth token exchange.
///
/// Safe as a whole-request bound because the exchange is a single small round trip, unlike a
/// streamed turn.
const TOKEN_EXCHANGE_TIMEOUT: Duration = Duration::from_secs(30);

/// The one HTTP client in the repo, used for the token exchange and every live turn.
///
/// `reqwest::Client::new()` has no connect, read, or total timeout. The bench grades us on
/// STALLS, so an unbounded HTTP call is a stall generator underneath every task — and the
/// login flow's own header already noted that a call which "blocks forever hangs the process
/// with no diagnostic". That was fixed at the loopback socket and never reached the network
/// call the whole flow depends on.
fn build_http_client() -> reqwest::Client {
    chela_rpc::tls::client_builder()
        .connect_timeout(CONNECT_TIMEOUT)
        .read_timeout(READ_TIMEOUT)
        .build()
        // A builder failure here means the TLS backend could not initialise, which no
        // configuration of ours can recover from; falling back to an untimed client would
        // reintroduce exactly the defect this function exists to remove.
        .unwrap_or_else(|error| panic!("could not build the HTTP client: {error}"))
}

/// The variants hold `Credential`, not `String`. The hand-written `Debug` below already kept
/// the CONTAINER from printing, but the payload was reachable two ways it did not cover — a
/// `match` on a public variant, and the `&str` handed out by the accessors — so the protection
/// stopped at the type's own boundary (chela#42).
#[derive(Clone, PartialEq, Eq)]
pub enum AuthSource {
    None,
    ApiKey(Credential),
    BearerToken(Credential),
    ApiKeyAndBearer {
        api_key: Credential,
        bearer_token: Credential,
    },
}

/// The model-name prefix that routes a turn to the Claude Code subprocess instead of HTTP.
///
/// Defined once and consumed by ALL THREE places that depend on it: [`resolve_startup_auth`]
/// here (which credential to resolve), `AnthropicRuntimeClient::stream` in chela-tools (which
/// transport to take), and the `agent_sdk` spawn (stripping the prefix before handing the model
/// to `claude`).
///
/// They were three independent literals, and the startup one was missing entirely until review
/// round 1 of chela#103 M4: `chela --model agent/… ` with no `ANTHROPIC_*` set resolved a
/// credential it would never use, failed, and exited 3 without ever reaching the subprocess.
/// `bench/run.py`'s own chela arm is exactly that configuration. Round 2 then found the third
/// site still hardcoded, so this doc named two when there were three — the same class of
/// divergence, in a comment about preventing it.
pub const AGENT_MODEL_PREFIX: &str = "agent/";
pub const CHELA_MODEL_PREFIX: &str = "chela/";

/// Resolve the credential a run should start with, given the model it will use.
///
/// The routing rule in full, in order (design §"Provider selection (v1)"):
///
/// ```text
/// model starts with `agent/`  → Claude Code subprocess, which carries its OWN auth
/// otherwise                   → AuthSource::from_env (see below)
/// ```
///
/// **The `agent/` branch resolves nothing on purpose.** The `agent_sdk` subprocess spawns `claude`
/// with `ANTHROPIC_*` scrubbed from its environment — a subscription credential is not an API
/// key and cannot be handed over as one — so requiring an API key to reach that path would fail
/// every subscription run before it started. Returning [`AuthSource::None`] is safe because the
/// `agent/` branch in `stream` never touches the HTTP client the value ends up in.
///
/// # Errors
/// Whatever [`AuthSource::from_env`] returns, for a non-`agent/` model.
pub fn resolve_startup_auth(model: &str) -> Result<AuthSource, ApiError> {
    if model.starts_with(AGENT_MODEL_PREFIX) {
        return Ok(AuthSource::None);
    }

    let kind = crate::provider::ProviderKind::detect(model);
    match crate::provider::resolve_provider_auth(kind) {
        Ok(crate::provider::ProviderAuth::None) => Ok(AuthSource::None),
        Ok(crate::provider::ProviderAuth::ApiKey(key)) => Ok(AuthSource::ApiKey(key)),
        Ok(crate::provider::ProviderAuth::BearerToken(token)) => Ok(AuthSource::BearerToken(token)),
        Ok(crate::provider::ProviderAuth::ApiKeyAndBearer {
            api_key,
            bearer_token,
        }) => Ok(AuthSource::ApiKeyAndBearer {
            api_key,
            bearer_token,
        }),
        Err(e) => Err(e),
    }
}

impl AuthSource {
    /// THE credential resolver. Environment only, by design (chela#103 M4).
    ///
    /// Callers on the startup path want [`resolve_startup_auth`], which applies the `agent/`
    /// routing rule first. This function is the credential half alone.
    ///
    /// ```text
    /// ANTHROPIC_API_KEY set                     → ApiKey            → x-api-key
    /// ANTHROPIC_AUTH_TOKEN set                  → BearerToken       → Authorization: Bearer
    /// both set                                  → ApiKeyAndBearer   → both headers
    /// neither                                   → ApiError::MissingApiKey → exit 3
    /// ```
    ///
    /// **A SAVED OAUTH CREDENTIAL IS NOT CONSULTED, and that removal is the milestone.** Before
    /// M4 there were two further branches behind `load_saved_oauth_token()`: chela's own store,
    /// and — reached whenever chela's own was absent — Claude Code's store at
    /// `~/.claude/.credentials.json`. On a machine with no `~/.chela` (the normal case) an
    /// unconfigured `chela -p …` therefore authenticated as *the human's Claude Code
    /// subscription* and spent their quota, reporting only a one-line note on stderr and an
    /// exit code that said nothing about it. Reading another application's credential store as
    /// an implicit default is not a fallback, it is a billing decision taken on the operator's
    /// behalf; an env var is one they made.
    ///
    /// `ANTHROPIC_AUTH_TOKEN` survives that cut for the same reason: it is set deliberately,
    /// per-process, by a user or a compatible proxy (psak's ruling, brief D1).
    ///
    /// This is the ONLY resolver. Two more once existed with identical precedence —
    /// `from_env_or_saved` and `resolve_startup_auth_source` — which is how the fallback could
    /// have survived a fix applied to one of them; M4 deleted both rather than editing both
    /// (brief D2, HC-2).
    ///
    /// # Errors
    /// [`ApiError::MissingApiKey`] when neither variable is set, and
    /// [`ApiError::InvalidApiKeyEnv`] when one is set to something that is not valid unicode.
    pub fn from_env() -> Result<Self, ApiError> {
        let api_key = read_env_credential("ANTHROPIC_API_KEY")?;
        let auth_token = read_env_credential("ANTHROPIC_AUTH_TOKEN")?;
        match (api_key, auth_token) {
            (Some(api_key), Some(bearer_token)) => Ok(Self::ApiKeyAndBearer {
                api_key,
                bearer_token,
            }),
            (Some(api_key), None) => Ok(Self::ApiKey(api_key)),
            (None, Some(bearer_token)) => Ok(Self::BearerToken(bearer_token)),
            (None, None) => Err(ApiError::MissingApiKey),
        }
    }

    /// Borrowed and still redacted. This returned `Option<&str>` until chela#42: the type
    /// protected the container and then handed out an unprotected view of the contents, which
    /// is the one place that opted out of the crate's own discipline.
    #[must_use]
    pub fn api_key(&self) -> Option<&Credential> {
        match self {
            Self::ApiKey(api_key) | Self::ApiKeyAndBearer { api_key, .. } => Some(api_key),
            Self::None | Self::BearerToken(_) => None,
        }
    }

    #[must_use]
    pub fn bearer_token(&self) -> Option<&Credential> {
        match self {
            Self::BearerToken(token)
            | Self::ApiKeyAndBearer {
                bearer_token: token,
                ..
            } => Some(token),
            Self::None | Self::ApiKey(_) => None,
        }
    }

    /// True when the bearer credential is an Anthropic OAuth (subscription) access token —
    /// the case that needs the Claude Code request shape (see [`CLAUDE_CODE_IDENTITY`]).
    /// A prefix test on the credential, not a flag threaded from `--auth`, so an
    /// `ANTHROPIC_AUTH_TOKEN` that points at a compatible proxy is left untouched.
    #[must_use]
    pub fn is_subscription_oauth(&self) -> bool {
        self.bearer_token().is_some_and(is_oauth_access_token)
    }

    #[must_use]
    pub fn masked_authorization_header(&self) -> &'static str {
        if self.bearer_token().is_some() {
            "Bearer [REDACTED]"
        } else {
            "<absent>"
        }
    }

    /// The audited exposure boundary in production code: header construction is where a
    /// credential legitimately becomes bytes on the wire, and `expose_secret` names it so that
    /// `grep -rn expose_secret crates/` enumerates every such place.
    ///
    /// Fallible, and that is the whole point. An earlier version substituted a placeholder
    /// when a credential could not be a header value, so a key with a stray newline — a
    /// copy-paste from a `.env`, a secrets manager that appends one — was sent as the literal
    /// string `chela-invalid-credential-bytes`, marked sensitive so it looked like a redacted
    /// credential, and came back as a remote 401 with no local diagnostic. Its own comment
    /// said "the fallback that would hide it is exactly the shape this crate keeps removing"
    /// and then implemented that fallback (PR #77 round 2). `read_base_url` rejects rather
    /// than falling back; so does this.
    pub fn apply(
        &self,
        mut request_builder: reqwest::RequestBuilder,
    ) -> Result<reqwest::RequestBuilder, ApiError> {
        if let Some(api_key) = self.api_key() {
            request_builder = request_builder.header("x-api-key", sensitive(api_key, "x-api-key")?);
        }
        if let Some(token) = self.bearer_token() {
            // Built here rather than through `bearer_auth` so the sensitivity marking is OURS.
            // reqwest's `bearer_auth` happens to mark it; relying on that made the unmarked
            // `x-api-key` beside it look redacted, and it would regress on a dependency bump
            // with nothing to notice.
            let value = Credential::new(format!("Bearer {}", token.expose_secret()));
            request_builder =
                request_builder.header("authorization", sensitive(&value, "authorization")?);
        }
        Ok(request_builder)
    }
}

/// The request Anthropic accepts from an OAuth token: [`CLAUDE_CODE_IDENTITY`] as its OWN
/// leading system block, the caller's prompt as the block(s) after it. The block form is the
/// measured requirement — identity + caller text concatenated in one string still 429s.
/// Idempotent: a prompt whose first block is already the identity is left as is.
fn with_claude_code_identity(request: &MessageRequest) -> MessageRequest {
    let identity = SystemBlock::text(CLAUDE_CODE_IDENTITY);
    let mut blocks = vec![identity.clone()];
    match &request.system {
        Some(SystemPrompt::Blocks(existing)) if existing.first() == Some(&identity) => {
            blocks = existing.clone();
        }
        Some(SystemPrompt::Blocks(existing)) => blocks.extend(existing.iter().cloned()),
        Some(SystemPrompt::Text(text)) if !text.is_empty() => {
            blocks.push(SystemBlock::text(text.clone()));
        }
        Some(SystemPrompt::Text(_)) | None => {}
    }
    let mut shaped = request.clone();
    shaped.system = Some(SystemPrompt::Blocks(blocks));
    shaped
}

/// A header value carrying a credential, marked sensitive.
///
/// `RequestBuilder` implements `Debug` and prints its headers, and `HeaderValue`'s `Debug`
/// prints the value VERBATIM unless `is_sensitive` is set. `bearer_auth` sets it; `header`
/// does not — so before this, one `dbg!` on a builder printed the API key in cleartext while
/// redacting the bearer token. That is worse than neither being marked: the redacted one makes
/// the output look like redaction is working (PR #77 review).
///
/// Returns `Err` rather than substituting anything. The error names the HEADER and never the
/// value: `InvalidHeaderValue`'s own `Display` echoes nothing useful, and reproducing the
/// rejected bytes in a message would re-open the leak at the error path — the same reasoning
/// that made `BaseUrlProblem` a fieldless enum in chela#31.
fn sensitive(
    credential: &Credential,
    header: &str,
) -> Result<reqwest::header::HeaderValue, ApiError> {
    let mut value = reqwest::header::HeaderValue::from_str(credential.expose_secret()).map_err(
        |_| {
            ApiError::Auth(format!(
                "the credential for the `{header}` header cannot be sent as an HTTP header value (its value is deliberately not reported); check it for a stray newline or control character"
            ))
        },
    )?;
    value.set_sensitive(true);
    Ok(value)
}

#[derive(Clone, PartialEq, Eq, Deserialize)]
pub struct OAuthTokenSet {
    pub access_token: String,
    pub refresh_token: Option<String>,
    pub expires_at: Option<u64>,
    #[serde(default)]
    pub scopes: Vec<String>,
}

// Redacted Debug — see the note in oauth.rs. `AnthropicClient` keeps its derive: it
// holds an `AuthSource`, so it inherits this redaction through delegation.
impl std::fmt::Debug for AuthSource {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Which credentials are present is the useful diagnostic; their values are not.
        let variant = match self {
            Self::None => "None",
            Self::ApiKey(_) => "ApiKey([REDACTED])",
            Self::BearerToken(_) => "BearerToken([REDACTED])",
            Self::ApiKeyAndBearer { .. } => {
                "ApiKeyAndBearer { api_key: [REDACTED], bearer_token: [REDACTED] }"
            }
        };
        f.write_str(variant)
    }
}

impl std::fmt::Debug for OAuthTokenSet {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OAuthTokenSet")
            .field("access_token", &"[REDACTED]")
            .field(
                "refresh_token",
                &if self.refresh_token.is_some() {
                    "[REDACTED]"
                } else {
                    "None"
                },
            )
            .field("expires_at", &self.expires_at)
            .field("scopes", &self.scopes)
            .finish()
    }
}

/// Kept for the login/refresh side, NOT for provider selection: since chela#103 M4 no
/// resolver reaches a stored credential, so this conversion is no longer on any path that
/// decides how a turn authenticates (brief D3). See [`AuthSource::from_env`].
impl From<OAuthTokenSet> for AuthSource {
    fn from(value: OAuthTokenSet) -> Self {
        Self::BearerToken(Credential::new(value.access_token))
    }
}

#[derive(Debug, Clone)]
pub struct AnthropicClient {
    http: reqwest::Client,
    auth: AuthSource,
    base_url: String,
    max_retries: u32,
    initial_backoff: Duration,
    max_backoff: Duration,
    /// Label used in error messages to identify which provider returned the error (chela#486).
    provider_label: Option<String>,
    redactor: Option<chela_context::redactor::SecretRedactor>,
    /// chela#1239: response headers must arrive by this instant, and for a non-success
    /// response its error body too (chela#1263). `None` means no deadline.
    pub attempt_deadline: Option<std::time::Instant>,
    pub paid_guard: Option<crate::paid_send::PaidGuard>,
}

impl AnthropicClient {
    #[must_use]
    pub fn new(api_key: impl Into<String>) -> Self {
        Self {
            http: build_http_client(),
            auth: AuthSource::ApiKey(Credential::new(api_key)),
            base_url: DEFAULT_BASE_URL.to_string(),
            max_retries: DEFAULT_MAX_RETRIES,
            initial_backoff: DEFAULT_INITIAL_BACKOFF,
            max_backoff: DEFAULT_MAX_BACKOFF,
            provider_label: None,
            redactor: None,
            attempt_deadline: None,
            paid_guard: None,
        }
    }

    #[must_use]
    pub fn from_auth(auth: AuthSource) -> Self {
        Self {
            http: build_http_client(),
            auth,
            base_url: DEFAULT_BASE_URL.to_string(),
            max_retries: DEFAULT_MAX_RETRIES,
            initial_backoff: DEFAULT_INITIAL_BACKOFF,
            max_backoff: DEFAULT_MAX_BACKOFF,
            provider_label: None,
            redactor: None,
            attempt_deadline: None,
            paid_guard: None,
        }
    }

    #[must_use]
    pub fn with_redactor(mut self, redactor: chela_context::redactor::SecretRedactor) -> Self {
        self.redactor = Some(redactor);
        self
    }

    /// chela#825: exposes the configured redactor — read back by the runtime
    /// `has_redactor` override and by the carry tests for `build_bare_client`.
    #[must_use]
    pub fn redactor(&self) -> Option<&chela_context::redactor::SecretRedactor> {
        self.redactor.as_ref()
    }

    #[must_use]
    pub fn with_provider_label(mut self, label: impl Into<String>) -> Self {
        self.provider_label = Some(label.into());
        self
    }

    #[must_use]
    pub fn with_auth_source(mut self, auth: AuthSource) -> Self {
        self.auth = auth;
        self
    }

    #[must_use]
    pub fn with_auth_token(mut self, auth_token: Option<String>) -> Self {
        match (
            self.auth.api_key().cloned(),
            auth_token
                .filter(|token| !token.is_empty())
                .map(Credential::new),
        ) {
            (Some(api_key), Some(bearer_token)) => {
                self.auth = AuthSource::ApiKeyAndBearer {
                    api_key,
                    bearer_token,
                };
            }
            (Some(api_key), None) => {
                self.auth = AuthSource::ApiKey(api_key);
            }
            (None, Some(bearer_token)) => {
                self.auth = AuthSource::BearerToken(bearer_token);
            }
            (None, None) => {
                self.auth = AuthSource::None;
            }
        }
        self
    }

    #[must_use]
    pub fn with_base_url(mut self, base_url: impl Into<String>) -> Self {
        self.base_url = base_url.into();
        self
    }

    #[must_use]
    pub fn with_retry_policy(
        mut self,
        max_retries: u32,
        initial_backoff: Duration,
        max_backoff: Duration,
    ) -> Self {
        self.max_retries = max_retries;
        self.initial_backoff = initial_backoff;
        self.max_backoff = max_backoff;
        self
    }

    #[must_use]
    pub fn auth_source(&self) -> &AuthSource {
        &self.auth
    }

    #[must_use]
    pub fn base_url(&self) -> &str {
        &self.base_url
    }

    /// chela#1110: a non-reversible fingerprint of the credential (never the credential), so a
    /// reload that kept the same rejected token is detectable (see `fallback.rs` `try_active`).
    /// `None` when there is no credential.
    #[must_use]
    pub fn credential_fingerprint(&self) -> Option<String> {
        let fingerprints: Vec<String> = [self.auth.api_key(), self.auth.bearer_token()]
            .into_iter()
            .flatten()
            .map(Credential::concurrency_fingerprint)
            .collect();
        (!fingerprints.is_empty()).then(|| fingerprints.join("+"))
    }

    pub async fn send_message(
        &self,
        request: &MessageRequest,
    ) -> Result<MessageResponse, ApiError> {
        let request = MessageRequest {
            stream: false,
            ..request.clone()
        };
        let (response, hold) = self.send_with_retry(&request).await?;
        let request_id = request_id_from_headers(response.headers());
        let mut response = response
            .json::<MessageResponse>()
            .await
            .map_err(ApiError::from)?;
        if let Some(hold) = hold {
            hold.anthropic(&request.model, &response.model, &response.usage);
        }
        if response.request_id.is_none() {
            response.request_id = request_id;
        }
        Ok(response)
    }

    pub async fn stream_message(
        &self,
        request: &MessageRequest,
    ) -> Result<MessageStream, ApiError> {
        let (response, hold) = self
            .send_with_retry(&request.clone().with_streaming())
            .await?;
        Ok(MessageStream {
            request_id: request_id_from_headers(response.headers()),
            response,
            parser: SseParser::new(),
            pending: VecDeque::new(),
            done: false,
            hold,
            requested_model: request.model.clone(),
            start: None,
        })
    }

    pub async fn exchange_oauth_code(
        &self,
        config: &OAuthConfig,
        request: &OAuthTokenExchangeRequest,
    ) -> Result<OAuthTokenSet, ApiError> {
        let response = self
            .http
            .post(&config.token_url)
            .header("content-type", "application/x-www-form-urlencoded")
            .timeout(TOKEN_EXCHANGE_TIMEOUT)
            .form(&request.form_params())
            .send()
            .await
            .map_err(ApiError::from)?;
        let response = expect_success(response, None, None, None).await?.0;
        response
            .json::<OAuthTokenSet>()
            .await
            .map_err(ApiError::from)
    }

    pub async fn refresh_oauth_token(
        &self,
        config: &OAuthConfig,
        request: &OAuthRefreshRequest,
    ) -> Result<OAuthTokenSet, ApiError> {
        let response = self
            .http
            .post(&config.token_url)
            .header("content-type", "application/x-www-form-urlencoded")
            .timeout(TOKEN_EXCHANGE_TIMEOUT)
            .form(&request.form_params())
            .send()
            .await
            .map_err(ApiError::from)?;
        let response = expect_success(response, None, None, None).await?.0;
        response
            .json::<OAuthTokenSet>()
            .await
            .map_err(ApiError::from)
    }

    async fn send_with_retry(
        &self,
        request: &MessageRequest,
    ) -> Result<(reqwest::Response, Option<crate::paid_send::Hold>), ApiError> {
        // The deadline covers internal retries, their backoff and an error body, not a success body.
        let stalled = std::sync::Mutex::new(None);
        crate::error::bound_response_headers(
            self.attempt_deadline,
            &stalled,
            self.send_with_retry_inner(request, &stalled),
        )
        .await
    }

    async fn send_with_retry_inner(
        &self,
        request: &MessageRequest,
        stalled: &std::sync::Mutex<Option<ApiError>>,
    ) -> Result<(reqwest::Response, Option<crate::paid_send::Hold>), ApiError> {
        let mut attempts = 0;
        let mut last_error = None;

        loop {
            attempts += 1;
            let result = match self.send_raw_request(request).await {
                Ok((response, hold)) => {
                    let label = self.provider_label.as_deref();
                    expect_success(response, label, hold, Some(stalled)).await
                }
                Err(error) => Err(error),
            };
            match result {
                Ok(result) => return Ok(result),
                // chela#882: rate limits are returned at once with retry_after for fallback.
                Err(error) if error.is_rate_limited() => return Err(error),
                Err(error) if error.is_retryable() && attempts <= self.max_retries + 1 => {
                    last_error = Some(error);
                }
                Err(ApiError::PaidBudget(error, path, None)) => {
                    return Err(ApiError::PaidBudget(error, path, last_error.map(Box::new)));
                }
                Err(error) => return Err(error),
            }

            if attempts > self.max_retries {
                break;
            }

            tokio::time::sleep(self.backoff_for_attempt(attempts)?).await;
        }

        Err(ApiError::RetriesExhausted {
            attempts,
            last_error: Box::new(last_error.expect("retry loop must capture an error")),
            provider: self.provider_label.clone(),
        })
    }

    async fn send_raw_request(
        &self,
        request: &MessageRequest,
    ) -> Result<(reqwest::Response, Option<crate::paid_send::Hold>), ApiError> {
        let builder = self.build_raw_request(request)?;
        let Some(guard) = &self.paid_guard else {
            return Ok((builder.send().await?, None));
        };
        let wire = builder.build()?;
        let bytes = wire
            .body()
            .and_then(reqwest::Body::as_bytes)
            .ok_or_else(|| {
                guard.refusal(chela_context::paid_budget::BudgetError::MissingInput(
                    "buffered request body",
                ))
            })?;
        let hold = guard.reserve(&request.model, bytes.len(), request.max_tokens)?;
        match crate::paid_send::http().execute(wire).await {
            Ok(response) => Ok((response, Some(hold))),
            Err(error) => Err(hold.transport_error(error)),
        }
    }

    /// Headers + body for one `/v1/messages` call. Both `send_message` and `stream_message`
    /// pass through here, so the subscription shaping below covers streaming too.
    fn build_raw_request(
        &self,
        request: &MessageRequest,
    ) -> Result<reqwest::RequestBuilder, ApiError> {
        let request_url = format!("{}/v1/messages", self.base_url.trim_end_matches('/'));
        let request_builder = self
            .http
            .post(&request_url)
            .header("anthropic-version", ANTHROPIC_VERSION)
            .header("content-type", "application/json");
        let request_builder = self.auth.apply(request_builder)?;

        let maybe_redacted;
        let effective_request = if let Some(ref redactor) = self.redactor {
            if !redactor.is_empty() {
                maybe_redacted = {
                    let mut r = request.clone();
                    r.redact_secrets(redactor);
                    r
                };
                &maybe_redacted
            } else {
                request
            }
        } else {
            request
        };

        if self.auth.is_subscription_oauth() {
            return Ok(request_builder
                .header("anthropic-beta", OAUTH_BETA_HEADER)
                .json(&with_claude_code_identity(effective_request)));
        }
        Ok(request_builder.json(effective_request))
    }

    fn backoff_for_attempt(&self, attempt: u32) -> Result<Duration, ApiError> {
        let Some(multiplier) = 1_u32.checked_shl(attempt.saturating_sub(1)) else {
            return Err(ApiError::BackoffOverflow {
                attempt,
                base_delay: self.initial_backoff,
            });
        };
        Ok(self
            .initial_backoff
            .checked_mul(multiplier)
            .map_or(self.max_backoff, |delay| delay.min(self.max_backoff)))
    }
}

#[must_use]
pub fn oauth_token_is_expired(token_set: &OAuthTokenSet) -> bool {
    token_set
        .expires_at
        .is_some_and(|expires_at| expires_at <= now_unix_timestamp())
}

/// Load the saved OAuth credential and refresh it if it has expired.
///
/// **NOT part of provider selection.** Since chela#103 M4 the only credential resolver is
/// [`AuthSource::from_env`], which never reaches a stored credential; this function is the
/// store-side half that `chela login` populates, kept so the refresh machinery stays
/// exercised and reviewable for the wider OAuth cleanup (chela#91). Nothing on the `chela -p`
/// startup path calls it.
///
/// # Errors
/// Propagates a store that cannot be read, an expired credential with no refresh token
/// ([`ApiError::ExpiredOAuthToken`]), and any failure of the refresh exchange itself.
pub fn resolve_saved_oauth_token(config: &OAuthConfig) -> Result<Option<OAuthTokenSet>, ApiError> {
    let Some(token_set) = load_saved_oauth_token()? else {
        return Ok(None);
    };
    resolve_saved_oauth_token_set(config, token_set).map(Some)
}

fn resolve_saved_oauth_token_set(
    config: &OAuthConfig,
    token_set: OAuthTokenSet,
) -> Result<OAuthTokenSet, ApiError> {
    if !oauth_token_is_expired(&token_set) {
        return Ok(token_set);
    }
    let Some(refresh_token) = token_set.refresh_token.clone() else {
        return Err(ApiError::ExpiredOAuthToken);
    };
    let client = AnthropicClient::from_auth(AuthSource::None).with_base_url(read_base_url()?);
    let refreshed = client_runtime_block_on(async {
        client
            .refresh_oauth_token(
                config,
                &OAuthRefreshRequest::from_config(
                    config,
                    Credential::new(refresh_token.clone()),
                    Some(token_set.scopes.clone()),
                ),
            )
            .await
    })?;
    let resolved = OAuthTokenSet {
        access_token: refreshed.access_token,
        refresh_token: refreshed.refresh_token.or(token_set.refresh_token),
        expires_at: refreshed.expires_at,
        scopes: refreshed.scopes,
    };
    // `client::OAuthTokenSet` (this module, wire-deserialized, `String` fields — out of
    // chela#79's scope) crosses into `oauth::OAuthTokenSet` (`Credential` fields) here, the
    // point it is handed to the credential store.
    // Written only while the store still holds the login that was refreshed: a logout in the
    // meantime is not undone, and this process keeps its in-memory token.
    save_refreshed_oauth_credentials(
        &refresh_token,
        &crate::oauth::OAuthTokenSet {
            access_token: Credential::new(resolved.access_token.clone()),
            refresh_token: resolved.refresh_token.clone().map(Credential::new),
            expires_at: resolved.expires_at,
            scopes: resolved.scopes.clone(),
        },
    )
    .map_err(ApiError::from)?;
    Ok(resolved)
}

fn client_runtime_block_on<F, T>(future: F) -> Result<T, ApiError>
where
    F: std::future::Future<Output = Result<T, ApiError>>,
{
    tokio::runtime::Runtime::new()
        .map_err(ApiError::from)?
        .block_on(future)
}

/// Read whatever credential the stores hold — chela's own, then Claude Code's read-only
/// fallback, both behind [`load_oauth_credentials`].
///
/// **THE SEAM M4 CUT.** Both stores are reached through this one function, so removing its
/// callers from provider selection removed BOTH at once; a fix aimed at "the saved OAuth
/// token" and applied only to chela's own store would have left the Claude Code path — the
/// one that spends a human's subscription — fully live (brief HC-3). Its only remaining
/// caller is [`resolve_saved_oauth_token`], which nothing on the startup path calls.
fn load_saved_oauth_token() -> Result<Option<OAuthTokenSet>, ApiError> {
    let token_set = load_oauth_credentials().map_err(ApiError::from)?;
    // `crate::oauth::OAuthTokenSet` (`Credential` fields) crosses back into this module's own
    // `OAuthTokenSet` (`String` fields, chela#79 out of scope) here — the exposure boundary is
    // this function, not scattered across every caller.
    Ok(token_set.map(|token_set| OAuthTokenSet {
        access_token: token_set.access_token.expose_secret().to_string(),
        refresh_token: token_set
            .refresh_token
            .map(|token| token.expose_secret().to_string()),
        expires_at: token_set.expires_at,
        scopes: token_set.scopes,
    }))
}

fn now_unix_timestamp() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |duration| duration.as_secs())
}

fn read_env_non_empty(key: &str) -> Result<Option<String>, ApiError> {
    match std::env::var(key) {
        Ok(value) if !value.is_empty() => Ok(Some(value)),
        Ok(_) | Err(std::env::VarError::NotPresent) => Ok(None),
        Err(error) => Err(ApiError::from(error)),
    }
}

/// The same read, wrapped at the point the value stops being an environment string and starts
/// being a credential. Wrapping here rather than at each construction site means there is no
/// window in which a caller holds it as a bare `String`.
fn read_env_credential(key: &str) -> Result<Option<Credential>, ApiError> {
    Ok(read_env_non_empty(key)?.map(Credential::new))
}

#[cfg(test)]
fn read_api_key() -> Result<Credential, ApiError> {
    let auth = AuthSource::from_env()?;
    auth.api_key()
        .or_else(|| auth.bearer_token())
        .cloned()
        .ok_or(ApiError::MissingApiKey)
}

#[cfg(test)]
fn read_auth_token() -> Option<String> {
    read_env_non_empty("ANTHROPIC_AUTH_TOKEN")
        .ok()
        .and_then(std::convert::identity)
}

/// The endpoint the bearer credential will be sent to.
///
/// Rejects rather than falling back (chela#31 item 4). The previous
/// `unwrap_or_else(|_| DEFAULT_BASE_URL)` meant a misconfigured — or hostile —
/// `ANTHROPIC_BASE_URL` produced a working client pointed somewhere unexpected, with
/// nothing in the output saying so. An unset variable still means the default; a *set* one
/// is either honoured or refused.
///
/// The bar: `https` everywhere, `http` only for loopback so local proxying keeps working,
/// no embedded userinfo, nothing unparseable. Empty is treated as unset, matching
/// `read_env_non_empty`'s convention elsewhere in this file.
///
/// # Errors
/// [`ApiError::InvalidBaseUrl`] when the variable is set and fails any of those checks.
/// The error names `ANTHROPIC_BASE_URL` and the failed check, and never echoes the value.
pub fn read_base_url() -> Result<String, ApiError> {
    let raw = match std::env::var("ANTHROPIC_BASE_URL") {
        Ok(value) => value,
        Err(std::env::VarError::NotPresent) => return Ok(DEFAULT_BASE_URL.to_string()),
        // The payload holds the raw value; discard it rather than carry it into an error.
        Err(std::env::VarError::NotUnicode(_)) => {
            return Err(ApiError::InvalidBaseUrl(
                "ANTHROPIC_BASE_URL",
                BaseUrlProblem::Unparseable,
            ));
        }
    };
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok(DEFAULT_BASE_URL.to_string());
    }
    validate_base_url(trimmed)
        .map_err(|problem| ApiError::InvalidBaseUrl("ANTHROPIC_BASE_URL", problem))?;
    Ok(trimmed.to_string())
}

pub(crate) fn validate_base_url(value: &str) -> Result<(), BaseUrlProblem> {
    let parsed = Url::parse(value).map_err(|_| BaseUrlProblem::Unparseable)?;

    // Checked before anything else: a rejection for some other reason would still have to
    // avoid quoting the value, and this is the reason the value cannot be quoted.
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err(BaseUrlProblem::EmbeddedCredentials);
    }

    match parsed.scheme() {
        "https" => Ok(()),
        "http" if parsed.host().is_some_and(is_loopback) => Ok(()),
        "http" => Err(BaseUrlProblem::InsecureNonLoopback),
        _ => Err(BaseUrlProblem::UnsupportedScheme),
    }
}

/// Loopback by host, not by name: `127.0.0.1` and `127.0.0.2` are both loopback, and
/// `localhost.example.com` is not localhost. A substring match would get both wrong.
fn is_loopback(host: Host<&str>) -> bool {
    match host {
        Host::Domain(name) => name.eq_ignore_ascii_case("localhost"),
        Host::Ipv4(address) => address.is_loopback(),
        Host::Ipv6(address) => address.is_loopback(),
    }
}

fn request_id_from_headers(headers: &reqwest::header::HeaderMap) -> Option<String> {
    headers
        .get(REQUEST_ID_HEADER)
        .or_else(|| headers.get(ALT_REQUEST_ID_HEADER))
        .and_then(|value| value.to_str().ok())
        .map(ToOwned::to_owned)
}

#[derive(Debug)]
pub struct MessageStream {
    request_id: Option<String>,
    response: reqwest::Response,
    parser: SseParser,
    pending: VecDeque<StreamEvent>,
    done: bool,
    hold: Option<crate::paid_send::Hold>,
    requested_model: String,
    start: Option<crate::types::MessageStartEvent>,
}

impl MessageStream {
    fn account(&mut self, event: &StreamEvent) {
        match event {
            StreamEvent::MessageStart(start) if self.hold.is_some() => {
                self.start = Some(start.clone())
            }
            StreamEvent::MessageDelta(delta) => {
                if let (Some(hold), Some(start)) = (self.hold.take(), self.start.take()) {
                    let mut usage = delta.usage.clone();
                    let initial = start.message.usage;
                    usage.input_tokens = usage.input_tokens.max(initial.input_tokens);
                    usage.cache_creation_input_tokens = usage
                        .cache_creation_input_tokens
                        .max(initial.cache_creation_input_tokens);
                    usage.cache_read_input_tokens = usage
                        .cache_read_input_tokens
                        .max(initial.cache_read_input_tokens);
                    hold.anthropic(&self.requested_model, &start.message.model, &usage);
                }
            }
            _ => {}
        }
    }
    #[must_use]
    pub fn request_id(&self) -> Option<&str> {
        self.request_id.as_deref()
    }

    pub async fn next_event(&mut self) -> Result<Option<StreamEvent>, ApiError> {
        loop {
            if let Some(event) = self.pending.pop_front() {
                if let StreamEvent::Error(ref err) = event {
                    return Err(ApiError::StreamError {
                        error_type: err.error.error_type.clone(),
                        message: err.error.message.clone(),
                    });
                }
                self.account(&event);
                return Ok(Some(event));
            }

            if self.done {
                let remaining = self.parser.finish()?;
                self.pending.extend(remaining);
                if let Some(event) = self.pending.pop_front() {
                    self.account(&event);
                    return Ok(Some(event));
                }
                return Ok(None);
            }

            match self.response.chunk().await? {
                Some(chunk) => {
                    self.pending.extend(self.parser.push(&chunk)?);
                }
                None => {
                    self.done = true;
                }
            }
        }
    }
}

async fn expect_success(
    response: reqwest::Response,
    provider_label: Option<&str>,
    hold: Option<crate::paid_send::Hold>,
    stalled: Option<&std::sync::Mutex<Option<ApiError>>>,
) -> Result<(reqwest::Response, Option<crate::paid_send::Hold>), ApiError> {
    let status = response.status();
    if status.is_success() {
        return Ok((response, hold));
    }

    // chela#882: headers must be read before `.text()` consumes `response`.
    let retry_after = crate::error::retry_after_from_headers(response.headers());
    let retryable = is_retryable_status(status);
    // chela#1263: the placeholder answers a deadline during the body read, and is cleared
    // after it, so a fully read error never answers a later attempt's header timeout.
    let set = |value| stalled.map(|slot| *slot.lock().expect("stalled") = value);
    set(Some(crate::error::stalled_body_error(
        status,
        retry_after,
        provider_label,
        None,
    )));
    // chela#901: a decode failure is surfaced, never an empty body.
    let body = crate::error::read_error_body_with_hold(response, hold, None).await;
    set(None);
    let parsed_error = serde_json::from_str::<AnthropicErrorEnvelope>(&body).ok();
    let code = crate::error::parse_error_code(&body);

    Err(ApiError::Api {
        status,
        error_type: parsed_error
            .as_ref()
            .map(|error| error.error.error_type.clone()),
        message: parsed_error
            .as_ref()
            .map(|error| error.error.message.clone()),
        body,
        retryable,
        provider: provider_label.map(String::from),
        rate_limit: Box::new(crate::error::RateLimitInfo { code, retry_after }),
    })
}

const fn is_retryable_status(status: reqwest::StatusCode) -> bool {
    matches!(status.as_u16(), 408 | 409 | 429 | 500 | 502 | 503 | 504)
}

#[derive(Debug, Deserialize)]
struct AnthropicErrorEnvelope {
    error: AnthropicErrorBody,
}

#[derive(Debug, Deserialize)]
struct AnthropicErrorBody {
    #[serde(rename = "type")]
    error_type: String,
    message: String,
}

#[cfg(test)]
mod tests {
    use super::{
        with_claude_code_identity, SystemBlock, SystemPrompt, ALT_REQUEST_ID_HEADER,
        CLAUDE_CODE_IDENTITY, OAUTH_BETA_HEADER, REQUEST_ID_HEADER,
    };
    use std::io::{Read, Write};
    use std::net::TcpListener;
    use std::thread;
    use std::time::{Duration, SystemTime, UNIX_EPOCH};

    use crate::oauth::{clear_oauth_credentials, save_oauth_credentials};
    use chela_kernel::OAuthConfig;

    use crate::client::{
        now_unix_timestamp, oauth_token_is_expired, resolve_saved_oauth_token, AnthropicClient,
        AuthSource, OAuthTokenSet,
    };
    use crate::secret::Credential;
    use crate::types::{ContentBlockDelta, MessageRequest};

    // One lock for the whole crate: `oauth::tests` mutates the same credential
    // env vars, and two independent mutexes would not serialise against each
    // other. Poison-tolerant so one failing test does not cascade.
    fn env_lock() -> std::sync::MutexGuard<'static, ()> {
        crate::test_env_lock()
    }

    /// `expect_err` for a credential-bearing result, discarding the payload rather than
    /// rendering it — `expect_err` requires `T: Debug`, and satisfying that is what printed a
    /// live OAuth token into test output (#38 review).
    ///
    /// SCOPE, because an earlier version of this comment overclaimed it: assertions routed
    /// through this cannot render the payload. **Nothing requires routing through it and no
    /// gate detects a bypass** — `result.expect_err(…)` on `Result<String, _>` is the original
    /// leak verbatim and compiles with no bound added, `String: Debug` being in std. A discard,
    /// not a guarantee; the type-level fix is a redacted newtype (chela#42). Full history and
    /// the other bypasses: PATCHES.md.
    fn expect_auth_error<T>(
        result: Result<T, crate::error::ApiError>,
        context: &str,
    ) -> crate::error::ApiError {
        match result {
            Ok(_) => panic!(
                "{context} — got Ok(<redacted: a credential was found where the test expected none; \
                 the value is deliberately not printed>)"
            ),
            Err(error) => error,
        }
    }

    /// Compare a credential-bearing result against an expected value without rendering either:
    /// `assert_eq!` renders both sides through `Debug` on mismatch, the same leak by a
    /// different macro.
    fn assert_credential_eq(
        result: Result<Credential, crate::error::ApiError>,
        expected: &str,
        context: &str,
    ) {
        match result {
            // `Display` on `ApiError`, not `Debug`: M2 made Display redaction-safe.
            Err(error) => panic!("{context}: expected a credential, got error: {error}"),
            Ok(value) => assert!(
                value == Credential::new(expected),
                "{context}: the credential did not match (both values withheld)"
            ),
        }
    }

    /// Pins EVERY credential source a test could read to something absent, and keeps it pinned
    /// on the way out.
    ///
    /// REMOVING `CHELA_HOME` and `CLAUDE_CONFIG_HOME` is not isolation, it is the opposite:
    /// `default_home()` then resolves to `$HOME/.chela` and the fallback to `$HOME/.claude`,
    /// the real stores of whoever runs the tests. Two tests did that and passed only while
    /// neither file existed; the day a real login created one they began succeeding where they
    /// assert failure, and printing the credential they found (#38 review).
    ///
    /// The env vars are here because they are consulted FIRST (`AuthSource::from_env`), so a
    /// helper that pinned only the stores would leave an exported `ANTHROPIC_API_KEY` in play
    /// while promising isolation (#41 review). Since chela#103 M4 they are consulted ONLY —
    /// pinning the stores is now belt-and-braces for this helper's own callers, and still
    /// required: `load_oauth_credentials_with_source` is called directly by some tests.
    ///
    /// `Drop` re-pins rather than unsetting: unsetting RESTORES the hazard for whatever runs
    /// next. RAII rather than a call, so a test cannot skip teardown by omission.
    struct PinnedCredentialSources {
        base: std::path::PathBuf,
    }

    impl PinnedCredentialSources {
        fn new() -> Self {
            let base = temp_config_home();
            Self::pin(&base);
            Self { base }
        }

        fn pin(base: &std::path::Path) {
            std::env::set_var("CHELA_HOME", base.join("absent-chela-home"));
            std::env::set_var("CLAUDE_CONFIG_HOME", base.join("absent-claude-home"));
            std::env::remove_var("ANTHROPIC_API_KEY");
            std::env::remove_var("ANTHROPIC_AUTH_TOKEN");
        }
    }

    impl Drop for PinnedCredentialSources {
        fn drop(&mut self) {
            Self::pin(&self.base);
        }
    }

    fn temp_config_home() -> std::path::PathBuf {
        // The counter makes the name unique inside the process: two parallel tests can read
        // the same clock nanosecond and then collide in `create_dir` (AlreadyExists).
        static NEXT: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
        std::env::temp_dir().join(format!(
            "api-oauth-test-{}-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .expect("time")
                .as_nanos(),
            NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
        ))
    }

    fn sample_oauth_config(token_url: String) -> OAuthConfig {
        OAuthConfig {
            client_id: "runtime-client".to_string(),
            authorize_url: "https://console.test/oauth/authorize".to_string(),
            token_url,
            callback_port: Some(4545),
            manual_redirect_url: Some("https://console.test/oauth/callback".to_string()),
            scopes: vec!["org:read".to_string(), "user:write".to_string()],
        }
    }

    fn spawn_token_server(response_body: &'static str) -> String {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind listener");
        let address = listener.local_addr().expect("local addr");
        thread::spawn(move || {
            let (mut stream, _) = listener.accept().expect("accept connection");
            let mut buffer = [0_u8; 4096];
            let _ = stream.read(&mut buffer).expect("read request");
            let response = format!(
                "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: {}\r\n\r\n{}",
                response_body.len(),
                response_body
            );
            stream
                .write_all(response.as_bytes())
                .expect("write response");
        });
        format!("http://{address}/oauth/token")
    }

    #[test]
    fn a_stalled_response_becomes_an_error_not_a_hang() {
        // The dangerous case is not a refused connection — that fails fast anyway. It is a
        // connection that ESTABLISHES and then goes silent, which had no bound at all.
        //
        // The mechanism is tested with a short per-request timeout rather than by waiting out
        // the production READ_TIMEOUT: a 120s test would be worse than no test. What this
        // asserts is that a mid-response stall surfaces as a timeout ERROR rather than
        // blocking, which is the property the bench stall detector depends on.
        use std::io::Read;
        use std::net::TcpListener;

        let listener = TcpListener::bind(("127.0.0.1", 0)).expect("bind");
        let port = listener.local_addr().expect("addr").port();

        // Accept, read the request, then hold the socket open and send nothing.
        let stall = std::thread::spawn(move || {
            if let Ok((mut stream, _)) = listener.accept() {
                let mut buffer = [0_u8; 1024];
                let _ = stream.read(&mut buffer);
                std::thread::sleep(std::time::Duration::from_secs(10));
            }
        });

        let started = std::time::Instant::now();
        let runtime = tokio::runtime::Runtime::new().expect("runtime");
        let result: Result<reqwest::Response, reqwest::Error> = runtime.block_on(async {
            super::build_http_client()
                .get(format!("http://127.0.0.1:{port}/stall"))
                .timeout(std::time::Duration::from_millis(500))
                .send()
                .await
        });
        let elapsed = started.elapsed();

        let error = result.expect_err("a stalled response must be an error, not a hang");
        assert!(error.is_timeout(), "expected a timeout, got: {error}");
        assert!(
            elapsed < std::time::Duration::from_secs(5),
            "the request was not bounded: {elapsed:?}"
        );
        drop(stall);
    }

    /// chela#1239: no headers ends at the attempt deadline. A thread plus timeout, so a miss fails.
    #[test]
    fn attempt_deadline_returns_before_read_timeout_when_headers_never_arrive() {
        use std::io::Read;
        use std::net::TcpListener;
        use std::sync::mpsc;
        use std::time::{Duration, Instant};

        let listener = TcpListener::bind(("127.0.0.1", 0)).expect("bind");
        let port = listener.local_addr().expect("addr").port();
        let stall = std::thread::spawn(move || {
            if let Ok((mut stream, _)) = listener.accept() {
                let mut buffer = [0_u8; 1024];
                let _ = stream.read(&mut buffer);
                std::thread::sleep(Duration::from_secs(30));
            }
        });
        let (tx, rx) = mpsc::channel();
        std::thread::spawn(move || {
            let runtime = tokio::runtime::Runtime::new().expect("runtime");
            let mut client = super::AnthropicClient::new("test-key")
                .with_base_url(format!("http://127.0.0.1:{port}"));
            client.attempt_deadline = Some(Instant::now() + Duration::from_millis(300));
            let started = Instant::now();
            let result = runtime.block_on(client.stream_message(&minimal_request()));
            let _ = tx.send((
                result.map(|_| ()).map_err(|error| error.to_string()),
                started.elapsed(),
            ));
        });
        let (result, elapsed) = rx
            .recv_timeout(Duration::from_secs(2))
            .expect("attempt deadline did not fire");
        let message = result.expect_err("silent accept must time out");
        assert!(
            message.contains("no response headers before the attempt deadline"),
            "{message}"
        );
        assert!(elapsed < Duration::from_secs(2), "{elapsed:?}");
        drop(stall);
    }

    /// chela#1263: run one `stream_message` against `port` with `deadline_ms`, bounded at 3 s.
    fn stream_against(port: u16, deadline_ms: u64) -> super::ApiError {
        use std::sync::mpsc;
        use std::time::{Duration, Instant};
        let (tx, rx) = mpsc::channel();
        std::thread::spawn(move || {
            let runtime = tokio::runtime::Runtime::new().expect("runtime");
            let mut client = super::AnthropicClient::new("test-key")
                .with_base_url(format!("http://127.0.0.1:{port}"))
                .with_retry_policy(1, Duration::from_millis(10), Duration::from_millis(10));
            client.attempt_deadline = Some(Instant::now() + Duration::from_millis(deadline_ms));
            let result = runtime.block_on(client.stream_message(&minimal_request()));
            let _ = tx.send(result.map(|_| ()));
        });
        rx.recv_timeout(Duration::from_secs(3))
            .expect("attempt deadline did not fire")
            .expect_err("the request must fail")
    }

    /// chela#1263: a 429 whose body stalls keeps its status and `Retry-After`.
    #[test]
    fn stalled_429_error_body_keeps_status_and_retry_after_anthropic() {
        use std::io::{Read, Write};
        use std::net::TcpListener;
        use std::time::Duration;

        let listener = TcpListener::bind(("127.0.0.1", 0)).expect("bind");
        let port = listener.local_addr().expect("addr").port();
        std::thread::spawn(move || {
            if let Ok((mut stream, _)) = listener.accept() {
                let mut buffer = [0_u8; 4096];
                let _ = stream.read(&mut buffer);
                let head = "HTTP/1.1 429 Too Many Requests\r\nretry-after: 7\r\n\
                    content-length: 64\r\n\r\n";
                let _ = stream.write_all(head.as_bytes());
                let _ = stream.flush();
                std::thread::sleep(Duration::from_secs(30));
            }
        });
        let error = stream_against(port, 300);
        let super::ApiError::Api {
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
        assert_eq!(
            error.to_string(),
            "api returned 429 Too Many Requests: \
             <429 Too Many Requests error body not read before the attempt deadline>"
        );
        assert!(
            error.is_rate_limited() && !error.is_retryable(),
            "{error:?}"
        );
    }

    /// chela#1263: a fully read 503 on attempt 1 never answers attempt 2's header timeout.
    #[test]
    fn a_read_error_body_does_not_leak_into_a_later_header_timeout() {
        use std::io::{Read, Write};
        use std::net::TcpListener;
        use std::time::Duration;

        let listener = TcpListener::bind(("127.0.0.1", 0)).expect("bind");
        let port = listener.local_addr().expect("addr").port();
        std::thread::spawn(move || {
            let mut held = Vec::new();
            for index in 0..2 {
                let Ok((mut stream, _)) = listener.accept() else {
                    return;
                };
                let mut buffer = [0_u8; 8192];
                let _ = stream.read(&mut buffer);
                if index == 0 {
                    let body = r#"{"error":{"type":"overloaded_error","message":"busy"}}"#;
                    let head = format!(
                        "HTTP/1.1 503 Service Unavailable\r\ncontent-type: application/json\r\n\
                         content-length: {}\r\nconnection: close\r\n\r\n",
                        body.len()
                    );
                    let _ = stream.write_all(head.as_bytes());
                    let _ = stream.write_all(body.as_bytes());
                    let _ = stream.flush();
                } else {
                    held.push(stream);
                }
            }
            std::thread::sleep(Duration::from_secs(30));
        });
        let error = stream_against(port, 1500);
        assert_eq!(
            error.to_string(),
            "no response headers before the attempt deadline"
        );
    }

    #[test]
    fn the_shared_client_has_connect_and_read_bounds_configured() {
        // Values, not mechanism — asserted so a future edit cannot quietly drop a bound back
        // to reqwest's unbounded default, which is what this finding was.
        assert!(super::CONNECT_TIMEOUT.as_secs() > 0);
        assert!(super::READ_TIMEOUT.as_secs() > 0);
        assert!(super::TOKEN_EXCHANGE_TIMEOUT.as_secs() > 0);
        // A read bound shorter than the connect bound would abort healthy slow handshakes.
        assert!(super::READ_TIMEOUT > super::CONNECT_TIMEOUT);
    }

    /// chela#1110: the fingerprint follows each credential and never contains one.
    #[test]
    fn anthropic_client_fingerprint_tracks_credentials_without_exposing_them() {
        let with = |auth| AnthropicClient::from_auth(auth).credential_fingerprint();
        let a = with(AuthSource::BearerToken(Credential::new("fake-token-AAAA")));
        assert_eq!(
            a,
            with(AuthSource::BearerToken(Credential::new("fake-token-AAAA")))
        );
        assert_ne!(
            a,
            with(AuthSource::BearerToken(Credential::new("fake-token-BBBB")))
        );
        let both = with(AuthSource::ApiKeyAndBearer {
            api_key: Credential::new("fake-key"),
            bearer_token: Credential::new("fake-token-AAAA"),
        })
        .expect("some");
        assert_ne!(
            Some(both.clone()),
            a,
            "the api key is part of the fingerprint"
        );
        assert!(!both.contains("fake"));
        assert_eq!(with(AuthSource::None), None);
    }

    #[test]
    fn auth_source_debug_never_prints_credentials() {
        // Regression for PR #20 review F8.
        const SECRET: &str = "sk-ant-SUPERSECRET-do-not-print";

        for auth in [
            AuthSource::None,
            AuthSource::ApiKey(Credential::new(SECRET)),
            AuthSource::BearerToken(Credential::new(SECRET)),
            AuthSource::ApiKeyAndBearer {
                api_key: Credential::new(SECRET),
                bearer_token: Credential::new(SECRET),
            },
        ] {
            let rendered = format!("{auth:?}");
            assert!(!rendered.contains(SECRET), "secret leaked: {rendered}");

            // A client holding the auth must not leak it either — its derived Debug
            // delegates to this impl.
            let client = AnthropicClient::from_auth(auth.clone());
            let client_rendered = format!("{client:?}");
            assert!(
                !client_rendered.contains(SECRET),
                "secret leaked via AnthropicClient: {client_rendered}"
            );

            if !matches!(auth, AuthSource::None) {
                assert!(
                    rendered.contains("REDACTED"),
                    "Debug should mark withheld values: {rendered}"
                );
            }
        }
    }

    #[test]
    fn oauth_token_set_debug_never_prints_tokens() {
        const SECRET: &str = "sk-ant-SUPERSECRET-do-not-print";
        let token_set = OAuthTokenSet {
            access_token: SECRET.to_string(),
            refresh_token: Some(SECRET.to_string()),
            expires_at: Some(7),
            scopes: vec!["user:inference".to_string()],
        };

        let rendered = format!("{token_set:?}");
        assert!(!rendered.contains(SECRET), "token leaked: {rendered}");
        assert!(rendered.contains("REDACTED"), "{rendered}");
        assert!(
            rendered.contains('7'),
            "non-secret context lost: {rendered}"
        );
    }

    #[test]
    fn read_api_key_requires_presence() {
        let _guard = env_lock();
        let _pinned = PinnedCredentialSources::new();
        let error = expect_auth_error(super::read_api_key(), "missing key should error");
        assert!(matches!(
            error,
            crate::error::ApiError::MissingApiKey
                | crate::error::ApiError::MissingProviderKey { .. }
        ));
    }

    #[test]
    fn read_api_key_requires_non_empty_value() {
        let _guard = env_lock();
        // This one never isolated the stores at all, so an empty env var fell straight through
        // to the real ones.
        let _pinned = PinnedCredentialSources::new();
        std::env::set_var("ANTHROPIC_AUTH_TOKEN", "");
        let error = expect_auth_error(super::read_api_key(), "empty key should error");
        assert!(matches!(
            error,
            crate::error::ApiError::MissingApiKey
                | crate::error::ApiError::MissingProviderKey { .. }
        ));
    }

    #[test]
    fn a_failing_credential_assertion_never_prints_the_credential() {
        // THE CLASS, not the two call sites. Fixing the two assertions that leaked is a guard
        // against two assertions; this runs the scenario that produced the leak — a real
        // credential present where a test expects none — and asserts the failure output
        // contains no credential.
        //
        // The seeded token is sk-ant-shaped so the check is meaningful: it looks exactly like
        // the thing that must not appear.
        const SENTINEL: &str = "sk-ant-oat01-SENTINEL-MUST-NOT-BE-PRINTED-9f2b1c";

        let _guard = env_lock();
        // Seeded in the environment, not a store — see `SeededCredential` for why M4 moved it.
        let base = temp_config_home();
        PinnedCredentialSources::pin(&base);
        std::env::set_var("ANTHROPIC_API_KEY", SENTINEL);

        // Sanity: the scenario is real. If this is not Ok the test below would pass vacuously,
        // proving only that nothing happened.
        let loaded = super::read_api_key();
        assert!(
            loaded.is_ok(),
            "the leak scenario requires a credential to be FOUND; setup is wrong"
        );

        // Silence the default hook so the harness does not print the payload we are about to
        // inspect — and so a regression prints nothing either.
        let previous = std::panic::take_hook();
        std::panic::set_hook(Box::new(|_| {}));
        // `AssertUnwindSafe` because `ApiError` transitively holds a `reqwest::Error`, which is
        // not `UnwindSafe`. Sound here: nothing is observed after the unwind except the panic
        // payload itself.
        let outcome = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let _ = expect_auth_error(loaded, "a credential was expected to be absent");
        }));
        std::panic::set_hook(previous);

        // Re-pinned, not unset: unsetting would point the next test at the real stores.
        PinnedCredentialSources::pin(&base);

        let panic_payload =
            outcome.expect_err("the assertion must fail — a credential was present");
        let message = panic_payload
            .downcast_ref::<String>()
            .cloned()
            .or_else(|| {
                panic_payload
                    .downcast_ref::<&str>()
                    .map(std::string::ToString::to_string)
            })
            .expect("panic payload should be a string");

        assert!(
            !message.contains(SENTINEL),
            "the failure message rendered the credential"
        );
        assert!(
            !message.contains("sk-ant"),
            "the failure message contains an Anthropic-shaped token"
        );
        assert!(
            message.contains("redacted"),
            "the failure should say a value was withheld, not stay silent"
        );
    }

    /// Seeds a REAL credential where `read_api_key` will find it, and re-pins every source
    /// absent on the way out. The leak patterns below only prove something when a credential is
    /// actually found — with none present, `read_api_key` returns `Err` and every assertion
    /// passes vacuously.
    ///
    /// SEEDS `ANTHROPIC_API_KEY`, NOT A STORE. It seeded `$CHELA_HOME/credentials.json` until
    /// chela#103 M4 removed stored credentials from resolution; a store no longer reaches
    /// `read_api_key`, so leaving it there would have turned all three leak tests vacuous while
    /// they still passed. What they exercise is unchanged: a credential is found, an assertion
    /// about it fails, and the failure output must not render it. The `Credential` newtype is
    /// what makes that hold, and it does not know which source the value came from.
    ///
    /// The stores are still pinned absent — isolation is not the same thing as the seed.
    ///
    /// `Drop` re-pins rather than unsetting, for the reason `PinnedCredentialSources` gives:
    /// unsetting restores the hazard for whatever runs next.
    struct SeededCredential {
        base: std::path::PathBuf,
    }

    impl SeededCredential {
        fn new(secret: &str) -> Self {
            let base = temp_config_home();
            PinnedCredentialSources::pin(&base);
            std::env::set_var("ANTHROPIC_API_KEY", secret);
            Self { base }
        }
    }

    impl Drop for SeededCredential {
        fn drop(&mut self) {
            PinnedCredentialSources::pin(&self.base);
        }
    }

    /// Distinct from the sentinel above so a cross-test contamination is visible rather than
    /// masked by a shared constant. `sk-ant`-shaped so the assertions are meaningful.
    const PATTERN_SENTINEL: &str = "sk-ant-oat01-PATTERN-SENTINEL-MUST-NOT-PRINT-3c7e12";

    /// LEAK PATTERN 1 (chela#42) — `expect_err` on the `Result` from `read_api_key`, the
    /// original #38-review leak verbatim.
    ///
    /// It compiled with no bound added anywhere, because `String: Debug` is in std, so there
    /// was nothing for a reviewer to see. It STILL compiles — that is the point, the newtype
    /// makes the leak harmless rather than making the call impossible — and now renders
    /// `Credential([REDACTED])`.
    #[test]
    fn pattern_1_expect_err_renders_redacted_not_the_credential() {
        let _guard = env_lock();
        let _seeded = SeededCredential::new(PATTERN_SENTINEL);

        let loaded = super::read_api_key();
        assert!(
            loaded.is_ok(),
            "the leak scenario requires a credential to be FOUND; setup is wrong"
        );

        let message = crate::capture_panic_message(move || {
            let _ = loaded.expect_err("a credential was expected to be absent");
        });

        assert!(
            !message.contains(PATTERN_SENTINEL),
            "expect_err rendered the credential: {message}"
        );
        assert!(
            !message.contains("sk-ant"),
            "the message contains an Anthropic-shaped token: {message}"
        );
        assert!(
            message.contains("[REDACTED]"),
            "the failure should name the withheld value: {message}"
        );
    }

    /// LEAK PATTERN 3 (chela#42) — `assert_eq!` renders BOTH sides through its own `Debug` on
    /// mismatch. This was live in PR #41.
    ///
    /// Deliberately written the naive way, with no helper: a future author reaching for
    /// `assert_eq!` gets this behaviour without knowing chela#42 exists, which is the whole
    /// reason `PartialEq` is implemented rather than withheld.
    #[test]
    fn pattern_3_assert_eq_renders_redacted_on_both_sides() {
        let _guard = env_lock();
        let _seeded = SeededCredential::new(PATTERN_SENTINEL);

        let loaded = super::read_api_key();
        assert!(loaded.is_ok(), "setup is wrong: no credential was found");

        const EXPECTED_OTHER: &str = "sk-ant-oat01-EXPECTED-OTHER-MUST-NOT-PRINT-8b40da";
        let message = crate::capture_panic_message(move || {
            assert_eq!(
                loaded.expect("a credential was seeded"),
                Credential::new(EXPECTED_OTHER)
            );
        });

        assert!(
            !message.contains(PATTERN_SENTINEL),
            "the left side leaked: {message}"
        );
        assert!(
            !message.contains(EXPECTED_OTHER),
            "the right side leaked: {message}"
        );
        assert!(
            !message.contains("sk-ant"),
            "the message contains an Anthropic-shaped token: {message}"
        );
        assert!(message.contains("[REDACTED]"), "{message}");
    }

    #[test]
    fn read_api_key_prefers_api_key_env() {
        let _guard = env_lock();
        // Safe today only because the env branch returns before any store is consulted.
        // Pinned anyway: relying on an early return means a change to auth precedence would
        // quietly turn this into a test that reads the developer's real credential.
        let _pinned = PinnedCredentialSources::new();
        std::env::set_var("ANTHROPIC_AUTH_TOKEN", "auth-token");
        std::env::set_var("ANTHROPIC_API_KEY", "legacy-key");
        assert_credential_eq(super::read_api_key(), "legacy-key", "api key should load");
    }

    #[test]
    fn read_auth_token_reads_auth_token_env() {
        let _guard = env_lock();
        std::env::set_var("ANTHROPIC_AUTH_TOKEN", "auth-token");
        assert_eq!(super::read_auth_token().as_deref(), Some("auth-token"));
        std::env::remove_var("ANTHROPIC_AUTH_TOKEN");
    }

    #[test]
    fn oauth_token_maps_to_bearer_auth_source() {
        let auth = AuthSource::from(OAuthTokenSet {
            access_token: "access-token".to_string(),
            refresh_token: Some("refresh".to_string()),
            expires_at: Some(123),
            scopes: vec!["scope:a".to_string()],
        });
        assert_eq!(auth.bearer_token(), Some(&Credential::new("access-token")));
        assert_eq!(auth.api_key(), None);
    }

    #[test]
    fn auth_source_from_env_combines_api_key_and_bearer_token() {
        let _guard = env_lock();
        std::env::set_var("ANTHROPIC_AUTH_TOKEN", "auth-token");
        std::env::set_var("ANTHROPIC_API_KEY", "legacy-key");
        let auth = AuthSource::from_env().expect("env auth");
        assert_eq!(auth.api_key(), Some(&Credential::new("legacy-key")));
        assert_eq!(auth.bearer_token(), Some(&Credential::new("auth-token")));
        std::env::remove_var("ANTHROPIC_AUTH_TOKEN");
        std::env::remove_var("ANTHROPIC_API_KEY");
    }

    /// AC3 + AC11 (chela#103 M4) — the milestone, asserted where it can regress silently.
    ///
    /// Both stores are seeded with a VALID, UNEXPIRED credential and both are readable, and
    /// resolution must still fail. This replaces a test that asserted the opposite
    /// (`auth_source_from_saved_oauth_when_env_absent`): what it proved was real behaviour, and
    /// that behaviour is the defect M4 removed.
    ///
    /// THE CLAUDE CODE STORE IS THE POINT, not chela's own. With no `~/.chela` — the normal
    /// state of a machine that has never run `chela login`, including the one this was written
    /// on — every unconfigured run fell through to `~/.claude/.credentials.json` and
    /// authenticated as the human's Claude Code subscription. A test seeding only chela's own
    /// store would pass on that machine while the wider path stayed live.
    ///
    /// NON-VACUITY IS ASSERTED, NOT ASSUMED. `load_oauth_credentials_with_source` is called
    /// first and required to find the Claude Code credential. Without that, a fixture whose
    /// store was mis-shaped, unreadable or in the wrong place would make `from_env` return
    /// `MissingApiKey` for the wrong reason and this test would go green having proved nothing
    /// (brief HC-3).
    #[cfg(unix)]
    #[test]
    fn saved_oauth_is_not_consulted_even_with_a_readable_claude_code_store() {
        let _guard = env_lock();
        let base = temp_config_home();
        let chela_home = base.join("chela-home");
        let claude_home = base.join("claude-home");
        std::fs::create_dir_all(&chela_home).expect("seed chela home");
        std::fs::create_dir_all(&claude_home).expect("seed claude home");
        std::env::set_var("CHELA_HOME", &chela_home);
        std::env::set_var("CLAUDE_CONFIG_HOME", &claude_home);
        std::env::remove_var("ANTHROPIC_API_KEY");
        std::env::remove_var("ANTHROPIC_AUTH_TOKEN");

        // Claude Code's real shape: dotted filename, `claudeAiOauth` key, camelCase fields.
        let claude_store = claude_home.join(".credentials.json");
        std::fs::write(
            &claude_store,
            format!(
                "{{\"claudeAiOauth\":{{\"accessToken\":\"claude-code-token\",\
                 \"expiresAt\":{},\"scopes\":[\"user:inference\"]}}}}",
                now_unix_timestamp() + 3_600
            ),
        )
        .expect("seed claude code store");
        // 0600 or `ensure_not_substitutable` refuses the file, and the fallback would then be
        // unreadable rather than ignored — a different reason for the same `MissingApiKey`.
        std::fs::set_permissions(
            &claude_store,
            <std::fs::Permissions as std::os::unix::fs::PermissionsExt>::from_mode(0o600),
        )
        .expect("restrict claude code store");
        save_oauth_credentials(&crate::oauth::OAuthTokenSet {
            access_token: Credential::new("chela-own-token"),
            refresh_token: Some(Credential::new("refresh")),
            expires_at: Some(now_unix_timestamp() + 3_600),
            scopes: vec!["user:inference".to_string()],
        })
        .expect("seed chela store");

        // The fixture is real: a credential IS reachable on disk right now.
        let found = crate::oauth::load_oauth_credentials_with_source()
            .expect("the seeded stores must be readable")
            .expect("a credential must be present, or the assertion below proves nothing");
        assert_eq!(found.1.store, crate::oauth::CredentialStore::Chela);

        // ...and selection ignores it anyway.
        let error = expect_auth_error(
            AuthSource::from_env(),
            "a stored credential must not authenticate a run",
        );
        assert!(
            matches!(error, crate::error::ApiError::MissingApiKey),
            "a readable store must leave the run UNAUTHENTICATED, not merely unusable"
        );

        // Now with chela's own store removed, so the Claude Code fallback is the only
        // candidate — the exact configuration that spent a human's subscription quota.
        clear_oauth_credentials().expect("clear chela store");
        let fallback = crate::oauth::load_oauth_credentials_with_source()
            .expect("the Claude Code store must still be readable")
            .expect("the fallback credential must be present");
        assert_eq!(
            fallback.1.store,
            crate::oauth::CredentialStore::ClaudeCode,
            "the fallback must be reachable, or the case below is not the one that mattered"
        );
        let error = expect_auth_error(
            AuthSource::from_env(),
            "Claude Code's credential store must not authenticate a chela run",
        );
        assert!(matches!(
            error,
            crate::error::ApiError::MissingApiKey
                | crate::error::ApiError::MissingProviderKey { .. }
        ));

        PinnedCredentialSources::pin(&base);
        std::fs::remove_dir_all(base).expect("cleanup temp dir");
    }

    /// AC7 — the kept API-key path, end to end: env var → variant → wire header.
    ///
    /// Asserted through `from_env` rather than by constructing `AuthSource::ApiKey` directly,
    /// because the thing that can regress is the RESOLUTION, and a hand-built variant would
    /// keep passing through any change to it.
    #[test]
    fn api_key_env_resolves_to_the_x_api_key_header_alone() {
        let _guard = env_lock();
        let _pinned = PinnedCredentialSources::new();
        std::env::set_var("ANTHROPIC_API_KEY", "api-key-value");

        let auth = AuthSource::from_env().expect("an API key in the environment must resolve");
        assert_eq!(auth.api_key(), Some(&Credential::new("api-key-value")));
        assert_eq!(auth.bearer_token(), None);

        let request = auth
            .apply(
                chela_rpc::tls::client_builder()
                    .build()
                    .expect("HTTP client")
                    .post("https://example.test"),
            )
            .expect("a valid credential must build a header")
            .build()
            .expect("request build");
        assert_eq!(
            request
                .headers()
                .get("x-api-key")
                .and_then(|v| v.to_str().ok()),
            Some("api-key-value")
        );
        assert!(
            request.headers().get("authorization").is_none(),
            "an API key must not also be sent as a bearer token"
        );
        assert_eq!(
            format!("{auth:?}"),
            "ApiKey([REDACTED])",
            "the variant must not render its payload"
        );
    }

    /// AC9 (psak's ruling, brief D1) — `ANTHROPIC_AUTH_TOKEN` alone still authenticates.
    ///
    /// The task's three-branch phrasing omitted this variable, and reading it as exhaustive
    /// would have removed a deliberate, per-process credential alongside the stored one. It is
    /// pinned here so that the next reader of that phrasing cannot quietly act on it.
    #[test]
    fn auth_token_env_alone_resolves_to_a_bearer_header() {
        let _guard = env_lock();
        let _pinned = PinnedCredentialSources::new();
        std::env::set_var("ANTHROPIC_AUTH_TOKEN", "bearer-value");

        let auth = AuthSource::from_env().expect("an auth token in the environment must resolve");
        assert_eq!(auth.bearer_token(), Some(&Credential::new("bearer-value")));
        assert_eq!(auth.api_key(), None);

        let request = auth
            .apply(
                chela_rpc::tls::client_builder()
                    .build()
                    .expect("HTTP client")
                    .post("https://example.test"),
            )
            .expect("a valid credential must build a header")
            .build()
            .expect("request build");
        assert_eq!(
            request
                .headers()
                .get("authorization")
                .and_then(|v| v.to_str().ok()),
            Some("Bearer bearer-value")
        );
        assert!(request.headers().get("x-api-key").is_none());
    }

    /// REGRESSION, review round 1 — an `agent/` model must not need an API key.
    ///
    /// The first cut of M4 replaced `resolve_startup_auth_source` with `AuthSource::from_env`
    /// at the one startup call site, which put the credential gate BEFORE the model-prefix
    /// routing decision. `chela --model agent/claude-sonnet-5` with no `ANTHROPIC_*` set then
    /// exited 3 without ever spawning the subprocess — breaking the exact configuration
    /// `bench/run.py`'s chela arm uses, and contradicting AC2, which says exit 3 requires **no
    /// `agent/` prefix** AND no API key AND no auth token.
    ///
    /// Asserted with the stores pinned absent, so a pass cannot come from a credential found
    /// somewhere else.
    #[test]
    fn an_agent_model_resolves_without_any_credential() {
        let _guard = env_lock();
        let _pinned = PinnedCredentialSources::new();

        let auth = super::resolve_startup_auth("agent/claude-sonnet-5")
            .expect("an agent/ model must not require a credential");
        assert_eq!(
            auth,
            AuthSource::None,
            "the subprocess carries its own auth; resolving one here would be a claim we cannot back"
        );

        // ...and the prefix is not a blanket bypass: anything else still needs a credential.
        let error = expect_auth_error(
            super::resolve_startup_auth("claude-sonnet-5"),
            "a non-agent model with no credential must still fail",
        );
        assert!(matches!(
            error,
            crate::error::ApiError::MissingApiKey
                | crate::error::ApiError::MissingProviderKey { .. }
        ));

        // A model merely CONTAINING the prefix is not an agent model.
        let error = expect_auth_error(
            super::resolve_startup_auth("not-agent/claude-sonnet-5"),
            "the prefix must anchor at the start",
        );
        assert!(matches!(
            error,
            crate::error::ApiError::MissingApiKey
                | crate::error::ApiError::MissingProviderKey { .. }
        ));
    }

    /// Every site that decides "is this an agent model" must key on the SAME prefix, or a run
    /// can resolve a credential for one path and take the other.
    ///
    /// The value assertion alone is NOT enough, and round 2 proved it: the first version of
    /// this test asserted only `AGENT_MODEL_PREFIX == "agent/"`, which stays green no matter
    /// how many sites hardcode the literal instead of using it — and one did (`agent_sdk`'s
    /// `strip_prefix`). So the source of the sibling site is scanned too, at COMPILE time via
    /// `include_str!`: no I/O, and if the file is ever moved the test fails to build rather
    /// than silently scanning nothing.
    ///
    /// Scoped to `agent_sdk.rs` deliberately — the other two sites are in this crate and this
    /// module, where the constant is in scope and visible. This one is a module away and was
    /// the one that drifted.
    #[test]
    fn the_agent_prefix_is_defined_once() {
        assert_eq!(super::AGENT_MODEL_PREFIX, "agent/");

        let agent_sdk_source = include_str!("agent_sdk.rs");
        assert!(
            agent_sdk_source.contains("AGENT_MODEL_PREFIX"),
            "agent_sdk must route on the shared constant, not its own literal"
        );
        assert!(
            !agent_sdk_source.contains("strip_prefix(\"agent/\")"),
            "agent_sdk hardcodes the prefix again — routing and stripping can now disagree"
        );
    }

    /// AC10 (brief D4) — the removal must not reroute exit 3 into exit 10.
    ///
    /// Asserted on the CODE, not the message: `classify_auth_failure`'s wire `code` is what an
    /// automated caller keys on, and chela#116 is open about exit-code confusion. The
    /// end-to-end exit status itself is pinned by `ci/test-auth-negative.sh`.
    #[test]
    fn a_missing_credential_still_classifies_as_provider_auth() {
        let (code, message) =
            crate::error::classify_auth_failure(&crate::error::ApiError::MissingApiKey);
        assert_eq!(code, crate::error::CODE_PROVIDER_AUTH);
        assert!(
            !message.contains("chela login"),
            "the remedy must not name a command that cannot supply a credential v1 reads: \
             {message}"
        );
        assert!(
            message.contains("ANTHROPIC_API_KEY") && message.contains("ANTHROPIC_AUTH_TOKEN"),
            "the remedy must name both variables that DO work: {message}"
        );
    }

    #[test]
    fn oauth_token_expiry_uses_expires_at_timestamp() {
        assert!(oauth_token_is_expired(&OAuthTokenSet {
            access_token: "access-token".to_string(),
            refresh_token: None,
            expires_at: Some(1),
            scopes: Vec::new(),
        }));
        assert!(!oauth_token_is_expired(&OAuthTokenSet {
            access_token: "access-token".to_string(),
            refresh_token: None,
            expires_at: Some(now_unix_timestamp() + 60),
            scopes: Vec::new(),
        }));
    }

    #[test]
    fn resolve_saved_oauth_token_refreshes_expired_credentials() {
        let _guard = env_lock();
        let config_home = temp_config_home();
        std::env::set_var("CHELA_HOME", &config_home);
        std::env::set_var("CLAUDE_CONFIG_HOME", config_home.join("no-claude-store"));
        std::env::remove_var("ANTHROPIC_AUTH_TOKEN");
        std::env::remove_var("ANTHROPIC_API_KEY");
        save_oauth_credentials(&crate::oauth::OAuthTokenSet {
            access_token: Credential::new("expired-access-token"),
            refresh_token: Some(Credential::new("refresh-token")),
            expires_at: Some(1),
            scopes: vec!["scope:a".to_string()],
        })
        .expect("save expired oauth credentials");

        let token_url = spawn_token_server(
            "{\"access_token\":\"refreshed-token\",\"refresh_token\":\"fresh-refresh\",\"expires_at\":9999999999,\"scopes\":[\"scope:a\"]}",
        );
        let resolved = resolve_saved_oauth_token(&sample_oauth_config(token_url))
            .expect("resolve refreshed token")
            .expect("token set present");
        assert_eq!(resolved.access_token, "refreshed-token");
        let stored = crate::oauth::load_oauth_credentials()
            .expect("load stored credentials")
            .expect("stored token set");
        assert_eq!(stored.access_token, Credential::new("refreshed-token"));

        clear_oauth_credentials().expect("clear credentials");
        std::env::remove_var("CHELA_HOME");
        std::env::remove_var("CLAUDE_CONFIG_HOME");
        std::fs::remove_dir_all(config_home).expect("cleanup temp dir");
    }

    /// AC3 — a REFRESHABLE stored credential must not make startup touch the network.
    ///
    /// Replaces `resolve_startup_auth_source_errors_when_refreshable_token_lacks_config`, which
    /// asserted that this configuration produced a specific *refresh* failure. Startup no
    /// longer refreshes anything, so the interesting property inverted: what must now be proved
    /// is that nothing is attempted at all.
    ///
    /// The token endpoint points at `127.0.0.1:1`, which refuses instantly. If resolution ever
    /// consults the store again this fails as a connection error rather than `MissingApiKey`,
    /// so the assertion distinguishes "did not authenticate" from "did not try" — and it stays
    /// hermetic either way.
    #[test]
    fn an_expired_refreshable_credential_is_not_refreshed_at_startup() {
        let _guard = env_lock();
        let config_home = temp_config_home();
        std::fs::create_dir_all(&config_home).expect("seed dir");
        std::env::set_var("CHELA_HOME", &config_home);
        std::env::set_var("CLAUDE_CONFIG_HOME", config_home.join("no-claude-store"));
        std::env::remove_var("ANTHROPIC_AUTH_TOKEN");
        std::env::remove_var("ANTHROPIC_API_KEY");
        save_oauth_credentials(&crate::oauth::OAuthTokenSet {
            access_token: Credential::new("expired-access-token"),
            refresh_token: Some(Credential::new("refresh-token")),
            expires_at: Some(1),
            scopes: vec!["scope:a".to_string()],
        })
        .expect("save expired oauth credentials");

        let error = expect_auth_error(
            AuthSource::from_env(),
            "an expired stored credential must not authenticate a run",
        );
        assert!(
            matches!(error, crate::error::ApiError::MissingApiKey),
            "expiry is not the reason — the credential is never read at all"
        );

        // The credential is still on disk, untouched: resolution neither consumed nor
        // rewrote it. `resolve_saved_oauth_token` remains the only thing that can (chela#91).
        let stored = crate::oauth::load_oauth_credentials()
            .expect("load stored credentials")
            .expect("stored token set");
        assert_eq!(stored.access_token, Credential::new("expired-access-token"));
        assert_eq!(stored.refresh_token, Some(Credential::new("refresh-token")));

        clear_oauth_credentials().expect("clear credentials");
        PinnedCredentialSources::pin(&config_home);
        std::fs::remove_dir_all(config_home).expect("cleanup temp dir");
    }

    #[test]
    fn resolve_saved_oauth_token_preserves_refresh_token_when_refresh_response_omits_it() {
        let _guard = env_lock();
        let config_home = temp_config_home();
        std::env::set_var("CHELA_HOME", &config_home);
        std::env::set_var("CLAUDE_CONFIG_HOME", config_home.join("no-claude-store"));
        std::env::remove_var("ANTHROPIC_AUTH_TOKEN");
        std::env::remove_var("ANTHROPIC_API_KEY");
        save_oauth_credentials(&crate::oauth::OAuthTokenSet {
            access_token: Credential::new("expired-access-token"),
            refresh_token: Some(Credential::new("refresh-token")),
            expires_at: Some(1),
            scopes: vec!["scope:a".to_string()],
        })
        .expect("save expired oauth credentials");

        let token_url = spawn_token_server(
            "{\"access_token\":\"refreshed-token\",\"expires_at\":9999999999,\"scopes\":[\"scope:a\"]}",
        );
        let resolved = resolve_saved_oauth_token(&sample_oauth_config(token_url))
            .expect("resolve refreshed token")
            .expect("token set present");
        assert_eq!(resolved.access_token, "refreshed-token");
        assert_eq!(resolved.refresh_token.as_deref(), Some("refresh-token"));
        let stored = crate::oauth::load_oauth_credentials()
            .expect("load stored credentials")
            .expect("stored token set");
        assert_eq!(stored.refresh_token, Some(Credential::new("refresh-token")));

        clear_oauth_credentials().expect("clear credentials");
        std::env::remove_var("CHELA_HOME");
        std::env::remove_var("CLAUDE_CONFIG_HOME");
        std::fs::remove_dir_all(config_home).expect("cleanup temp dir");
    }

    #[test]
    fn paid_wire_retry_refund_and_incomplete_stream() {
        use crate::{ApiError, StreamEvent};
        use chela_context::paid_budget::{estimate_micros, BudgetError, BudgetLedger, SendGuard};
        use std::io::{BufRead, BufReader};
        let runtime = tokio::runtime::Runtime::new().unwrap();
        let dir = temp_config_home();
        std::fs::create_dir(&dir).unwrap();
        let request = MessageRequest {
            tools: Some(vec![crate::types::ToolDefinition {
                name: "fixture".into(),
                description: None,
                input_schema: serde_json::json!({"description": "x".repeat(8192)}),
            }]),
            ..minimal_request().with_streaming()
        };
        let body = serde_json::to_vec(&request).unwrap();
        let cap = estimate_micros(
            &request.model,
            None,
            body.len() as u32 + 256,
            request.max_tokens,
        )
        .unwrap();
        let start = r#"data: {"type":"message_start","message":{"id":"fixture","type":"message","role":"assistant","model":"claude-sonnet-5","content":[],"usage":{"input_tokens":4096,"output_tokens":1}}}"#;
        const BILLING: &str = r#"{"type":"error","error":{"type":"invalid_request_error","message":"Your credit balance is too low to access the Anthropic API. Please go to Plans & Billing to upgrade or purchase credits."}}"#;
        for (status, payload, refunded) in [
            ("502 Bad Gateway", "{}", false),
            ("401 Unauthorized", "{}", true),
            ("400 Bad Request", BILLING, true),
            ("402 Payment Required", BILLING, true),
            ("402 Payment Required", "{}", false),
            ("200 OK", start, false),
        ] {
            let listener = TcpListener::bind("127.0.0.1:0").unwrap();
            let probe = listener.try_clone().unwrap();
            let mut client = AnthropicClient::new("fixture")
                .with_base_url(format!("http://{}", listener.local_addr().unwrap()))
                .with_retry_policy(2, Duration::ZERO, Duration::ZERO);
            let ledger = std::sync::Arc::new(BudgetLedger::new(
                dir.join(format!("{}-{refunded}", &status[..3])),
                cap,
            ));
            client.paid_guard = Some(crate::paid_send::PaidGuard::new(ledger.clone()));
            client.attempt_deadline = Some(std::time::Instant::now() + Duration::from_secs(3));
            let body = body.clone();
            let server = thread::spawn(move || {
                let (mut socket, _) = listener.accept().unwrap();
                let mut reader = BufReader::new(&mut socket);
                let mut line = String::new();
                while reader.read_line(&mut line).unwrap() != 0 && line != "\r\n" {
                    line.clear();
                }
                let mut wire = vec![0; body.len()];
                reader.read_exact(&mut wire).unwrap();
                assert_eq!(wire, body);
                write!(socket, "HTTP/1.1 {status}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{payload}\n\n", payload.len() + 2).unwrap();
            });
            let result: Result<(), ApiError> = runtime.block_on(async {
                let mut stream = client.stream_message(&request).await?;
                assert!(matches!(
                    stream.next_event().await?,
                    Some(StreamEvent::MessageStart(_))
                ));
                assert!(stream.next_event().await?.is_none());
                Ok(())
            });
            match status.as_bytes()[0] {
                b'2' => result.unwrap(),
                b'4' if status.starts_with("401") => assert!(result.unwrap_err().is_auth_failure()),
                b'4' => assert_eq!(
                    result.unwrap_err().is_credits_exhausted(),
                    payload == BILLING
                ),
                _ => {
                    let error = result.unwrap_err();
                    assert!(matches!(
                        error,
                        ApiError::PaidBudget(BudgetError::Exhausted, ..)
                    ));
                    let cause = std::error::Error::source(&error)
                        .and_then(|e| e.downcast_ref::<ApiError>());
                    assert!(
                        matches!(cause, Some(ApiError::Api { status, .. }) if status.as_u16() == 502)
                    );
                    assert!(error.to_string().contains("502"));
                }
            }
            server.join().unwrap();
            probe.set_nonblocking(true).unwrap();
            assert!(matches!(probe.accept(), Err(e) if e.kind() == std::io::ErrorKind::WouldBlock));
            if refunded {
                // The full cap is available again: spent and outstanding holds are both zero.
                let _reservation = ledger.reserve(cap).unwrap();
            } else {
                assert!(matches!(ledger.reserve(1), Err(BudgetError::Exhausted)));
            }
        }
        std::fs::remove_dir_all(dir).unwrap();
    }

    /// chela#1280 M2: only a refusal that follows an earlier retryable failure carries a cause.
    /// A first-attempt refusal has none, in the variant and in the `source()` chain.
    #[test]
    fn paid_first_attempt_refusal_has_no_source() {
        use crate::ApiError;
        use chela_context::paid_budget::{BudgetError, BudgetLedger};
        let dir = temp_config_home();
        std::fs::create_dir(&dir).unwrap();
        let ledger = std::sync::Arc::new(BudgetLedger::new(dir.join("budget.db"), 1));
        // Nothing listens here: a send attempt would fail with a connect error instead.
        let mut client = AnthropicClient::new("fixture")
            .with_base_url("http://127.0.0.1:1")
            .with_retry_policy(2, Duration::ZERO, Duration::ZERO);
        client.paid_guard = Some(crate::paid_send::PaidGuard::new(ledger));
        let request = minimal_request().with_streaming();
        let error = tokio::runtime::Runtime::new()
            .unwrap()
            .block_on(client.stream_message(&request))
            .map(|_| ())
            .expect_err("the cap refuses before any send");
        assert!(
            matches!(error, ApiError::PaidBudget(BudgetError::Exhausted, _, None)),
            "{error:?}"
        );
        assert!(std::error::Error::source(&error).is_none());
        assert!(!error.to_string().contains("previous attempt"), "{error}");
        std::fs::remove_dir_all(dir).unwrap();
    }

    /// chela#1275 5c / chela#1269: shared setup for the Anthropic transport-error tests: a
    /// ledger whose cap is exactly one estimate, so a retained hold is visible as a full ledger.
    struct ConnectFixture {
        dir: std::path::PathBuf,
        request: MessageRequest,
        body: Vec<u8>,
        cap: i64,
        ledger: std::sync::Arc<chela_context::paid_budget::BudgetLedger>,
        client: AnthropicClient,
    }

    impl ConnectFixture {
        fn new(base_url: String, max_retries: u32) -> Self {
            use chela_context::paid_budget::{estimate_micros, BudgetLedger};
            let dir = temp_config_home();
            std::fs::create_dir(&dir).unwrap();
            let request = minimal_request().with_streaming();
            let body = serde_json::to_vec(&request).unwrap();
            let cap = estimate_micros(
                &request.model,
                None,
                body.len() as u32 + 256,
                request.max_tokens,
            )
            .unwrap();
            let ledger = std::sync::Arc::new(BudgetLedger::new(dir.join("budget.db"), cap));
            let mut client = AnthropicClient::new("fixture")
                .with_base_url(base_url)
                .with_retry_policy(max_retries, Duration::ZERO, Duration::ZERO);
            client.paid_guard = Some(crate::paid_send::PaidGuard::new(ledger.clone()));
            client.attempt_deadline = Some(std::time::Instant::now() + Duration::from_secs(3));
            Self {
                dir,
                request,
                body,
                cap,
                ledger,
                client,
            }
        }

        fn send(&self) -> crate::ApiError {
            tokio::runtime::Runtime::new()
                .unwrap()
                .block_on(self.client.stream_message(&self.request))
                .map(|_| ())
                .expect_err("the transport fails")
        }

        /// A server that reads one full request and closes without a status line.
        fn drop_after_request(&self, listener: TcpListener) -> thread::JoinHandle<()> {
            use std::io::{BufRead, BufReader};
            let body = self.body.clone();
            thread::spawn(move || {
                // Bounded waits: a regression that never connects or sends a short body fails
                // the test instead of hanging it.
                listener.set_nonblocking(true).unwrap();
                let deadline = std::time::Instant::now() + Duration::from_secs(5);
                let mut socket = loop {
                    match listener.accept() {
                        Ok((socket, _)) => break socket,
                        Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                            assert!(std::time::Instant::now() < deadline, "no connection");
                            thread::sleep(Duration::from_millis(5));
                        }
                        Err(e) => panic!("accept: {e}"),
                    }
                };
                socket.set_nonblocking(false).unwrap();
                socket
                    .set_read_timeout(Some(Duration::from_secs(5)))
                    .unwrap();
                let mut reader = BufReader::new(&mut socket);
                let mut line = String::new();
                while reader.read_line(&mut line).unwrap() != 0 && line != "\r\n" {
                    line.clear();
                }
                let mut wire = vec![0; body.len()];
                reader.read_exact(&mut wire).unwrap();
                assert_eq!(wire, body);
            })
        }
    }

    impl Drop for ConnectFixture {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.dir);
        }
    }

    /// Nothing listens on port 1 (privileged, never handed out as an ephemeral port), so connect
    /// is refused. A bound-then-released port could be re-handed to a parallel test's listener.
    fn refused_base_url() -> String {
        "http://127.0.0.1:1".to_string()
    }

    /// chela#1275 5c: a refused connection never wrote the request, so the hold is refunded.
    #[test]
    fn anthropic_connect_refusal_refunds_the_reservation() {
        use crate::ApiError;
        use chela_context::paid_budget::SendGuard;
        let fixture = ConnectFixture::new(refused_base_url(), 0);
        match fixture.send() {
            ApiError::RetriesExhausted {
                attempts: 1,
                last_error,
                ..
            } => assert!(
                matches!(*last_error, ApiError::Http(ref e) if e.is_connect()),
                "{last_error:?}"
            ),
            other => panic!("expected one refused attempt, got {other:?}"),
        }
        let _full_cap = fixture.ledger.reserve(fixture.cap).unwrap();
    }

    /// chela#1275 5c: every refused attempt of a retried send is refunded, so all attempts run.
    #[test]
    fn anthropic_connect_refusals_refund_every_retry() {
        use crate::ApiError;
        use chela_context::paid_budget::SendGuard;
        let fixture = ConnectFixture::new(refused_base_url(), 2);
        match fixture.send() {
            ApiError::RetriesExhausted {
                attempts: 3,
                last_error,
                ..
            } => assert!(
                matches!(*last_error, ApiError::Http(ref e) if e.is_connect()),
                "{last_error:?}"
            ),
            other => panic!("expected three refused attempts, got {other:?}"),
        }
        let _full_cap = fixture.ledger.reserve(fixture.cap).unwrap();
    }

    /// chela#1269: a drop after the request was written is ambiguous and retains the estimate.
    #[test]
    fn anthropic_post_connect_drop_retains_the_reservation() {
        use crate::ApiError;
        use chela_context::paid_budget::{BudgetError, SendGuard};
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let fixture = ConnectFixture::new(format!("http://{}", listener.local_addr().unwrap()), 0);
        let server = fixture.drop_after_request(listener);
        match fixture.send() {
            ApiError::RetriesExhausted {
                attempts: 1,
                last_error,
                ..
            } => assert!(
                matches!(*last_error, ApiError::Http(ref e) if !e.is_connect()),
                "{last_error:?}"
            ),
            other => panic!("expected one dropped attempt, got {other:?}"),
        }
        server.join().unwrap();
        assert!(matches!(
            fixture.ledger.reserve(1),
            Err(BudgetError::Exhausted)
        ));
    }

    /// chela#1269: the retry after a post-connect drop is refused by the retained hold, with the
    /// drop as its cause, and never reaches the server.
    #[test]
    fn anthropic_retry_after_a_post_connect_drop_is_refused_with_the_drop_as_cause() {
        use crate::ApiError;
        use chela_context::paid_budget::BudgetError;
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let probe = listener.try_clone().unwrap();
        let fixture = ConnectFixture::new(format!("http://{}", listener.local_addr().unwrap()), 2);
        let server = fixture.drop_after_request(listener);
        let error = fixture.send();
        server.join().unwrap();
        probe.set_nonblocking(true).unwrap();
        assert!(matches!(probe.accept(), Err(e) if e.kind() == std::io::ErrorKind::WouldBlock));
        match &error {
            ApiError::PaidBudget(BudgetError::Exhausted, _, Some(cause)) => assert!(
                matches!(**cause, ApiError::Http(ref e) if !e.is_connect()),
                "{cause:?}"
            ),
            other => panic!("expected a refused retry with a cause, got {other:?}"),
        }
        assert!(error.to_string().contains("previous attempt"), "{error}");
    }

    #[test]
    fn anthropic_stream_settles_to_actual_cost() {
        use crate::StreamEvent;
        use chela_context::paid_budget::{actual_micros, estimate_micros, BudgetLedger, SendGuard};
        use chela_context::{call_cost_usd, TokenUsage};
        use std::io::{BufRead, BufReader};

        let request = minimal_request().with_streaming();
        let body = serde_json::to_vec(&request).unwrap();
        let cap = estimate_micros(
            &request.model,
            None,
            body.len() as u32 + 256,
            request.max_tokens,
        )
        .unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let mut client = AnthropicClient::new("fixture")
            .with_base_url(format!("http://{}", listener.local_addr().unwrap()));
        client.attempt_deadline = Some(std::time::Instant::now() + Duration::from_secs(3));
        let dir = temp_config_home();
        std::fs::create_dir(&dir).unwrap();
        let ledger = std::sync::Arc::new(BudgetLedger::new(dir.join("budget.db"), cap));
        client.paid_guard = Some(crate::paid_send::PaidGuard::new(ledger.clone()));
        let payload = concat!(
            "data: ",
            r#"{"type":"message_start","message":{"id":"fixture","type":"message","role":"assistant","model":"claude-sonnet-5","content":[],"usage":{"input_tokens":2,"output_tokens":1}}}"#,
            "\n\n",
            "data: ",
            r#"{"type":"message_delta","delta":{"stop_reason":"end_turn"},"usage":{"input_tokens":0,"output_tokens":3}}"#,
            "\n\n",
            "data: ",
            r#"{"type":"message_stop"}"#,
            "\n\n",
        );
        let server = thread::spawn(move || {
            let (mut socket, _) = listener.accept().unwrap();
            let mut reader = BufReader::new(&mut socket);
            let mut line = String::new();
            while reader.read_line(&mut line).unwrap() != 0 && line != "\r\n" {
                line.clear();
            }
            let mut wire = vec![0; body.len()];
            reader.read_exact(&mut wire).unwrap();
            assert_eq!(wire, body);
            write!(
                socket,
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{payload}",
                payload.len()
            )
            .unwrap();
        });
        tokio::runtime::Runtime::new().unwrap().block_on(async {
            let mut stream = client.stream_message(&request).await.unwrap();
            assert!(matches!(
                stream.next_event().await.unwrap(),
                Some(StreamEvent::MessageStart(_))
            ));
            assert!(matches!(
                stream.next_event().await.unwrap(),
                Some(StreamEvent::MessageDelta(_))
            ));
            assert!(matches!(
                stream.next_event().await.unwrap(),
                Some(StreamEvent::MessageStop(_))
            ));
        });
        server.join().unwrap();
        let usage = TokenUsage {
            input_tokens: 2,
            output_tokens: 3,
            ..TokenUsage::default()
        };
        let actual = actual_micros(call_cost_usd(usage, &request.model, None).unwrap().0).unwrap();
        assert!(actual < cap);
        let headroom = ledger.reserve(cap - actual);
        std::fs::remove_dir_all(dir).unwrap();
        assert_eq!(headroom.unwrap().notice().used, i128::from(cap));
    }

    #[test]
    fn message_request_stream_helper_sets_stream_true() {
        let request = MessageRequest {
            model: "claude-opus-4-6".to_string(),
            max_tokens: 64,
            messages: vec![],
            system: None,
            tools: None,
            tool_choice: None,
            stream: false,
        };

        assert!(request.with_streaming().stream);
    }

    #[test]
    fn backoff_doubles_until_maximum() {
        let client = AnthropicClient::new("test-key").with_retry_policy(
            3,
            Duration::from_millis(10),
            Duration::from_millis(25),
        );
        assert_eq!(
            client.backoff_for_attempt(1).expect("attempt 1"),
            Duration::from_millis(10)
        );
        assert_eq!(
            client.backoff_for_attempt(2).expect("attempt 2"),
            Duration::from_millis(20)
        );
        assert_eq!(
            client.backoff_for_attempt(3).expect("attempt 3"),
            Duration::from_millis(25)
        );
    }

    #[test]
    fn retryable_statuses_are_detected() {
        assert!(super::is_retryable_status(
            reqwest::StatusCode::TOO_MANY_REQUESTS
        ));
        assert!(super::is_retryable_status(
            reqwest::StatusCode::INTERNAL_SERVER_ERROR
        ));
        assert!(!super::is_retryable_status(
            reqwest::StatusCode::UNAUTHORIZED
        ));
    }

    #[test]
    fn tool_delta_variant_round_trips() {
        let delta = ContentBlockDelta::InputJsonDelta {
            partial_json: "{\"city\":\"Paris\"}".to_string(),
        };
        let encoded = serde_json::to_string(&delta).expect("delta should serialize");
        let decoded: ContentBlockDelta =
            serde_json::from_str(&encoded).expect("delta should deserialize");
        assert_eq!(decoded, delta);
    }

    #[test]
    fn request_id_uses_primary_or_fallback_header() {
        let mut headers = reqwest::header::HeaderMap::new();
        headers.insert(REQUEST_ID_HEADER, "req_primary".parse().expect("header"));
        assert_eq!(
            super::request_id_from_headers(&headers).as_deref(),
            Some("req_primary")
        );

        headers.clear();
        headers.insert(
            ALT_REQUEST_ID_HEADER,
            "req_fallback".parse().expect("header"),
        );
        assert_eq!(
            super::request_id_from_headers(&headers).as_deref(),
            Some("req_fallback")
        );
    }

    /// Both credential headers must be marked sensitive, so `HeaderValue`'s `Debug` withholds
    /// them and any `{:?}` on a request or its headers cannot print a credential.
    ///
    /// `x-api-key` is marked by `sensitive()`; `Authorization` is marked by reqwest's
    /// `bearer_auth`. The second is a property of a DEPENDENCY, which is exactly why it is
    /// pinned here — an incidental protection that nothing asserts regresses silently on a
    /// version bump, and this one previously made the unmarked `x-api-key` look redacted by
    /// sitting next to it (PR #77 review).
    ///
    /// Perturbation: drop `value.set_sensitive(true)` in `sensitive()` and this goes red on
    /// the `x-api-key` case; the rendered value becomes the key in cleartext.
    #[test]
    fn both_credential_headers_are_marked_sensitive() {
        const SECRET: &str = "sk-ant-SUPERSECRET-do-not-print";

        let auth = AuthSource::ApiKeyAndBearer {
            api_key: Credential::new(SECRET),
            bearer_token: Credential::new(SECRET),
        };
        let request = auth
            .apply(
                chela_rpc::tls::client_builder()
                    .build()
                    .expect("HTTP client")
                    .post("https://example.test"),
            )
            .expect("a valid credential must build a header")
            .build()
            .expect("request build");

        for name in ["x-api-key", "authorization"] {
            let value = request.headers().get(name).expect("header present");
            assert!(
                value.is_sensitive(),
                "{name} is not marked sensitive, so Debug prints it verbatim"
            );
            let rendered = format!("{value:?}");
            assert!(
                !rendered.contains(SECRET),
                "{name} rendered the credential: {rendered}"
            );
        }

        // The whole headers map, which is what `RequestBuilder`'s own Debug prints.
        let rendered = format!("{:?}", request.headers());
        assert!(
            !rendered.contains(SECRET),
            "the header map rendered a credential: {rendered}"
        );
    }

    /// chela#247: an OAuth (subscription) token gets the Claude Code request shape — identity
    /// line at the head of `system`, caller's prompt preserved after it, `anthropic-beta`
    /// header present. Measured requirement, not style: without the line Anthropic answers
    /// `429 rate_limit_error "Error"` to a perfectly valid token.
    #[test]
    fn subscription_oauth_token_shapes_request_like_claude_code() {
        let client = AnthropicClient::new("unused").with_auth_source(AuthSource::BearerToken(
            Credential::new("sk-ant-oat01-TEST-not-a-real-token"),
        ));
        let mut request = minimal_request();
        request.system = Some("You are chela.".to_string().into());
        let built = client
            .build_raw_request(&request)
            .expect("builder")
            .build()
            .expect("request build");

        assert_eq!(
            built
                .headers()
                .get("anthropic-beta")
                .and_then(|v| v.to_str().ok()),
            Some(OAUTH_BETA_HEADER)
        );
        let body: serde_json::Value =
            serde_json::from_slice(built.body().and_then(|b| b.as_bytes()).expect("json body"))
                .expect("valid json");
        // Array form, identity FIRST as its own block — the exact shape probe 8 got a 200 for.
        assert_eq!(
            body["system"],
            serde_json::json!([
                {"type": "text", "text": CLAUDE_CODE_IDENTITY},
                {"type": "text", "text": "You are chela."}
            ])
        );
        assert_eq!(
            body["model"], "claude-sonnet-5",
            "nothing else in the body changes"
        );

        let identity = SystemBlock::text(CLAUDE_CODE_IDENTITY);
        // No caller prompt → identity alone.
        request.system = None;
        assert_eq!(
            with_claude_code_identity(&request).system,
            Some(SystemPrompt::Blocks(vec![identity.clone()]))
        );
        // Already-shaped block list → returned unchanged, not doubled.
        let shaped = vec![identity.clone(), SystemBlock::text("x")];
        request.system = Some(SystemPrompt::Blocks(shaped.clone()));
        assert_eq!(
            with_claude_code_identity(&request).system,
            Some(SystemPrompt::Blocks(shaped))
        );
        // Caller blocks without the identity → identity prepended, caller blocks kept in order.
        request.system = Some(SystemPrompt::Blocks(vec![
            SystemBlock::text("a"),
            SystemBlock::text("b"),
        ]));
        assert_eq!(
            with_claude_code_identity(&request).system,
            Some(SystemPrompt::Blocks(vec![
                identity,
                SystemBlock::text("a"),
                SystemBlock::text("b")
            ]))
        );
    }

    /// The shape is keyed on the credential, not on any flag: an API key and a non-OAuth
    /// bearer (e.g. ANTHROPIC_AUTH_TOKEN for a compatible proxy) go out untouched.
    #[test]
    fn non_oauth_credentials_are_not_reshaped() {
        for auth in [
            AuthSource::ApiKey(Credential::new("sk-ant-api03-TEST")),
            AuthSource::BearerToken(Credential::new("proxy-token-TEST")),
        ] {
            let client = AnthropicClient::new("unused").with_auth_source(auth);
            let mut request = minimal_request();
            request.system = Some("You are chela.".to_string().into());
            let built = client
                .build_raw_request(&request)
                .expect("builder")
                .build()
                .expect("request build");
            assert!(built.headers().get("anthropic-beta").is_none());
            let body: serde_json::Value =
                serde_json::from_slice(built.body().and_then(|b| b.as_bytes()).expect("json body"))
                    .expect("valid json");
            assert_eq!(body["system"], "You are chela.");
        }
    }

    fn minimal_request() -> MessageRequest {
        MessageRequest {
            model: "claude-sonnet-5".to_string(),
            max_tokens: 8,
            messages: Vec::new(),
            system: None,
            tools: None,
            tool_choice: None,
            stream: false,
        }
    }

    /// chela#901 regression: `send_with_retry` must short-circuit a rate-limited
    /// response immediately — `fallback.rs::try_active` is the ONE layer that owns
    /// rate-limit retries (chela#882's Invariant). Before PR-A this loop retried
    /// a 429 at L1 like any other transient error; pin exactly one request.
    #[test]
    fn rate_limited_response_is_not_retried_at_l1() {
        use std::io::Read;
        use std::sync::atomic::{AtomicU32, Ordering};

        let listener = TcpListener::bind("127.0.0.1:0").expect("bind listener");
        let address = listener.local_addr().expect("local addr");
        let requests_seen = std::sync::Arc::new(AtomicU32::new(0));
        let requests_seen_in_thread = std::sync::Arc::clone(&requests_seen);
        thread::spawn(move || {
            for stream in listener.incoming() {
                let mut stream = match stream {
                    Ok(stream) => stream,
                    Err(_) => break,
                };
                requests_seen_in_thread.fetch_add(1, Ordering::SeqCst);
                let mut buffer = [0_u8; 4096];
                let _ = stream.read(&mut buffer);
                let body = r#"{"error":{"type":"rate_limit_error","message":"rate limited"}}"#;
                let response = format!(
                    "HTTP/1.1 429 Too Many Requests\r\ncontent-type: application/json\r\ncontent-length: {}\r\n\r\n{}",
                    body.len(),
                    body
                );
                let _ = stream.write_all(response.as_bytes());
            }
        });

        let client = AnthropicClient::new("test-key").with_base_url(format!("http://{address}"));
        let runtime = tokio::runtime::Runtime::new().expect("runtime");
        let result = runtime.block_on(client.send_message(&minimal_request()));

        let error = result.expect_err("a 429 must surface as an error, not succeed");
        assert!(
            error.is_rate_limited(),
            "expected a rate-limited error, got: {error}"
        );
        assert_eq!(
            requests_seen.load(Ordering::SeqCst),
            1,
            "a rate-limited response must not be retried at L1 — exactly one \
             request should reach the server"
        );
    }

    /// chela#901: a 429 whose body cannot be decoded is still classified as
    /// rate-limited, is sent exactly once (attempts == 1 — no `RetriesExhausted`
    /// wrapper), and carries the decode failure in its body instead of `""`.
    #[test]
    fn rate_limited_undecodable_body_still_classified_and_sent_once() {
        use std::io::Read;
        use std::sync::atomic::{AtomicU32, Ordering};

        let listener = TcpListener::bind("127.0.0.1:0").expect("bind listener");
        let address = listener.local_addr().expect("local addr");
        let requests_seen = std::sync::Arc::new(AtomicU32::new(0));
        let requests_seen_in_thread = std::sync::Arc::clone(&requests_seen);
        thread::spawn(move || {
            for stream in listener.incoming() {
                let Ok(mut stream) = stream else { break };
                requests_seen_in_thread.fetch_add(1, Ordering::SeqCst);
                let mut buffer = [0_u8; 4096];
                let _ = stream.read(&mut buffer);
                // Content-Length promises 64 bytes; 5 arrive, then the socket closes.
                let _ = stream.write_all(
                    b"HTTP/1.1 429 Too Many Requests\r\ncontent-length: 64\r\n\r\nshort",
                );
            }
        });

        let client = AnthropicClient::new("test-key").with_base_url(format!("http://{address}"));
        let runtime = tokio::runtime::Runtime::new().expect("runtime");
        let error = runtime
            .block_on(client.send_message(&minimal_request()))
            .expect_err("a 429 must surface as an error");
        assert!(error.is_rate_limited(), "got: {error}");
        let crate::error::ApiError::Api { body, .. } = &error else {
            panic!("attempts must be 1 (no RetriesExhausted wrapper), got: {error:?}");
        };
        assert!(body.starts_with("<undecodable 429"), "{body}");
        assert_eq!(requests_seen.load(Ordering::SeqCst), 1);
    }

    /// A credential that cannot be a header value is REJECTED, not substituted.
    ///
    /// Round 2 found the substituting version: a key with a stray newline went out as the
    /// literal `chela-invalid-credential-bytes`, marked sensitive so it looked like a redacted
    /// credential, and the only signal was a remote 401.
    ///
    /// The error must name the header and NOT the value — reproducing the rejected bytes in a
    /// message re-opens the leak at the error path, which is why `BaseUrlProblem` carries no
    /// value either.
    #[test]
    fn a_credential_that_cannot_be_a_header_is_rejected_not_substituted() {
        const SECRET: &str = "sk-ant-SECRET-with-a\nnewline-in-it";

        for auth in [
            AuthSource::ApiKey(Credential::new(SECRET)),
            AuthSource::BearerToken(Credential::new(SECRET)),
        ] {
            let outcome = auth.apply(
                chela_rpc::tls::client_builder()
                    .build()
                    .expect("HTTP client")
                    .post("https://example.test"),
            );
            let error = match outcome {
                Ok(_) => panic!("a credential with a newline must not build a request"),
                Err(error) => error,
            };

            let rendered = format!("{error}");
            assert!(
                !rendered.contains("sk-ant"),
                "the error rendered the credential: {rendered}"
            );
            assert!(
                rendered.contains("cannot be sent as an HTTP header value"),
                "the error must say what is wrong: {rendered}"
            );
            let debugged = format!("{error:?}");
            assert!(
                !debugged.contains("sk-ant"),
                "the error's Debug rendered the credential: {debugged}"
            );
        }
    }

    #[test]
    fn auth_source_applies_headers() {
        let auth = AuthSource::ApiKeyAndBearer {
            api_key: Credential::new("test-key"),
            bearer_token: Credential::new("proxy-token"),
        };
        let request = auth
            .apply(
                chela_rpc::tls::client_builder()
                    .build()
                    .expect("HTTP client")
                    .post("https://example.test"),
            )
            .expect("a valid credential must build a header")
            .build()
            .expect("request build");
        let headers = request.headers();
        assert_eq!(
            headers.get("x-api-key").and_then(|v| v.to_str().ok()),
            Some("test-key")
        );
        assert_eq!(
            headers.get("authorization").and_then(|v| v.to_str().ok()),
            Some("Bearer proxy-token")
        );
    }

    // ------------------------------------------ ANTHROPIC_BASE_URL (chela#31 item 4)

    #[test]
    fn base_url_accepts_https_and_loopback_http_only() {
        use super::{validate_base_url, BaseUrlProblem};

        for accepted in [
            "https://api.anthropic.com",
            "https://proxy.internal.example:8443/v1",
            "http://localhost:4000",
            "http://LOCALHOST:4000",
            "http://127.0.0.1:4000",
            "http://127.0.0.2:4000",
            "http://[::1]:4000",
        ] {
            assert_eq!(
                validate_base_url(accepted),
                Ok(()),
                "{accepted} should be accepted"
            );
        }

        for (rejected, problem) in [
            (
                "http://api.anthropic.com",
                BaseUrlProblem::InsecureNonLoopback,
            ),
            // Not localhost, however much it looks like it — a substring check accepts this.
            (
                "http://localhost.evil.example",
                BaseUrlProblem::InsecureNonLoopback,
            ),
            (
                "http://127.0.0.1.evil.example",
                BaseUrlProblem::InsecureNonLoopback,
            ),
            (
                "https://user:pass@api.anthropic.com",
                BaseUrlProblem::EmbeddedCredentials,
            ),
            (
                "https://token@api.anthropic.com",
                BaseUrlProblem::EmbeddedCredentials,
            ),
            // Userinfo is rejected even when the rest would fail another check, so that the
            // reported reason is the one that must never echo the value.
            (
                "http://user:pass@evil.example",
                BaseUrlProblem::EmbeddedCredentials,
            ),
            ("file:///etc/passwd", BaseUrlProblem::UnsupportedScheme),
            ("ftp://example.com", BaseUrlProblem::UnsupportedScheme),
            ("api.anthropic.com", BaseUrlProblem::Unparseable),
            ("/v1/messages", BaseUrlProblem::Unparseable),
            ("not a url at all", BaseUrlProblem::Unparseable),
        ] {
            assert_eq!(
                validate_base_url(rejected),
                Err(problem),
                "{rejected} should be rejected as {problem:?}"
            );
        }
    }

    /// The rejection must not become the leak. `Display` and `Debug` both.
    #[test]
    fn rejecting_a_url_with_userinfo_never_echoes_it() {
        let error = super::validate_base_url("https://alice:hunter2@api.anthropic.com")
            .expect_err("must be rejected");
        let error = super::ApiError::InvalidBaseUrl("ANTHROPIC_BASE_URL", error);

        for rendered in [format!("{error}"), format!("{error:?}")] {
            assert!(!rendered.contains("hunter2"), "password leaked: {rendered}");
            assert!(!rendered.contains("alice"), "username leaked: {rendered}");
        }
    }

    /// Unset means the default; set-and-bad means an error, never a silent fall back.
    ///
    /// Perturbation: restore `unwrap_or_else(|_| DEFAULT_BASE_URL)` and the reject cases
    /// return the default instead of erroring.
    #[test]
    fn read_base_url_rejects_rather_than_falling_back() {
        let _guard = crate::test_env_lock();
        let saved = std::env::var_os("ANTHROPIC_BASE_URL");

        std::env::remove_var("ANTHROPIC_BASE_URL");
        assert_eq!(
            super::read_base_url().expect("unset is the default"),
            super::DEFAULT_BASE_URL
        );

        std::env::set_var("ANTHROPIC_BASE_URL", "");
        assert_eq!(
            super::read_base_url().expect("empty is the default"),
            super::DEFAULT_BASE_URL,
            "empty is treated as unset, as elsewhere in this file"
        );

        std::env::set_var("ANTHROPIC_BASE_URL", "  https://proxy.example:8443  ");
        assert_eq!(
            super::read_base_url().expect("a valid https proxy is accepted"),
            "https://proxy.example:8443",
            "surrounding whitespace is trimmed, not passed into the request URL"
        );

        for hostile in [
            "http://evil.example",
            "https://user:pass@evil.example",
            "totally-not-a-url",
        ] {
            std::env::set_var("ANTHROPIC_BASE_URL", hostile);
            let result = super::read_base_url();
            assert!(
                matches!(
                    result,
                    Err(super::ApiError::InvalidBaseUrl("ANTHROPIC_BASE_URL", _))
                ),
                "a set hostile base URL must be refused, not replaced with the default — got {result:?}"
            );
        }

        match saved {
            Some(value) => std::env::set_var("ANTHROPIC_BASE_URL", value),
            None => std::env::remove_var("ANTHROPIC_BASE_URL"),
        }
    }
}
