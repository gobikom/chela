use std::env::VarError;
use std::fmt::{Display, Formatter};
use std::time::Duration;

/// Why an auth env var could not be read.
///
/// Deliberately carries **no value**. `std::env::VarError::NotUnicode` holds the raw
/// `OsString`, and both its `Display` and its `Debug` include it — so storing the
/// `VarError` leaked the API key or auth token verbatim whenever that variable held
/// non-UTF-8 bytes (PR #20 review R2-L1). F8 redacted the token-bearing types; this closes
/// the same leak on the error path. Not storing the value is stronger than formatting
/// around it: there is nothing left to print by accident.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EnvVarProblem {
    NotPresent,
    NotUnicode,
}

impl Display for EnvVarProblem {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::NotPresent => write!(f, "not set"),
            // The value is never echoed — see the type doc.
            Self::NotUnicode => write!(f, "set but not valid unicode (value withheld)"),
        }
    }
}

/// Why `ANTHROPIC_BASE_URL` was rejected (chela#31 item 4).
///
/// Carries **no value**, for the same reason [`EnvVarProblem`] does not. The rejected URL
/// is the one place a credential can hide in plain sight — `https://user:pass@host` — and
/// an error message is an output channel: it reaches logs, stderr, and stream-json stdout.
/// Naming the failed check is enough for an operator, who can read the variable they set.
/// Not storing the value is stronger than formatting around it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BaseUrlProblem {
    Unparseable,
    UnsupportedScheme,
    InsecureNonLoopback,
    EmbeddedCredentials,
}

impl Display for BaseUrlProblem {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Unparseable => write!(f, "not a valid absolute URL (value withheld)"),
            Self::UnsupportedScheme => write!(f, "scheme must be https, or http for loopback"),
            Self::InsecureNonLoopback => write!(
                f,
                "http is permitted only for localhost, 127.0.0.1 and ::1 — \
                 a bearer credential must not cross the network in cleartext"
            ),
            // The whole point of the variant: say what is wrong, echo none of it.
            Self::EmbeddedCredentials => {
                write!(f, "must not embed userinfo (value withheld)")
            }
        }
    }
}

#[derive(Debug)]
pub enum ApiError {
    MissingApiKey,
    MissingProviderKey {
        env_hint: String,
    },
    /// No ChatGPT/Codex subscription auth on disk and none importable from
    /// the official Codex CLI — the operator action is `chela login codex`.
    MissingCodexAuth,
    ExpiredOAuthToken,
    Auth(String),
    InvalidApiKeyEnv(EnvVarProblem),
    /// `ANTHROPIC_BASE_URL` was set to something the bearer credential must not be sent to.
    ///
    /// Rejected rather than silently replaced with the default: a fallback hides a
    /// misconfigured or hostile value, and the operator cannot then tell which host the
    /// credential went to.
    InvalidBaseUrl(BaseUrlProblem),
    Http(reqwest::Error),
    Io(std::io::Error),
    Json(serde_json::Error),
    Api {
        status: reqwest::StatusCode,
        error_type: Option<String>,
        message: Option<String>,
        body: String,
        retryable: bool,
        /// Which provider returned this error (e.g. "zai", "openai", "codex").
        /// `None` displays as "api" (chela#486).
        provider: Option<String>,
    },
    RetriesExhausted {
        attempts: u32,
        last_error: Box<ApiError>,
        /// Provider label for the retry wrapper message (chela#486).
        provider: Option<String>,
    },
    StreamError {
        error_type: String,
        message: String,
    },
    InvalidSseFrame(&'static str),
    BackoffOverflow {
        attempt: u32,
        base_delay: Duration,
    },
}

impl ApiError {
    /// Whether this error represents an authentication/authorization failure.
    ///
    /// Used by chela-tools to propagate the auth distinction through RuntimeError
    /// so the exit-code mapper can produce exit 3 (ProviderAuth) instead of exit 1
    /// (TaskFailed) for mid-run auth failures (chela#116).
    #[must_use]
    pub fn is_auth_failure(&self) -> bool {
        match self {
            Self::MissingApiKey
            | Self::MissingProviderKey { .. }
            | Self::MissingCodexAuth
            | Self::ExpiredOAuthToken
            | Self::Auth(_) => true,
            Self::Api { status, .. } => {
                status == &reqwest::StatusCode::UNAUTHORIZED
                    || status == &reqwest::StatusCode::FORBIDDEN
            }
            Self::RetriesExhausted { last_error, .. } => last_error.is_auth_failure(),
            _ => false,
        }
    }

    /// Whether this error is worth retrying at the transport/stream level.
    ///
    /// chela#378: `is_body()` and `is_decode()` join connect/timeout/request.
    /// failure (`error decoding response body`) means the CONNECTION was
    /// established and the response was corrupt or truncated mid-stream — the
    /// same "the wire failed, not the conversation" class as a reset
    /// connection. It is the error that wiped a multi-turn session in the
    /// issue's reproduction, so classifying it non-retryable here is what made
    /// the interactive loop reset the whole conversation.
    ///
    /// `InvalidSseFrame` is retryable as a class: the variant is only ever
    /// constructed for wire-level frame corruption (a truncated or mangled
    /// event), never for a deterministic parser decision — a frame the parser
    /// understands-but-rejects (unsupported event type) is DROPPED at the
    /// parse site (`sse::parse_frame` returns `Ok(None)`), not raised as this
    /// variant. So every value that exists says "the stream bytes were bad",
    /// which a retry can fix by fetching them again.
    #[must_use]
    pub fn is_retryable(&self) -> bool {
        match self {
            Self::Http(error) => {
                error.is_connect()
                    || error.is_timeout()
                    || error.is_request()
                    || error.is_body()
                    || error.is_decode()
            }
            Self::Api { retryable, .. } => *retryable,
            Self::RetriesExhausted { last_error, .. } => last_error.is_retryable(),
            Self::InvalidSseFrame(_) | Self::StreamError { .. } => true,
            Self::MissingApiKey
            | Self::MissingProviderKey { .. }
            | Self::MissingCodexAuth
            | Self::ExpiredOAuthToken
            | Self::Auth(_)
            | Self::InvalidApiKeyEnv(_)
            | Self::InvalidBaseUrl(_)
            | Self::Io(_)
            | Self::Json(_)
            | Self::BackoffOverflow { .. } => false,
        }
    }
}

impl Display for ApiError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::MissingApiKey => {
                write!(
                    f,
                    "ANTHROPIC_AUTH_TOKEN or ANTHROPIC_API_KEY is not set; export one before calling the Anthropic API"
                )
            }
            Self::MissingProviderKey { env_hint } => {
                write!(f, "no credential available — set {env_hint}")
            }
            Self::MissingCodexAuth => {
                write!(
                    f,
                    "no ChatGPT/Codex auth found — run `chela login codex` or \
                     `codex login` to authenticate"
                )
            }
            Self::ExpiredOAuthToken => {
                write!(
                    f,
                    "saved OAuth token is expired and no refresh token is available"
                )
            }
            Self::Auth(message) => write!(f, "auth error: {message}"),
            Self::InvalidApiKeyEnv(error) => {
                write!(
                    f,
                    "failed to read ANTHROPIC_AUTH_TOKEN / ANTHROPIC_API_KEY: {error}"
                )
            }
            Self::InvalidBaseUrl(problem) => {
                write!(f, "ANTHROPIC_BASE_URL rejected: {problem}")
            }
            Self::Http(error) => write!(f, "http error: {error}"),
            Self::Io(error) => write!(f, "io error: {error}"),
            Self::Json(error) => write!(f, "json error: {error}"),
            Self::Api {
                status,
                error_type,
                message,
                body,
                provider,
                ..
            } => {
                let label = provider.as_deref().unwrap_or("api");
                match (error_type, message) {
                    (Some(error_type), Some(message)) => {
                        write!(f, "{label} returned {status} ({error_type}): {message}")
                    }
                    _ => write!(f, "{label} returned {status}: {body}"),
                }
            }
            Self::RetriesExhausted {
                attempts,
                last_error,
                provider,
            } => {
                let label = provider.as_deref().unwrap_or("api");
                write!(f, "{label} failed after {attempts} attempts: {last_error}")
            }
            Self::StreamError {
                error_type,
                message,
            } => {
                write!(f, "stream error ({error_type}): {message}")
            }
            Self::InvalidSseFrame(message) => write!(f, "invalid sse frame: {message}"),
            Self::BackoffOverflow {
                attempt,
                base_delay,
            } => write!(
                f,
                "retry backoff overflowed on attempt {attempt} with base delay {base_delay:?}"
            ),
        }
    }
}

impl std::error::Error for ApiError {}

impl From<reqwest::Error> for ApiError {
    fn from(value: reqwest::Error) -> Self {
        Self::Http(value)
    }
}

impl From<std::io::Error> for ApiError {
    fn from(value: std::io::Error) -> Self {
        Self::Io(value)
    }
}

impl From<serde_json::Error> for ApiError {
    fn from(value: serde_json::Error) -> Self {
        Self::Json(value)
    }
}

impl From<VarError> for ApiError {
    fn from(value: VarError) -> Self {
        // Discard the payload here, at the boundary, so no caller can reach it.
        Self::InvalidApiKeyEnv(match value {
            VarError::NotPresent => EnvVarProblem::NotPresent,
            VarError::NotUnicode(_) => EnvVarProblem::NotUnicode,
        })
    }
}

/// Machine-readable `code` for an auth failure that needs a credential obtained.
pub const CODE_PROVIDER_AUTH: &str = "provider_auth";

/// Machine-readable `code` for an auth failure where a credential SOURCE exists but cannot
/// be read or parsed.
pub const CODE_CREDENTIAL_UNREADABLE: &str = "credential_unreadable";

/// The provider could not be REACHED. Neither obtain-a-credential nor repair-one: the
///
/// NOTE (chela#127): unreachable from `run_one_shot` since M4 — startup resolves from
/// the environment only and makes no network call, so `Http` and `InvalidBaseUrl`
/// cannot arise there. Kept because `resolve_saved_oauth_token` still produces them.
/// operator action is restore connectivity and retry, which no auth code communicates.
pub const CODE_PROVIDER_UNREACHABLE: &str = "provider_unreachable";

/// Classify an auth failure into a wire `code` and a redaction-safe message.
///
/// # Why two codes and not one
///
/// Every one of these failures exits 3, which §7 is right about — they are all provider auth
/// failures. But they previously all carried `code: "provider_auth"`, so seven distinct
/// situations reached an automated caller as one identifier. The human message distinguished
/// them; the field a pool consumer keys on did not. That is a machine interface lying by
/// omission.
///
/// The split is by **what the operator must do**, because that is the only distinction a
/// caller can act on, and there are exactly two:
///
/// - [`CODE_PROVIDER_AUTH`] — there is no usable credential. Obtain one: set
///   `ANTHROPIC_API_KEY` or `ANTHROPIC_AUTH_TOKEN`. **Not `chela login`** — since chela#103 M4
///   provider selection reads the environment only, so a stored credential does not resolve
///   this and telling an operator otherwise sends them somewhere that cannot help.
/// - [`CODE_CREDENTIAL_UNREADABLE`] — something that should be a credential exists and cannot
///   be understood. Repair or remove it; logging in again will not help until you do.
///
/// Deliberately not three or four: finer categories would describe the *cause* rather than
/// the *action*, and the cause is already in the message.
///
/// # Redaction
///
/// `ApiError`'s `Display` is redaction-safe (see `EnvVarProblem`), but classification happens
/// here so AC4's "no plaintext token in output or logs" is upheld at the point of emission
/// rather than assumed of every upstream variant.
/// # Why these all share exit 3
///
/// Design §7 defines a small fixed exit-code vocabulary, and exit 3 covers every failure to
/// establish provider authentication — absent credential, unusable credential, and unreachable
/// auth endpoint alike. It is deliberately NOT subdivided.
///
/// The returned code is the actionable channel: `provider_auth` means obtain a credential,
/// `credential_unreadable` means repair one, `provider_unreachable` means restore connectivity.
/// **A consumer holding only the exit code cannot distinguish these** — that is intended. The
/// exit code is coarse triage; providing the actionable distinction on the event stream is a
/// large part of why this milestone exists.
pub fn classify_auth_failure(error: &ApiError) -> (&'static str, String) {
    match error {
        ApiError::MissingApiKey => (
            CODE_PROVIDER_AUTH,
            "no credential available — set ANTHROPIC_API_KEY or ANTHROPIC_AUTH_TOKEN".to_string(),
        ),
        ApiError::MissingProviderKey { env_hint } => (
            CODE_PROVIDER_AUTH,
            format!("no credential available — set {env_hint}"),
        ),
        ApiError::MissingCodexAuth => (
            CODE_PROVIDER_AUTH,
            "no ChatGPT/Codex subscription auth — run `chela login codex`".to_string(),
        ),
        // Unreachable from `run_one_shot` since chela#103 M4: startup resolves from the
        // environment only, so no stored token is loaded and none can be found expired. Kept
        // because the variant is still produced by `resolve_saved_oauth_token`, and left
        // pointing at `chela login` because that IS the path it describes. Tracked as an
        // exit-code residual on chela#116.
        ApiError::ExpiredOAuthToken => (
            CODE_PROVIDER_AUTH,
            "saved claude-sub token is expired and has no refresh token — run `chela login`"
                .to_string(),
        ),
        // A stored credential that will not parse, or a store that will not open. `Io` covers
        // permission-denied and the parse failures the credential reader converts to
        // `InvalidData`; `Json` covers a malformed token payload.
        //
        // Also unreachable from `run_one_shot` since M4, for the same reason as the arm above —
        // startup opens no store, so no store can fail to open. Reached from `chela login` and
        // `resolve_saved_oauth_token`, which is why the wording still describes a store.
        ApiError::Io(_) | ApiError::Json(_) => (
            CODE_CREDENTIAL_UNREADABLE,
            format!("credential store could not be read: {error}"),
        ),
        // A credential env var that is set but not valid unicode. Same operator action as a
        // broken store — repair the source — which is why the code is not named for the
        // store specifically. Putting this under `provider_auth` would tell an automated
        // caller to log in, which would not fix it.
        ApiError::InvalidApiKeyEnv(_) => (
            CODE_CREDENTIAL_UNREADABLE,
            format!("credential environment variable could not be read: {error}"),
        ),
        // Not an auth fault and not a credential fault: the credential may be perfectly
        // good, and the operator action is to fix the endpoint, not to log in again.
        ApiError::InvalidBaseUrl(_) => (
            CODE_PROVIDER_UNREACHABLE,
            format!("{error} — unset it to use the default endpoint"),
        ),
        // REACHABILITY IS NOT AN AUTH FAULT. `Http` covers connection-refused, DNS failure,
        // TLS failure — and the token-exchange timeout added earlier in this same review
        // round. It reaches here on a normal startup: an expired-but-refreshable OAuth token
        // triggers `refresh_oauth_token`, whose `.send()` maps every reqwest error to `Http`.
        //
        // Under the catch-all that told an operator with a down network to run `chela login`,
        // which cannot fix it. The three operator actions are distinct — obtain a credential,
        // repair a credential, or restore connectivity — so they need distinct codes.
        //
        // Worth recording HOW this surfaced: before the timeout fix, this call hung, so the
        // misclassification was unreachable. Making the call fail fast walked it straight
        // into this gap. Two independently-correct fixes; the defect is emergent from their
        // interaction, and neither could have been caught reviewing either fix alone.
        ApiError::Http(_) => (
            CODE_PROVIDER_UNREACHABLE,
            format!("could not reach the provider: {error} — check connectivity and retry"),
        ),
        other => (CODE_PROVIDER_AUTH, format!("provider auth failed: {other}")),
    }
}

#[cfg(test)]
mod tests {
    use super::{ApiError, EnvVarProblem};
    use std::env::VarError;
    use std::ffi::OsString;

    #[test]
    fn non_unicode_env_value_is_never_echoed() {
        // Regression for PR #20 review R2-L1: VarError::NotUnicode carries the raw value
        // and both its Display and Debug print it, so a token with non-UTF-8 bytes leaked
        // through the error path.
        const SECRET: &str = "sk-ant-SUPERSECRET-do-not-print";
        let error = ApiError::from(VarError::NotUnicode(OsString::from(SECRET)));

        let displayed = error.to_string();
        let debugged = format!("{error:?}");

        assert!(
            !displayed.contains(SECRET),
            "leaked via Display: {displayed}"
        );
        assert!(!debugged.contains(SECRET), "leaked via Debug: {debugged}");
        assert!(displayed.contains("value withheld"), "{displayed}");
        assert!(matches!(
            error,
            ApiError::InvalidApiKeyEnv(EnvVarProblem::NotUnicode)
        ));
    }

    #[test]
    fn missing_env_var_still_reports_usefully() {
        let error = ApiError::from(VarError::NotPresent);
        assert!(error.to_string().contains("not set"), "{error}");
    }

    // ---- chela#378: transport-class errors are retryable ----

    /// A body-decode failure (`error decoding response body`) is the error
    /// that wiped a multi-turn session in the issue's reproduction. It must
    /// classify as retryable so the mapping site marks the RuntimeError
    /// transient and the interactive loop preserves the conversation.
    ///
    /// Built through a real reqwest::Error because the type has no public
    /// constructor: a loopback socket that closes mid-body produces exactly
    /// the body/decode kind the live incident did.
    #[test]
    fn body_decode_http_error_is_retryable() {
        use std::io::{Read, Write};
        use std::net::TcpListener;

        let listener = TcpListener::bind(("127.0.0.1", 0)).expect("bind");
        let port = listener.local_addr().expect("addr").port();
        // Accept, answer with headers + a Content-Length larger than the body
        // we send, then close — the client's body read fails mid-decode.
        let truncate = std::thread::spawn(move || {
            if let Ok((mut stream, _)) = listener.accept() {
                let mut buffer = [0_u8; 1024];
                let _ = stream.read(&mut buffer);
                let _ = stream.write_all(b"HTTP/1.1 200 OK\r\ncontent-length: 64\r\n\r\nshort");
                let _ = stream.flush();
            }
        });

        let client = reqwest::Client::new();
        let runtime = tokio::runtime::Runtime::new().expect("runtime");
        let result = runtime.block_on(async {
            let response = client
                .get(format!("http://127.0.0.1:{port}/truncated"))
                .send()
                .await
                .expect("send should succeed (headers arrived)");
            response.text().await
        });
        drop(truncate);

        let error: ApiError = result
            .expect_err("body read must fail — connection closed mid-body")
            .into();
        assert!(matches!(error, ApiError::Http(_)), "got: {error:?}");
        assert!(
            error.is_retryable(),
            "a body-decode failure is transport-class and must be retryable: {error}"
        );
    }

    /// `RetriesExhausted` delegates to its last error, so exhausting retries
    /// over body-decode faults stays retryable-transitive (plan risk table).
    #[test]
    fn retries_exhausted_over_body_decode_is_retryable() {
        let inner = ApiError::InvalidSseFrame("truncated event payload");
        let wrapped = ApiError::RetriesExhausted {
            attempts: 3,
            last_error: Box::new(inner),
            provider: None,
        };
        assert!(wrapped.is_retryable());
    }

    /// chela#378: `InvalidSseFrame` is only constructed for wire-level frame
    /// corruption (a truncated or mangled event) — parser decisions the code
    /// understands (unsupported event type) are DROPPED at the parse site,
    /// not raised as this variant. So the class is retryable.
    #[test]
    fn invalid_sse_frame_is_retryable() {
        assert!(ApiError::InvalidSseFrame("truncated data payload").is_retryable());
    }

    /// Auth failures stay non-retryable — the anchor of the classification.
    #[test]
    fn auth_error_stays_non_retryable() {
        assert!(!ApiError::Auth("expired token".to_string()).is_retryable());
    }

    /// Server-reported retryable statuses stay retryable (regression guard
    /// for the match-arm reshuffle).
    #[test]
    fn server_reported_retryable_stays_retryable() {
        let error = ApiError::Api {
            status: reqwest::StatusCode::BAD_GATEWAY,
            error_type: None,
            message: None,
            body: String::new(),
            retryable: true,
            provider: None,
        };
        assert!(error.is_retryable());
    }

    #[test]
    fn provider_label_appears_in_display() {
        let error = ApiError::Api {
            status: reqwest::StatusCode::TOO_MANY_REQUESTS,
            error_type: Some("rate_limit_error".to_string()),
            message: Some("rate limited".to_string()),
            body: String::new(),
            retryable: true,
            provider: Some("zai".to_string()),
        };
        let displayed = error.to_string();
        assert!(
            displayed.starts_with("zai returned"),
            "expected provider label in display: {displayed}"
        );
        assert!(!displayed.contains("anthropic"), "{displayed}");
    }

    #[test]
    fn missing_provider_falls_back_to_generic_api() {
        let error = ApiError::Api {
            status: reqwest::StatusCode::BAD_GATEWAY,
            error_type: None,
            message: None,
            body: "upstream error".to_string(),
            retryable: true,
            provider: None,
        };
        let displayed = error.to_string();
        assert!(
            displayed.starts_with("api returned"),
            "expected 'api' fallback: {displayed}"
        );
    }

    #[test]
    fn retries_exhausted_carries_provider_label() {
        let inner = ApiError::Api {
            status: reqwest::StatusCode::TOO_MANY_REQUESTS,
            error_type: None,
            message: None,
            body: String::new(),
            retryable: true,
            provider: Some("codex".to_string()),
        };
        let error = ApiError::RetriesExhausted {
            attempts: 3,
            last_error: Box::new(inner),
            provider: Some("codex".to_string()),
        };
        let displayed = error.to_string();
        assert!(
            displayed.starts_with("codex failed after 3 attempts"),
            "expected provider in retries wrapper: {displayed}"
        );
        assert!(
            displayed.contains("codex returned"),
            "inner error should also show provider: {displayed}"
        );
    }
}
