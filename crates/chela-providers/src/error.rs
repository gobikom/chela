use std::env::VarError;
use std::fmt::{Display, Formatter};
use std::io::Write;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use chela_rpc::tls::render_send_error;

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

/// Why a base-URL override was rejected (chela#31 item 4, chela#1251).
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

/// Rate-limit signal captured from a provider error response (chela#882).
///
/// Bundled into one field so every `ApiError::Api` construction site that
/// doesn't parse these (OAuth login, codex auth-store refresh — never on
/// a live turn path) needs exactly one new line (`RateLimitInfo::default()`)
/// instead of two.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RateLimitInfo {
    /// The provider's machine-readable error code (e.g. z.ai `"1302"`), if
    /// the body carried one — regardless of class (rate limit, quota,
    /// balance). `None` when the body had no such field or failed to parse.
    pub code: Option<String>,
    /// The provider's `Retry-After` hint, captured from the response
    /// headers before the body is consumed. `None` means no header was
    /// present, or it could not be parsed as integer-seconds or an
    /// IMF-fixdate value.
    pub retry_after: Option<Duration>,
}

#[derive(Debug)]
pub enum ApiError {
    PaidBudget(
        chela_context::paid_budget::BudgetError,
        Option<std::path::PathBuf>,
        Option<Box<ApiError>>,
    ),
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
    /// A base-URL override was set to something a credential must not be sent to.
    ///
    /// The `&'static str` is the environment variable that was refused
    /// (`ANTHROPIC_BASE_URL`, `GROK_SUB_BASE_URL`, or `CHATGPT_CODEX_BASE_URL`).
    /// Rejected rather than silently replaced with the default: a fallback hides a
    /// misconfigured or hostile value, and the operator cannot then tell which host the
    /// credential went to. The refused value is not stored.
    InvalidBaseUrl(&'static str, BaseUrlProblem),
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
        /// Rate-limit signal (chela#882). Zero-value (`RateLimitInfo::default()`)
        /// at every construction site that doesn't parse it. Boxed: clippy's
        /// `result_large_err` flags `ApiError` otherwise (this variant is
        /// already the largest; one more inline field crosses the threshold).
        rate_limit: Box<RateLimitInfo>,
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
    /// chela#920 R1 M1: a value chela itself generated failed HTTP header
    /// validation — a client-side defect, never a credential problem
    /// (deliberately not `Auth`, which would send the operator to fix auth
    /// for a key-format bug; the key is non-secret so the cause is named).
    InvalidRequestHeader {
        header: &'static str,
        reason: String,
    },
    BackoffOverflow {
        attempt: u32,
        base_delay: Duration,
    },
    /// chela#1239: headers missed the attempt deadline. Retryable; the body was never read.
    AttemptDeadline,
}

fn is_credit_refusal(
    status: reqwest::StatusCode,
    message: Option<&str>,
    body: &str,
    provider: Option<&str>,
) -> bool {
    // DeepSeek documents HTTP 402 as "Insufficient Balance"; OpenCode proxies it. For those
    // labels the status alone is the signal, so no body text is guessed at.
    if status.as_u16() == 402 && matches!(provider, Some("deepseek" | "opencode")) {
        return true;
    }
    if !matches!(status.as_u16(), 400 | 402) {
        return false;
    }
    if let Ok(json) = serde_json::from_str::<serde_json::Value>(body) {
        if let Some(kind) = json.get("error").and_then(|error| error.get("type")) {
            if !matches!(
                kind.as_str(),
                Some("invalid_request_error" | "billing_error")
            ) {
                return false;
            }
        }
    }
    message.is_some_and(low_credit) || low_credit(body)
}

fn low_credit(text: &str) -> bool {
    text.to_ascii_lowercase()
        .contains("credit balance is too low")
}

/// chela#1275: a credit-balance body whose `error.type` is unexpected is not a credit refusal
/// (see `is_credit_refusal`). Returns the type to log, so the demotion is visible.
fn credit_demotion(
    status: reqwest::StatusCode,
    body: &str,
    provider: Option<&str>,
) -> Option<String> {
    // A deepseek/opencode 402 is a credit refusal by status alone.
    if status.as_u16() == 402 && matches!(provider, Some("deepseek" | "opencode")) {
        return None;
    }
    if !matches!(status.as_u16(), 400 | 402) || !low_credit(body) {
        return None;
    }
    let json: serde_json::Value = serde_json::from_str(body).ok()?;
    let kind = json.get("error")?.get("type")?;
    if matches!(
        kind.as_str(),
        Some("invalid_request_error" | "billing_error")
    ) {
        return None;
    }
    // Provider-controlled: log only a short identifier, never free text.
    Some(match kind.as_str() {
        Some(s)
            if !s.is_empty()
                && s.len() <= 64
                && s.bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-')) =>
        {
            s.to_owned()
        }
        _ => "<non-identifier>".to_owned(),
    })
}

impl ApiError {
    /// A provider explicitly refused the request because its account is out of credit.
    #[must_use]
    pub fn is_credits_exhausted(&self) -> bool {
        match self {
            Self::Api {
                status,
                message,
                body,
                provider,
                ..
            } => is_credit_refusal(*status, message.as_deref(), body, provider.as_deref()),
            Self::RetriesExhausted { last_error, .. } => last_error.is_credits_exhausted(),
            _ => false,
        }
    }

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
            Self::Api { retryable, .. } => *retryable && !self.is_credits_exhausted(),
            Self::RetriesExhausted { last_error, .. } => last_error.is_retryable(),
            Self::InvalidSseFrame(_) | Self::StreamError { .. } | Self::AttemptDeadline => true,
            Self::PaidBudget(..)
            | Self::MissingApiKey
            | Self::MissingProviderKey { .. }
            | Self::MissingCodexAuth
            | Self::ExpiredOAuthToken
            | Self::Auth(_)
            | Self::InvalidApiKeyEnv(_)
            | Self::InvalidBaseUrl(_, _)
            | Self::Io(_)
            | Self::Json(_)
            | Self::InvalidRequestHeader { .. }
            | Self::BackoffOverflow { .. } => false,
        }
    }

    /// Whether this error should be retried under the rate-limit policy
    /// (chela#882, Invariant): HTTP 429, OR a z.ai `1302` body on another
    /// status — EXCLUDING a quota/balance code or message (z.ai `1113`,
    /// `1301`, or any body saying "quota", "balance" or "usage limit"),
    /// which keeps today's handling unchanged. Checked once, here, so every
    /// `ApiError → RuntimeError` mapping site agrees — the same
    /// single-source-of-truth shape as [`Self::is_retryable`] (chela#378).
    #[must_use]
    pub fn is_rate_limited(&self) -> bool {
        match self {
            Self::Api {
                status,
                message,
                body,
                rate_limit,
                ..
            } => {
                if is_quota_or_balance(rate_limit.code.as_deref(), message.as_deref(), body) {
                    return false;
                }
                *status == reqwest::StatusCode::TOO_MANY_REQUESTS
                    || rate_limit.code.as_deref() == Some("1302")
            }
            Self::RetriesExhausted { last_error, .. } => last_error.is_rate_limited(),
            _ => false,
        }
    }

    /// chela#927: a 401 whose body says `error.code == "token_expired"` — the
    /// server rejected the access token itself, so only a DIFFERENT credential
    /// can fix it (a retry with the same token is guaranteed to fail).
    #[must_use]
    pub fn is_token_expired(&self) -> bool {
        match self {
            Self::Api {
                status, rate_limit, ..
            } => {
                *status == reqwest::StatusCode::UNAUTHORIZED
                    && rate_limit.code.as_deref() == Some("token_expired")
            }
            Self::RetriesExhausted { last_error, .. } => last_error.is_token_expired(),
            _ => false,
        }
    }

    /// chela#1309: the provider says the model does not exist, is retired or is not on the plan.
    /// Typed fields only, never message text: Anthropic 404 `not_found_error` (provider
    /// `anthropic` only); `code`
    /// `model_not_found` (OpenAI-compatible and Responses clients); z.ai `1211`; never on a 5xx.
    #[must_use]
    pub fn is_model_unavailable(&self) -> bool {
        match self {
            Self::Api {
                status,
                error_type,
                provider,
                rate_limit,
                ..
            } => {
                // A 5xx is a server error first (transient), whatever code it carries.
                let code = rate_limit
                    .code
                    .as_deref()
                    .filter(|_| !status.is_server_error());
                let anthropic = provider.as_deref() == Some("anthropic");
                (anthropic
                    && status.as_u16() == 404
                    && error_type.as_deref() == Some("not_found_error"))
                    || code == Some("model_not_found")
                    || (provider.as_deref() == Some("zai") && code == Some("1211"))
            }
            Self::RetriesExhausted { last_error, .. } => last_error.is_model_unavailable(),
            _ => false,
        }
    }

    /// The provider's `Retry-After` hint, if [`Self::is_rate_limited`]
    /// captured one. `None` for every other error, and for a rate-limited
    /// one with no usable header.
    #[must_use]
    pub fn retry_after(&self) -> Option<Duration> {
        match self {
            Self::Api { rate_limit, .. } => rate_limit.retry_after,
            Self::RetriesExhausted { last_error, .. } => last_error.retry_after(),
            _ => None,
        }
    }
}

/// Whether a provider error's code/message/body identifies a quota or
/// balance exhaustion rather than a transient rate limit (chela#882 plan,
/// measured against z.ai's `1113`/`1301` codes). `message` falls back to
/// `body` when absent. The "usage limit" phrase is a deliberate extension
/// beyond the plan's literal code list, for real future traffic carrying a
/// code this classifier has not seen yet (chela#767 established "usage
/// limit reached" as z.ai's quota-exhaustion wording) — documented in the
/// PR, not a test-preservation hack: every existing regression test for
/// this case constructs its error below the `ApiError` boundary entirely.
#[must_use]
pub(crate) fn is_quota_or_balance(code: Option<&str>, message: Option<&str>, body: &str) -> bool {
    if matches!(code, Some("1113") | Some("1301")) {
        return true;
    }
    let text = message.unwrap_or(body).to_lowercase();
    text.contains("quota") || text.contains("balance") || text.contains("usage limit")
}

/// Parse a `Retry-After` header value (chela#882): integer seconds, or an
/// HTTP-date in the RFC 7231 §7.1.3 preferred IMF-fixdate form (the
/// obsolete RFC 850 and asctime forms are not supported — a deliberate
/// narrowing, since no provider this client talks to emits them, and
/// `Cargo.lock` has no `httpdate`-equivalent crate to lean on instead).
/// An unparseable value returns `None` so the caller falls back to its own
/// backoff schedule; a date already in the past returns `Some(Duration::ZERO)`
/// (due now) rather than `None` (no information at all).
#[must_use]
pub fn parse_retry_after(value: &str, now: SystemTime) -> Option<Duration> {
    let trimmed = value.trim();
    if let Ok(seconds) = trimmed.parse::<u64>() {
        return Some(Duration::from_secs(seconds));
    }
    let when = parse_imf_fixdate(trimmed)?;
    Some(when.duration_since(now).unwrap_or(Duration::ZERO))
}

/// Parse an IMF-fixdate (e.g. `"Sun, 06 Nov 1994 08:49:37 GMT"`). See
/// [`parse_retry_after`] for why only this one HTTP-date form is supported.
fn parse_imf_fixdate(value: &str) -> Option<SystemTime> {
    let (_weekday, rest) = value.split_once(", ")?;
    let mut parts = rest.split(' ');
    let day: i64 = parts.next()?.parse().ok()?;
    let month = month_number(parts.next()?)?;
    let year: i64 = parts.next()?.parse().ok()?;
    let time = parts.next()?;
    let zone = parts.next()?;
    if parts.next().is_some() || zone != "GMT" {
        return None;
    }
    let mut time_parts = time.split(':');
    let hour: i64 = time_parts.next()?.parse().ok()?;
    let minute: i64 = time_parts.next()?.parse().ok()?;
    let second: i64 = time_parts.next()?.parse().ok()?;
    if time_parts.next().is_some() {
        return None;
    }
    // chela#882 PR-A fix (security-reviewer + silent-failure-hunter round 1):
    // this header is attacker-controlled (any provider-configured endpoint),
    // and each field above parses as a plain i64 with no range check. An
    // out-of-range day (e.g. 99) is not "unparseable" by the code above, so
    // it silently reached `days_from_civil` and produced a plausible-looking
    // but WRONG `Duration` instead of the documented `None`; a huge year
    // could overflow the multiplication below outright. Reject every
    // out-of-range field before any date arithmetic runs.
    if !(1..=31).contains(&day)
        || !(0..=23).contains(&hour)
        || !(0..=59).contains(&minute)
        || !(0..=59).contains(&second)
        || !(0..=9999).contains(&year)
    {
        return None;
    }
    // chela#882 PR-A review R2 fix (silent-failure-hunter): `1..=31` alone
    // accepts a day that is impossible for its own month (e.g. "30 Feb",
    // "31 Apr") — `days_from_civil` has no further validation and silently
    // rolls such a date over into the next month, the exact "wrong Duration
    // instead of None" failure the round 1 fix above was meant to close, now
    // recurring on the day-vs-month slice that range check doesn't cover.
    if day > days_in_month(year, month) {
        return None;
    }
    let days = days_from_civil(year, month, day)?;
    let time_of_day = hour
        .checked_mul(3600)?
        .checked_add(minute.checked_mul(60)?)?
        .checked_add(second)?;
    let seconds = days.checked_mul(86_400)?.checked_add(time_of_day)?;
    if seconds < 0 {
        return None;
    }
    Some(UNIX_EPOCH + Duration::from_secs(seconds as u64))
}

/// Days in `month` (1-12) of the proleptic-Gregorian `year`, for rejecting a
/// calendar-impossible day (e.g. "30 Feb") before [`days_from_civil`] runs.
/// Callers already bound `month` to `1..=12` via [`month_number`]; an
/// out-of-range `month` here would be a caller bug, not attacker input.
fn days_in_month(year: i64, month: i64) -> i64 {
    match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 => {
            let is_leap = year % 4 == 0 && (year % 100 != 0 || year % 400 == 0);
            if is_leap {
                29
            } else {
                28
            }
        }
        _ => 0,
    }
}

fn month_number(name: &str) -> Option<i64> {
    const MONTHS: [&str; 12] = [
        "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
    ];
    MONTHS
        .iter()
        .position(|candidate| *candidate == name)
        .map(|index| index as i64 + 1)
}

/// Days since the Unix epoch for a proleptic-Gregorian (year, month, day),
/// via Howard Hinnant's `days_from_civil` algorithm — hand-rolled rather
/// than adding a date-handling crate, since this is the only date math
/// [`parse_imf_fixdate`] needs. `None` on overflow; callers already bound
/// `year`/`month`/`day` before calling this, so overflow should not occur in
/// practice — checked arithmetic throughout is defense in depth for an
/// attacker-controlled input, per the rest of this module (chela#882 round 1).
fn days_from_civil(year: i64, month: i64, day: i64) -> Option<i64> {
    let y = if month <= 2 { year - 1 } else { year };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400; // [0, 399]
    let mp = (month + 9) % 12; // [0, 11]
    let doy = (153 * mp + 2) / 5 + day - 1; // [0, 365]
    let doe = yoe
        .checked_mul(365)?
        .checked_add(yoe / 4)?
        .checked_sub(yoe / 100)?
        .checked_add(doy)?; // [0, 146096]
    era.checked_mul(146_097)?
        .checked_add(doe)?
        .checked_sub(719_468)
}

/// Extract and parse a `Retry-After` header (chela#882) from response
/// headers. Call this BEFORE consuming the response body (`.text()` /
/// `.bytes_stream()` takes `self` and the headers are gone after).
#[must_use]
pub fn retry_after_from_headers(headers: &reqwest::header::HeaderMap) -> Option<Duration> {
    let value = headers.get(reqwest::header::RETRY_AFTER)?.to_str().ok()?;
    parse_retry_after(value, SystemTime::now())
}

/// Read a non-success response's body for error classification (chela#901).
///
/// A decode failure used to become an EMPTY body, which starved
/// `parse_error_code` and the message parsers and looked exactly like a
/// provider that sent nothing. The failure is now visible twice: a
/// best-effort stderr warning, and a body text that names it, so the
/// resulting `ApiError` carries the decode error instead of `""`. The status
/// classification (429, 401, ...) is unaffected — it never read the body.
///
/// chela#1263: at most [`ERROR_BODY_CAP`] bytes are kept (see [`read_capped`]).
pub async fn read_error_body(response: reqwest::Response) -> String {
    read_error_body_with_hold(response, None, None).await
}

/// The most error-body bytes kept; the rest is not read and the text is marked as cut.
const ERROR_BODY_CAP: usize = 64 * 1024;

/// Keep up to [`ERROR_BODY_CAP`] bytes, decoded as UTF-8 (lossy, so a character split at
/// the cut becomes U+FFFD), marked when cut. Reading stops after the chunk that crosses the
/// cap, so at most one chunk more is buffered.
async fn read_capped(mut response: reqwest::Response) -> Result<String, reqwest::Error> {
    let mut bytes = Vec::new();
    while let Some(chunk) = response.chunk().await? {
        bytes.extend_from_slice(&chunk);
        if bytes.len() > ERROR_BODY_CAP {
            bytes.truncate(ERROR_BODY_CAP);
            let text = String::from_utf8_lossy(&bytes);
            return Ok(format!(
                "{text}…[error body truncated at {ERROR_BODY_CAP} bytes]"
            ));
        }
    }
    Ok(String::from_utf8_lossy(&bytes).into_owned())
}

pub(crate) async fn read_error_body_with_hold(
    response: reqwest::Response,
    hold: Option<crate::paid_send::Hold>,
    provider: Option<&str>,
) -> String {
    let status = response.status();
    match read_capped(response).await {
        Ok(body) => {
            if let Some(kind) = credit_demotion(status, &body, provider) {
                let _ = writeln!(
                    std::io::stderr(),
                    "[chela] WARNING: HTTP {} credit-balance text with error.type {kind:?}; not treated as credits_exhausted",
                    status.as_u16()
                );
            }
            if let Some(hold) = hold.filter(|_| {
                matches!(status.as_u16(), 400 | 401 | 403 | 404 | 413 | 422 | 429)
                    || is_credit_refusal(status, None, &body, provider)
            }) {
                hold.settle(chela_context::paid_budget::Settlement::KnownUnbilled);
            }
            body
        }
        Err(decode_error) => {
            let text = format!("<undecodable {status} response body: {decode_error}>");
            let _ = writeln!(std::io::stderr(), "[chela] WARNING: {text}");
            text
        }
    }
}

/// Parse a provider error body's `error.code` field (chela#882), accepting
/// either a JSON string or number — z.ai and OpenAI-compatible providers
/// are not consistent about which. `None` on any shape mismatch or parse
/// failure; this is a best-effort signal, not a required one.
#[must_use]
pub fn parse_error_code(body: &str) -> Option<String> {
    #[derive(serde::Deserialize)]
    struct Envelope {
        error: Option<ErrorBody>,
    }
    #[derive(serde::Deserialize)]
    struct ErrorBody {
        code: Option<serde_json::Value>,
    }
    let envelope: Envelope = serde_json::from_str(body).ok()?;
    match envelope.error?.code? {
        serde_json::Value::String(code) => Some(code),
        serde_json::Value::Number(code) => Some(code.to_string()),
        _ => None,
    }
}

/// The most characters of a body's message that `Display` shows.
const BODY_MESSAGE_MAX: usize = 300;

/// chela#464: the message of a JSON error body (`error.message`, then `detail`, then
/// `message`) for `Display`. It is provider-controlled text, so the shared scrub runs twice:
/// on the body as it was shown before, so that what it masked there stays masked however
/// the JSON spelled it, and on the decoded message (one line, no control or bidi character,
/// key shapes masked). Only then is it cut to [`BODY_MESSAGE_MAX`] characters, so a cut
/// never leaves part of a key unmasked. `None` when the scrubbed body is not JSON or has no
/// such text: the body is then shown as before.
fn body_message(body: &str) -> Option<String> {
    use chela_transport::scrub::scrub_one_line;
    let json: serde_json::Value = serde_json::from_str(&scrub_one_line(body)).ok()?;
    let fields = [
        json.pointer("/error/message"),
        json.get("detail"),
        json.get("message"),
    ];
    let line = fields.into_iter().flatten().find_map(|value| {
        let line = scrub_one_line(value.as_str()?);
        let line = line.split_whitespace().collect::<Vec<_>>().join(" ");
        (!line.is_empty()).then_some(line)
    })?;
    Some(match line.char_indices().nth(BODY_MESSAGE_MAX) {
        Some((cut, _)) => format!("{}…", line[..cut].trim_end()),
        None => line,
    })
}

impl Display for ApiError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            // Deliberately embeds the cause: the runtime flattens errors with to_string(),
            // so chain walkers (source()) may show it a second time.
            Self::PaidBudget(error, path, cause) => {
                write!(f, "paid call refused: {error}")?;
                if let Some(path) = path {
                    write!(f, " ({})", path.display())?;
                }
                if let Some(cause) = cause {
                    write!(f, "; previous attempt: {cause}")?;
                }
                Ok(())
            }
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
            // Fixed text, no prefix: the reload line must not carry a token or a URL.
            Self::Auth(message)
                if message == crate::login_grok::GROK_REFRESH_FAILED
                    || message == crate::login_grok::GROK_REFRESH_NOT_SAVED =>
            {
                f.write_str(message)
            }
            Self::Auth(message) => write!(f, "auth error: {message}"),
            Self::InvalidApiKeyEnv(error) => {
                write!(
                    f,
                    "failed to read ANTHROPIC_AUTH_TOKEN / ANTHROPIC_API_KEY: {error}"
                )
            }
            Self::InvalidBaseUrl(var, problem) => write!(f, "{var} rejected: {problem}"),
            // chela-app and fallback.rs match this prefix: the cause is only appended (chela#402).
            Self::Http(error) => write!(f, "http error: {}", render_send_error(error)),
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
                    _ => {
                        let raw = format!("{label} returned {status}: {body}");
                        let signals = crate::fallback::text_signals;
                        // chela#464: the body's own message, unless a retry decision reads
                        // the two texts differently; then the body is shown as before.
                        let short = body_message(body)
                            .map(|message| format!("{label} returned {status}: {message}"))
                            .filter(|short| signals(short) == signals(&raw));
                        f.write_str(short.as_deref().unwrap_or(&raw))
                    }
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
            Self::InvalidRequestHeader { header, reason } => {
                write!(f, "invalid request header {header}: {reason}")
            }
            Self::BackoffOverflow {
                attempt,
                base_delay,
            } => write!(
                f,
                "retry backoff overflowed on attempt {attempt} with base delay {base_delay:?}"
            ),
            Self::AttemptDeadline => f.write_str("no response headers before the attempt deadline"),
        }
    }
}

/// Bound the headers future. `None` is unbounded. A timeout is the error recorded in
/// `stalled` (headers arrived, the error body did not), else [`ApiError::AttemptDeadline`].
/// The client sets `stalled` only while it reads a non-success body and clears it after a
/// full read, so a stale value never answers a later attempt's header timeout.
pub(crate) async fn bound_response_headers<T>(
    deadline: Option<std::time::Instant>,
    stalled: &std::sync::Mutex<Option<ApiError>>,
    fut: impl std::future::Future<Output = Result<T, ApiError>>,
) -> Result<T, ApiError> {
    let ran = if let Some(deadline) = deadline {
        match tokio::time::timeout_at(deadline.into(), fut).await {
            Ok(result) => result,
            Err(_) => {
                let recorded = stalled.lock().ok().and_then(|mut slot| slot.take());
                return Err(recorded.unwrap_or(ApiError::AttemptDeadline));
            }
        }
    } else {
        fut.await
    };
    ran
}

/// chela#1263: the error a non-success response stands for when its body missed the
/// attempt deadline: status, `Retry-After` and auth/rate-limit class kept, the body named
/// as unread. Never `retryable`: like [`ApiError::AttemptDeadline`], the attempt used its
/// whole deadline, and a transient mapping would open a new budget (chela#1239).
pub(crate) fn stalled_body_error(
    status: reqwest::StatusCode,
    retry_after: Option<Duration>,
    provider: Option<&str>,
    code: Option<String>,
) -> ApiError {
    ApiError::Api {
        status,
        error_type: None,
        message: None,
        body: format!("<{status} error body not read before the attempt deadline>"),
        retryable: false,
        provider: provider.map(String::from),
        rate_limit: Box::new(RateLimitInfo { code, retry_after }),
    }
}

impl std::error::Error for ApiError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::PaidBudget(_, _, Some(cause)) => Some(cause.as_ref()),
            _ => None,
        }
    }
}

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
        // Not a store that failed to open. Before `Io`, which is every unreadable credential.
        _ if crate::login_grok::grok_refresh_not_saved(error) => (
            CODE_PROVIDER_AUTH,
            crate::login_grok::GROK_REFRESH_NOT_SAVED.to_string(),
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
        ApiError::InvalidBaseUrl(_, _) => (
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
        // Grok 2xx body unreadable or not JSON: a refresh failure, not a store read.
        _ if crate::login_grok::grok_refresh_failure(error) => (
            CODE_PROVIDER_UNREACHABLE,
            crate::login_grok::GROK_REFRESH_FAILED.to_string(),
        ),
        other => (CODE_PROVIDER_AUTH, format!("provider auth failed: {other}")),
    }
}

#[cfg(test)]
mod tests {
    use super::{
        credit_demotion, parse_error_code, parse_retry_after, ApiError, EnvVarProblem,
        RateLimitInfo,
    };
    use std::env::VarError;
    use std::ffi::OsString;
    use std::time::{Duration, SystemTime};

    #[test]
    fn credit_demotion_names_only_unexpected_types() {
        use reqwest::StatusCode as S;
        let body = |kind: &str| {
            serde_json::json!({"type":"error","error":{"type":kind,"message":"Your credit balance is too low"}})
                .to_string()
        };
        assert_eq!(
            credit_demotion(S::BAD_REQUEST, &body("overloaded_error"), Some("anthropic"))
                .as_deref(),
            Some("overloaded_error")
        );
        assert_eq!(
            credit_demotion(S::PAYMENT_REQUIRED, &body("server_error"), None).as_deref(),
            Some("server_error")
        );
        assert_eq!(
            credit_demotion(S::BAD_REQUEST, &body("invalid_request_error"), None),
            None
        );
        assert_eq!(
            credit_demotion(S::BAD_REQUEST, &body("billing_error"), None),
            None
        );
        assert_eq!(
            credit_demotion(S::TOO_MANY_REQUESTS, &body("overloaded_error"), None),
            None
        );
        assert_eq!(
            credit_demotion(
                S::BAD_REQUEST,
                r#"{"error":{"type":"x","message":"prompt is too long"}}"#,
                None
            ),
            None
        );
        assert_eq!(
            credit_demotion(S::BAD_REQUEST, "credit balance is too low", None),
            None,
            "not JSON: is_credit_refusal already accepts it"
        );
        assert_eq!(
            credit_demotion(S::PAYMENT_REQUIRED, &body("server_error"), Some("deepseek")),
            None,
            "402 by status"
        );
        assert_eq!(
            credit_demotion(S::BAD_REQUEST, &body("bad type\nsk-ant-SECRET"), None).as_deref(),
            Some("<non-identifier>")
        );
    }

    /// The helper and the classifier must agree: whenever `credit_demotion` fires,
    /// `is_credit_refusal` is false, and whenever it stays quiet on a credit body it may be true.
    #[test]
    fn credit_demotion_agrees_with_the_classifier() {
        let text = "Your credit balance is too low";
        let body = |kind: &str| {
            serde_json::json!({"type":"error","error":{"type":kind,"message":text}}).to_string()
        };
        let odd = |kind: serde_json::Value| {
            serde_json::json!({"type":"error","error":{"type":kind,"message":text}}).to_string()
        };
        let cases: [(u16, String, Option<&str>); 12] = [
            (400, body("overloaded_error"), Some("anthropic")),
            (402, body("server_error"), None),
            (400, body("invalid_request_error"), None),
            (400, body("billing_error"), None),
            (402, body("server_error"), Some("deepseek")),
            (400, text.to_owned(), None),
            (400, odd(serde_json::json!(5)), None),
            (400, odd(serde_json::json!(null)), None),
            (400, odd(serde_json::json!("")), None),
            (400, odd(serde_json::json!("a".repeat(65))), None),
            (400, odd(serde_json::json!("a.b-c_d")), None),
            (
                400,
                r#"{"error":"credit balance is too low"}"#.to_owned(),
                None,
            ),
        ];
        for (status, body, provider) in cases {
            let status = reqwest::StatusCode::from_u16(status).unwrap();
            let demoted = credit_demotion(status, &body, provider).is_some();
            let err = ApiError::Api {
                status,
                error_type: None,
                message: Some(text.to_owned()),
                body: body.clone(),
                retryable: false,
                provider: provider.map(str::to_owned),
                rate_limit: Box::default(),
            };
            assert_eq!(
                demoted,
                !err.is_credits_exhausted(),
                "{status} {body} {provider:?}"
            );
        }
    }

    #[test]
    fn credits_exhausted_is_status_and_phrase_specific() {
        const SAMPLE: &str = "Your credit balance is too low to access the Anthropic API. Please go to Plans & Billing to upgrade or purchase credits.";
        let api = |status, message: Option<&str>, body: &str| ApiError::Api {
            status: reqwest::StatusCode::from_u16(status).unwrap(),
            error_type: Some("invalid_request_error".into()),
            message: message.map(str::to_owned),
            body: body.into(),
            retryable: true,
            provider: Some("anthropic".into()),
            rate_limit: Box::default(),
        };
        let body = serde_json::json!({ "type": "error", "error": {
            "type": "invalid_request_error", "message": SAMPLE
        }})
        .to_string();
        let exhausted = api(400, Some(SAMPLE), &body);
        assert!(exhausted.is_credits_exhausted());
        assert!(!exhausted.is_retryable());
        assert!(api(402, None, &body.to_ascii_uppercase()).is_credits_exhausted());
        assert!(api(400, Some(SAMPLE), "").is_credits_exhausted());
        let mismatched = body.replace("invalid_request_error", "server_error");
        assert!(!api(400, Some(SAMPLE), &mismatched).is_credits_exhausted());
        assert!(!api(400, Some("prompt is too long"), "").is_credits_exhausted());
        for status in [401, 429] {
            assert!(!api(status, Some(SAMPLE), &body).is_credits_exhausted());
        }
        let wrapped = ApiError::RetriesExhausted {
            attempts: 2,
            provider: Some("anthropic".into()),
            last_error: Box::new(exhausted),
        };
        assert!(wrapped.is_credits_exhausted());
        assert!(!wrapped.is_retryable());
    }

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

    /// chela#901: a truncated error body is surfaced in the body text, not
    /// silently emptied.
    #[test]
    fn undecodable_error_body_is_surfaced_not_emptied() {
        use std::io::{Read, Write};
        use std::net::TcpListener;

        let listener = TcpListener::bind(("127.0.0.1", 0)).expect("bind");
        let port = listener.local_addr().expect("addr").port();
        let server = std::thread::spawn(move || {
            if let Ok((mut stream, _)) = listener.accept() {
                let mut buffer = [0_u8; 1024];
                let _ = stream.read(&mut buffer);
                let _ = stream.write_all(
                    b"HTTP/1.1 429 Too Many Requests\r\ncontent-length: 64\r\n\r\nshort",
                );
                let _ = stream.flush();
            }
        });
        let runtime = tokio::runtime::Runtime::new().expect("runtime");
        let body = runtime.block_on(async {
            let client = chela_rpc::tls::client_builder()
                .no_proxy()
                .build()
                .expect("client");
            let response = client
                .get(format!("http://127.0.0.1:{port}/"))
                .send()
                .await
                .expect("headers arrived");
            super::read_error_body(response).await
        });
        server.join().expect("server");
        assert!(
            body.starts_with("<undecodable 429 Too Many Requests response body:"),
            "{body}"
        );
    }

    /// chela#1263: one loopback 500 with `body` and a correct content-length, read by
    /// `read_error_body`.
    fn read_served_error_body(body: Vec<u8>) -> String {
        use std::io::{Read, Write};
        use std::net::TcpListener;

        let listener = TcpListener::bind(("127.0.0.1", 0)).expect("bind");
        let port = listener.local_addr().expect("addr").port();
        let server = std::thread::spawn(move || {
            if let Ok((mut stream, _)) = listener.accept() {
                let mut buffer = [0_u8; 1024];
                let _ = stream.read(&mut buffer);
                let head = format!(
                    "HTTP/1.1 500 Internal Server Error\r\ncontent-length: {}\r\n\r\n",
                    body.len()
                );
                let _ = stream.write_all(head.as_bytes());
                let _ = stream.write_all(&body);
                let _ = stream.flush();
            }
        });
        let runtime = tokio::runtime::Runtime::new().expect("runtime");
        let text = runtime.block_on(async {
            let response = chela_rpc::tls::client_builder()
                .no_proxy()
                .build()
                .expect("client")
                .get(format!("http://127.0.0.1:{port}/"))
                .send()
                .await
                .expect("headers arrived");
            super::read_error_body(response).await
        });
        server.join().expect("server");
        text
    }

    #[test]
    fn error_body_is_capped_at_64_kib() {
        let body = read_served_error_body(vec![b'x'; 200_000]);
        let want = format!(
            "{}…[error body truncated at 65536 bytes]",
            "x".repeat(65_536)
        );
        assert_eq!(body, want);
    }

    #[test]
    fn error_body_under_the_cap_is_unchanged() {
        assert_eq!(read_served_error_body(b"0123456789".to_vec()), "0123456789");
    }

    #[test]
    fn error_body_exactly_at_the_cap_is_not_marked_truncated() {
        assert_eq!(
            read_served_error_body(vec![b'y'; 65_536]),
            "y".repeat(65_536)
        );
    }

    #[test]
    fn token_expired_code_is_detected() {
        let api = |status: u16, code: Option<&str>| ApiError::Api {
            status: reqwest::StatusCode::from_u16(status).expect("status"),
            error_type: None,
            message: None,
            body: String::new(),
            retryable: false,
            provider: None,
            rate_limit: Box::new(RateLimitInfo {
                code: code.map(str::to_string),
                retry_after: None,
            }),
        };
        assert!(api(401, Some("token_expired")).is_token_expired());
        assert!(!api(401, None).is_token_expired());
        assert!(!api(403, Some("token_expired")).is_token_expired());
        assert!(!api(401, Some("invalid_api_key")).is_token_expired());
        let wrapped = ApiError::RetriesExhausted {
            attempts: 1,
            last_error: Box::new(api(401, Some("token_expired"))),
            provider: None,
        };
        assert!(wrapped.is_token_expired());
    }

    /// chela#1309 table M1-M8, M10, M11 (M9, 401 + code, is pinned at the tools mapping site).
    /// M4 source: z.ai error-code page https://docs.z.ai/api-reference/api-code lists
    /// `1211 | 400 | Unknown Model, please check the model code.` (read 2026-12-10).
    #[test]
    fn model_unavailable_signals_per_provider() {
        let api = |status: u16, error_type: Option<&str>, code: Option<&str>, provider: &str| {
            ApiError::Api {
                status: reqwest::StatusCode::from_u16(status).expect("status"),
                error_type: error_type.map(str::to_string),
                message: Some("model: x not found".to_string()),
                body: r#"{"detail":"The model is not supported"}"#.to_string(),
                retryable: false,
                provider: Some(provider.to_string()),
                rate_limit: Box::new(RateLimitInfo {
                    code: code.map(str::to_string),
                    retry_after: None,
                }),
            }
        };
        let rows = [
            (
                "M1",
                api(404, Some("not_found_error"), None, "anthropic"),
                true,
            ),
            (
                "M2",
                api(404, None, Some("model_not_found"), "openai"),
                true,
            ),
            (
                "M3",
                api(400, None, Some("model_not_found"), "opencode"),
                true,
            ),
            ("M4", api(400, None, Some("1211"), "zai"), true),
            ("M5", api(400, None, Some("1211"), "deepseek"), false),
            ("M6", api(404, None, None, "openai"), false),
            (
                "M7",
                api(400, Some("invalid_request_error"), None, "anthropic"),
                false,
            ),
            (
                "M8",
                ApiError::RetriesExhausted {
                    attempts: 3,
                    last_error: Box::new(api(404, None, Some("model_not_found"), "openai")),
                    provider: Some("openai".to_string()),
                },
                true,
            ),
            ("M10", api(400, None, None, "codex"), false),
            ("M11", api(404, None, Some("model_not_found"), "grok"), true),
            // review r1: a 5xx carrying the code stays a server error (transient), not unavailable.
            (
                "5xx code",
                api(503, None, Some("model_not_found"), "opencode"),
                false,
            ),
            ("5xx 1211", api(500, None, Some("1211"), "zai"), false),
            // tester r1 (Q6): `not_found_error` is the Anthropic signal only.
            (
                "deepseek 404 not_found_error",
                api(404, Some("not_found_error"), None, "deepseek"),
                false,
            ),
            (
                "zai 404 not_found_error",
                api(404, Some("not_found_error"), None, "zai"),
                false,
            ),
            (
                "anthropic 404 not_found_error",
                api(404, Some("not_found_error"), None, "anthropic"),
                true,
            ),
            (
                "not-404 not_found_error",
                api(400, Some("not_found_error"), None, "anthropic"),
                false,
            ),
        ];
        for (row, error, expected) in rows {
            assert_eq!(error.is_model_unavailable(), expected, "{row}");
        }
        assert!(!ApiError::MissingApiKey.is_model_unavailable());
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
    fn http_display_keeps_prefix_under_wrappers() {
        // chela#402: the cause is appended after `http error: error sending request`, so the
        // chela-app and fallback.rs prefix matches still hold under both retry wrappers.
        // The server accepts and drops the connection: a fixed outcome, with no port race.
        let listener = std::net::TcpListener::bind(("127.0.0.1", 0)).expect("bind");
        let port = listener.local_addr().expect("addr").port();
        let server = std::thread::spawn(move || drop(listener.accept()));
        let client = chela_rpc::tls::client_builder()
            .no_proxy()
            .build()
            .expect("client");
        let runtime = tokio::runtime::Runtime::new().expect("runtime");
        let send = runtime
            .block_on(client.get(format!("http://127.0.0.1:{port}/")).send())
            .expect_err("connection dropped");
        server.join().expect("server");
        let http = ApiError::Http(send);
        let text = http.to_string();
        assert!(
            text.starts_with("http error: error sending request"),
            "{text}"
        );
        assert!(
            text.len() > "http error: error sending request".len() + 30,
            "{text}"
        );
        assert!(http.is_retryable());
        let wrapped = ApiError::RetriesExhausted {
            attempts: 3,
            last_error: Box::new(http),
            provider: Some("codex".into()),
        };
        let wrapped_text = wrapped.to_string();
        assert!(
            wrapped_text
                .contains("codex failed after 3 attempts: http error: error sending request"),
            "{wrapped_text}"
        );
        // The kernel's real wrapper, not a hand-built string.
        let exhausted = chela_kernel::RuntimeError::exhausted_retries(
            chela_kernel::RuntimeError::transient(text),
        );
        assert!(
            exhausted
                .to_string()
                .starts_with("retries exhausted: http error: error sending request"),
            "{exhausted}"
        );
    }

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

        let client = chela_rpc::tls::client_builder()
            .build()
            .expect("HTTP client");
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
            rate_limit: Box::new(RateLimitInfo::default()),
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
            rate_limit: Box::new(RateLimitInfo::default()),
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
            rate_limit: Box::new(RateLimitInfo::default()),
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
            rate_limit: Box::new(RateLimitInfo::default()),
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

    // ---- chela#882: rate-limit classification + Retry-After parsing ----

    fn api_error(
        status: reqwest::StatusCode,
        message: Option<&str>,
        body: &str,
        code: Option<&str>,
    ) -> ApiError {
        ApiError::Api {
            status,
            error_type: None,
            message: message.map(str::to_string),
            body: body.to_string(),
            retryable: false,
            provider: Some("zai".to_string()),
            rate_limit: Box::new(RateLimitInfo {
                code: code.map(str::to_string),
                retry_after: None,
            }),
        }
    }

    /// B2: a `1302` body code is rate-limited even on a non-429 status —
    /// z.ai sometimes reports it on a 400.
    #[test]
    fn code_1302_on_non_429_status_is_rate_limited() {
        let error = api_error(
            reqwest::StatusCode::BAD_REQUEST,
            Some("rate limited"),
            "{}",
            Some("1302"),
        );
        assert!(error.is_rate_limited(), "{error:?}");
    }

    /// B3: a `1113` quota/balance code keeps the OLD (non-rate-limit)
    /// handling, even on a 429 status.
    #[test]
    fn quota_code_1113_is_not_rate_limited() {
        let error = api_error(
            reqwest::StatusCode::TOO_MANY_REQUESTS,
            Some("insufficient balance"),
            "{}",
            Some("1113"),
        );
        assert!(!error.is_rate_limited(), "{error:?}");
    }

    /// Plain 429 with no body code is still rate-limited — the common case.
    #[test]
    fn plain_429_with_no_code_is_rate_limited() {
        let error = api_error(reqwest::StatusCode::TOO_MANY_REQUESTS, None, "", None);
        assert!(error.is_rate_limited(), "{error:?}");
    }

    /// A message saying "usage limit" is excluded even on 429 — chela#767's
    /// z.ai quota-exhaustion wording, extended beyond the plan's literal
    /// code list for real future traffic (documented in the PR).
    #[test]
    fn usage_limit_message_is_not_rate_limited() {
        let error = api_error(
            reqwest::StatusCode::TOO_MANY_REQUESTS,
            Some("Usage limit reached for 5 hour"),
            "",
            Some("1308"),
        );
        assert!(!error.is_rate_limited(), "{error:?}");
    }

    /// B5: a `Retry-After: 7` header parses to 7 seconds exactly.
    #[test]
    fn retry_after_seconds_overrides_backoff() {
        let now = SystemTime::now();
        assert_eq!(parse_retry_after("7", now), Some(Duration::from_secs(7)));
    }

    /// B6: an HTTP-date `Retry-After` parses relative to `now`; capping to
    /// `retry_after_max_secs` happens at the L2 policy layer, not here, so
    /// an uncapped far-future date comes back uncapped.
    #[test]
    fn retry_after_http_date_and_cap() {
        let now = SystemTime::now();
        let future = now + Duration::from_secs(900);
        let header = format_imf_fixdate_for_test(future);
        let parsed = parse_retry_after(&header, now).expect("date should parse");
        let delta = parsed.as_secs().abs_diff(900);
        assert!(delta <= 1, "expected ~900s, got {}s", parsed.as_secs());
    }

    /// chela#907: a past HTTP-date `Retry-After` header must parse to
    /// `Duration::ZERO` ("due now"), not `None` — the L2 floor
    /// (`RATE_LIMIT_MIN_WAIT` in `fallback.rs`) only ever sees the
    /// already-parsed `Duration::ZERO`, so proving a genuine past date
    /// actually collapses to zero (rather than being rejected as
    /// unparseable) belongs here, not at the floor layer.
    #[test]
    fn retry_after_past_http_date_returns_zero() {
        let now = SystemTime::now();
        let past = now - Duration::from_secs(3600);
        let header = format_imf_fixdate_for_test(past);
        assert_eq!(parse_retry_after(&header, now), Some(Duration::ZERO));
    }

    /// B7: an unparseable value returns `None` so the caller falls back to
    /// its own backoff schedule.
    #[test]
    fn retry_after_garbage_falls_back_to_backoff() {
        let now = SystemTime::now();
        assert_eq!(parse_retry_after("not-a-duration", now), None);
        assert_eq!(parse_retry_after("", now), None);
    }

    /// chela#882 PR-A review R1 regression (security-reviewer + silent-
    /// failure-hunter): an out-of-range field is not "unparseable" by
    /// `parse_imf_fixdate`'s own field-count/month-name checks, so it used
    /// to reach `days_from_civil` and silently compute a wrong `Duration`
    /// instead of the documented `None`. Each field must now be bounds-
    /// checked before any date arithmetic runs.
    #[test]
    fn retry_after_date_rejects_out_of_range_fields() {
        let now = SystemTime::now();
        // day=99 is not a valid day of any month.
        assert_eq!(
            parse_retry_after("Sun, 99 Nov 1994 08:49:37 GMT", now),
            None
        );
        // hour=25, minute=61, second=99 are all out of range.
        assert_eq!(
            parse_retry_after("Sun, 06 Nov 1994 25:49:37 GMT", now),
            None
        );
        assert_eq!(
            parse_retry_after("Sun, 06 Nov 1994 08:61:37 GMT", now),
            None
        );
        assert_eq!(
            parse_retry_after("Sun, 06 Nov 1994 08:49:99 GMT", now),
            None
        );
        // A year far outside any plausible HTTP date must not reach the
        // multiplication in `days_from_civil` at all.
        assert_eq!(
            parse_retry_after("Sun, 06 Nov 99999999999999 08:49:37 GMT", now),
            None
        );
        // year=12000 is in range for i64 and would not overflow
        // `days_from_civil` on its own — this exercises the `0..=9999` bound
        // itself, not just the overflow guard the extreme case above hits.
        assert_eq!(
            parse_retry_after("Sun, 06 Nov 12000 08:49:37 GMT", now),
            None
        );
    }

    /// chela#882 PR-A review R2 regression (silent-failure-hunter): `day in
    /// 1..=31` alone doesn't reject a day that's impossible for its month —
    /// "30 Feb" and "31 Apr" passed the R1 bounds check and reached
    /// `days_from_civil`, which silently rolled them into the next month
    /// instead of returning `None`. `days_in_month` must reject these before
    /// any date arithmetic runs, including Feb 29 on a non-leap year.
    #[test]
    fn retry_after_date_rejects_impossible_day_for_month() {
        let now = SystemTime::now();
        assert_eq!(
            parse_retry_after("Sun, 30 Feb 1994 08:49:37 GMT", now),
            None
        );
        assert_eq!(
            parse_retry_after("Sun, 31 Apr 1994 08:49:37 GMT", now),
            None
        );
        // 1994 is not a leap year.
        assert_eq!(
            parse_retry_after("Sun, 29 Feb 1994 08:49:37 GMT", now),
            None
        );
        // 1996 is a leap year — Feb 29 is valid.
        assert!(parse_retry_after("Sun, 29 Feb 1996 08:49:37 GMT", now).is_some());
    }

    /// `parse_error_code` accepts both a JSON string and a JSON number —
    /// z.ai and OpenAI-compatible providers are inconsistent about which.
    #[test]
    fn parse_error_code_accepts_string_or_number() {
        assert_eq!(
            parse_error_code(r#"{"error":{"code":"1302"}}"#),
            Some("1302".to_string())
        );
        assert_eq!(
            parse_error_code(r#"{"error":{"code":1302}}"#),
            Some("1302".to_string())
        );
        assert_eq!(parse_error_code("not json"), None);
        assert_eq!(parse_error_code(r#"{"error":{}}"#), None);
    }

    /// Hand-formats an IMF-fixdate string for a `SystemTime`, for the
    /// `retry_after_http_date_and_cap` and `retry_after_past_http_date_returns_zero`
    /// tests only — the production code has no formatter (it only ever
    /// parses a header another server sent).
    fn format_imf_fixdate_for_test(when: SystemTime) -> String {
        let secs = when
            .duration_since(SystemTime::UNIX_EPOCH)
            .expect("after epoch")
            .as_secs();
        let days = secs / 86_400;
        let time_of_day = secs % 86_400;
        let (year, month, day) = civil_from_days_for_test(days as i64);
        const MONTHS: [&str; 12] = [
            "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
        ];
        let weekday =
            ["Thu", "Fri", "Sat", "Sun", "Mon", "Tue", "Wed"][(days.rem_euclid(7)) as usize];
        format!(
            "{weekday}, {day:02} {month} {year} {hour:02}:{minute:02}:{second:02} GMT",
            month = MONTHS[(month - 1) as usize],
            hour = time_of_day / 3600,
            minute = (time_of_day % 3600) / 60,
            second = time_of_day % 60,
        )
    }

    /// Inverse of `days_from_civil`, for the test formatter only (Howard
    /// Hinnant's `civil_from_days`).
    fn civil_from_days_for_test(z: i64) -> (i64, i64, i64) {
        let z = z + 719_468;
        let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
        let doe = z - era * 146_097;
        let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
        let y = yoe + era * 400;
        let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
        let mp = (5 * doy + 2) / 153;
        let day = doy - (153 * mp + 2) / 5 + 1;
        let month = if mp < 10 { mp + 3 } else { mp - 9 };
        (if month <= 2 { y + 1 } else { y }, month, day)
    }

    fn api(status: u16, provider: &str) -> ApiError {
        ApiError::Api {
            status: reqwest::StatusCode::from_u16(status).unwrap(),
            error_type: None,
            message: Some("Insufficient Balance".to_string()),
            body: "Insufficient Balance".to_string(),
            retryable: false,
            provider: Some(provider.to_string()),
            rate_limit: Box::default(),
        }
    }

    /// An OpenAI-compatible error as `openai.rs` and `responses_api.rs` build it: the whole
    /// body in `message` and `body`, no `error_type`.
    fn with_body(status: u16, provider: &str, body: &str) -> ApiError {
        ApiError::Api {
            status: reqwest::StatusCode::from_u16(status).unwrap(),
            error_type: None,
            message: Some(body.to_string()),
            body: body.to_string(),
            retryable: false,
            provider: Some(provider.to_string()),
            rate_limit: Box::new(RateLimitInfo {
                code: parse_error_code(body),
                retry_after: None,
            }),
        }
    }

    fn shown(body: &str) -> String {
        with_body(400, "codex", body).to_string()
    }

    const HEAD_400: &str = "codex returned 400 Bad Request: ";

    /// chela#464 V23: a JSON body is shown as its message; any other body as before.
    #[test]
    fn display_shows_the_message_of_a_json_body() {
        for (body, message) in [
            (r#"{"error":{"message":"m"}}"#, "m"),
            (r#"{"detail":"d"}"#, "d"),
            (r#"{"message":"top"}"#, "top"),
            // The first non-empty one, in the order error.message, detail, message.
            (
                r#"{"error":{"message":" \n "},"detail":"d2","message":"m2"}"#,
                "d2",
            ),
            (r#"{"error":{"message":"m1"},"detail":"d1"}"#, "m1"),
            (r#"{"error":{"message":7},"message":"m3"}"#, "m3"),
        ] {
            assert_eq!(shown(body), format!("{HEAD_400}{message}"), "{body}");
        }
        for body in [
            "plain text, not JSON",
            "",
            r#"{"error":"a string"}"#,
            r#"{"error":{"code":"x"}}"#,
            r#"{"detail":[{"msg":"a list"}]}"#,
            r#"{"error":{"message":""}}"#,
            r#"["message"]"#,
            r#"{"error":{"message":"m"}"#,
        ] {
            assert_eq!(shown(body), format!("{HEAD_400}{body}"), "{body}");
        }
        assert_eq!(
            with_body(503, "deepseek", r#"{"message":"down"}"#).to_string(),
            "deepseek returned 503 Service Unavailable: down"
        );
        // A typed error (Anthropic) keeps its own shape.
        let mut typed = with_body(400, "anthropic", r#"{"error":{"message":"m"}}"#);
        if let ApiError::Api { error_type, .. } = &mut typed {
            *error_type = Some("invalid_request_error".into());
        }
        assert_eq!(
            typed.to_string(),
            r#"anthropic returned 400 Bad Request (invalid_request_error): {"error":{"message":"m"}}"#
        );
    }

    /// chela#464 V23: a long message is cut at 300 characters, with `…` and no space before it.
    #[test]
    fn display_cuts_a_long_message_at_300_characters() {
        let long = "word ".repeat(400);
        let text = shown(&serde_json::json!({"error": {"message": long}}).to_string());
        let message = text.strip_prefix(HEAD_400).expect("head");
        assert_eq!(message.chars().count(), 300, "{message}");
        assert_eq!(message, format!("{}word…", "word ".repeat(59)));
        // Exactly 300 characters fit whole; one more word does not.
        let exact = format!("{}z", "word ".repeat(59) + "wor ");
        assert_eq!(exact.chars().count(), 300);
        let fits = shown(&serde_json::json!({"detail": exact}).to_string());
        assert_eq!(fits, format!("{HEAD_400}{exact}"));
        let over = shown(&serde_json::json!({"detail": format!("{exact} more")}).to_string());
        assert_eq!(over, format!("{HEAD_400}{exact}…"));
        // Counted in characters, not bytes.
        let thai = "คำ ".repeat(200);
        let cut = shown(&serde_json::json!({"detail": thai}).to_string());
        let cut = cut.strip_prefix(HEAD_400).expect("head");
        assert_eq!(cut, format!("{}…", "คำ ".repeat(99) + "คำ"));
        // One 2,000-character word: 300 characters and the mark.
        let one_word = serde_json::json!({"detail": "é".repeat(2000)}).to_string();
        assert_eq!(shown(&one_word), format!("{HEAD_400}{}…", "é".repeat(300)));
    }

    const KEY: &str = "sk-ant-api03-AbCdEfGhIjKlMnOpQrStUv";

    /// chela#464: a hostile body's message is one bounded line with no control character,
    /// and a key-shaped word is masked before the cut, wherever the cut falls.
    #[test]
    fn display_of_a_hostile_body_is_one_scrubbed_bounded_line() {
        let hostile = format!(
            "bad\r\nrequest\u{1b}[2J\u{7}\u{0}\tkey {KEY}\u{85}\u{2028}end {}",
            "pad ".repeat(1000)
        );
        let text = shown(&serde_json::json!({"error": {"message": hostile}}).to_string());
        let message = text.strip_prefix(HEAD_400).expect("head");
        assert!(
            message.starts_with("bad request[2J key [REDACTED:api-key] end pad pad"),
            "{text}"
        );
        assert!(message.ends_with('…'), "{text}");
        assert!(!text.chars().any(char::is_control), "{text:?}");
        assert!(!text.contains(['\u{85}', '\u{2028}']), "{text:?}");
        assert!(message.chars().count() <= 301, "{text}");
        // The key at every offset around the cut: never any part of it.
        for lead in 240..=310 {
            let message = format!("{} {KEY} tail", "a".repeat(lead));
            let text = shown(&serde_json::json!({"detail": message}).to_string());
            assert!(
                !text.contains("sk-ant") && !text.contains("AbCd"),
                "{lead}: {text}"
            );
            assert!(
                text.chars().count() <= HEAD_400.len() + 301,
                "{lead}: {text}"
            );
        }
    }

    /// chela#464: the shown message is exactly what the shared scrub makes of it, so
    /// zero-width, bidi, soft-hyphen, NUL and tag characters do not reach the line and a key
    /// split by one of them is masked. U+200D and U+0600 to U+0605 are the scrub's to decide
    /// (it keeps them today, here as everywhere else); this path adds nothing of its own.
    #[test]
    fn display_shows_what_the_shared_scrub_makes_of_invisible_characters() {
        let (head, tail) = KEY.split_at(20);
        let stripped = [
            '\u{200b}', '\u{feff}', '\u{202e}', '\u{2066}', '\u{ad}', '\u{0}',
        ];
        let kept = ['\u{200d}', '\u{600}', '\u{605}'];
        for hidden in stripped.into_iter().chain(['\u{e0041}']).chain(kept) {
            let message = format!("see{hidden} this {head}{hidden}{tail} now");
            let text = shown(&serde_json::json!({"error": {"message": message}}).to_string());
            let scrubbed = chela_transport::scrub::scrub_one_line(&message);
            assert_eq!(text, format!("{HEAD_400}{scrubbed}"), "{hidden:?}");
            if !kept.contains(&hidden) {
                assert!(!text.contains(hidden), "{hidden:?} shown: {text:?}");
                assert!(
                    !text.contains(tail) && !text.contains("AbCd"),
                    "{hidden:?}: {text:?}"
                );
                assert!(
                    text.starts_with(&format!("{HEAD_400}see this ")),
                    "{hidden:?}: {text:?}"
                );
            }
        }
    }

    /// chela#464 V24: classification reads the typed fields and the kept body, so it is the
    /// same whatever `Display` shows.
    #[test]
    fn classification_is_unchanged_by_the_shown_message() {
        let body = r#"{"error":{"message":"The model `x` does not exist","type":"invalid_request_error","code":"model_not_found"}}"#;
        let error = with_body(404, "opencode", body);
        assert_eq!(
            error.to_string(),
            "opencode returned 404 Not Found: The model `x` does not exist"
        );
        assert!(error.is_model_unavailable());
        assert!(matches!(&error, ApiError::Api { body: kept, .. } if kept == body));
        let quota = with_body(
            429,
            "zai",
            r#"{"error":{"message":"slow down","code":"1113"}}"#,
        );
        assert_eq!(
            quota.to_string(),
            "zai returned 429 Too Many Requests: slow down"
        );
        assert!(!quota.is_rate_limited(), "1113 is a quota code");
        let credit = with_body(
            402,
            "deepseek",
            r#"{"error":{"message":"Insufficient Balance"}}"#,
        );
        assert!(credit.is_credits_exhausted());
    }

    /// chela#464: when the body says something the text classifiers read (fallback.rs
    /// `classify`, the kernel's overflow check) and its message does not, the body is shown
    /// as before, so compaction and retries decide exactly as they did.
    #[test]
    fn display_keeps_the_body_when_its_message_would_change_a_text_signal() {
        for body in [
            r#"{"error":{"message":"Input too long.","code":"context_length_exceeded"}}"#,
            r#"{"error":{"message":"try later","type":"overloaded"}}"#,
            r#"{"error":{"message":"upstream failed","metadata":{"raw":"status: 502"}}}"#,
            r#"{"detail":"no","note":"Rate limit reached"}"#,
            r#"{"message":"gone","cause":"connection reset by peer"}"#,
            r#"{"message":"gone","cause":"Bad Gateway"}"#,
        ] {
            assert_eq!(shown(body), format!("{HEAD_400}{body}"), "{body}");
        }
        for (body, message) in [
            (
                r#"{"error":{"message":"This model's maximum context length is 8 tokens.","code":"context_length_exceeded"}}"#,
                "This model's maximum context length is 8 tokens.",
            ),
            (
                r#"{"error":{"message":"Rate limit reached","code":"rate_limit_exceeded"}}"#,
                "Rate limit reached",
            ),
        ] {
            assert_eq!(shown(body), format!("{HEAD_400}{message}"), "{body}");
        }
        // Differential: over generated bodies, the shown text and the old text (the body)
        // always carry the same signals.
        let parts = [
            "context_length_exceeded",
            "maximum context length",
            "rate limit",
            "overloaded",
            "bad gateway",
            "timeout",
            "status: 503",
            "http 429",
            "plain words",
            "model x",
        ];
        let mut state = 0x9E37_79B9_7F4A_7C15_u64;
        let mut next = move || {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            (state % parts.len() as u64) as usize
        };
        let (mut short, mut kept) = (0, 0);
        for _ in 0..2000 {
            let body = serde_json::json!({
                "error": {"message": parts[next()], "code": parts[next()], "type": parts[next()]},
                "detail": parts[next()],
            })
            .to_string();
            let old = format!("{HEAD_400}{body}");
            let new = shown(&body);
            assert_eq!(
                crate::fallback::text_signals(&new),
                crate::fallback::text_signals(&old),
                "{body}"
            );
            if new == old {
                kept += 1
            } else {
                short += 1
            }
        }
        assert!(short > 50 && kept > 50, "short {short}, kept {kept}");
    }

    #[test]
    fn credit_refusal_402_is_per_provider() {
        assert!(api(402, "deepseek").is_credits_exhausted());
        assert!(api(402, "opencode").is_credits_exhausted());
        // Anthropic matching is unchanged: a 402 without its credit text is not one.
        assert!(!api(402, "anthropic").is_credits_exhausted());
        assert!(!api(402, "openai").is_credits_exhausted());
        assert!(!api(500, "deepseek").is_credits_exhausted());
    }
}
