//! ChatGPT/Codex OAuth token representation (chela#222).
//!
//! Ported from thClaws `crates/core/src/codex_auth.rs` (itself ported from
//! themion). Used by the `chatgpt-codex/` provider to authenticate against
//! `chatgpt.com/backend-api/codex/responses` with a ChatGPT subscription.
//! Persistence lives in [`crate::codex_auth_store`]; the device-code login
//! flow in [`crate::login_codex`].

use serde::{Deserialize, Serialize};

use crate::error::{ApiError, RateLimitInfo};

/// OAuth client id shared by the login flow and the refresh path. Public
/// ChatGPT desktop app id — the same one the official Codex CLI uses, which
/// is what lets chela import `~/.codex/auth.json` written by it.
pub const CODEX_CLIENT_ID: &str = "app_EMoamEEZ73f0CkXaXp7hrann";

/// OAuth issuer for the ChatGPT/Codex device flow and token refresh.
pub const CODEX_ISSUER: &str = "https://auth.openai.com";

/// chela#1110: expiry assumed when a token response has no usable `expires_in` and the token
/// carries no `exp` claim. Deliberately short, not the old invented hour: the access token
/// then gets re-refreshed soon. Failing instead would drop the (possibly rotated) refresh
/// token that came with the response.
pub(crate) const MISSING_EXPIRES_IN_SECS: i64 = 300;
/// An `expires_in` past this is treated as missing (a server bug, not a 30 day token).
const MAX_EXPIRES_IN_SECS: i64 = 30 * 24 * 3600;

/// `expires_in` as seconds; `None` when missing, not an integer, not positive or absurdly large.
pub(crate) fn parse_expires_in(json: &serde_json::Value) -> Option<i64> {
    let secs = json.get("expires_in").and_then(serde_json::Value::as_i64)?;
    (1..=MAX_EXPIRES_IN_SECS).contains(&secs).then_some(secs)
}

/// Emits `message` to stderr the first time `flag` is set, and says whether it did, so a
/// condition that repeats on every refresh warns once per process.
pub(crate) fn warn_once(flag: &std::sync::atomic::AtomicBool, message: &str) -> bool {
    let first = !flag.swap(true, std::sync::atomic::Ordering::Relaxed);
    if first {
        eprintln!("[chela] WARNING: {message}");
    }
    first
}

/// Unix expiry for a token response: `expires_in` when usable, else the access token's own
/// `exp` claim, else [`MISSING_EXPIRES_IN_SECS`] from now. Never silent (warned once).
pub(crate) fn expires_at_from(json: &serde_json::Value, access_token: &str) -> i64 {
    static WARNED: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs() as i64;
    if let Some(secs) = parse_expires_in(json) {
        return now + secs;
    }
    let exp = crate::codex_auth_store::extract_jwt_exp(access_token);
    warn_once(
        &WARNED,
        &format!(
            "the token response had no usable `expires_in`; using {}",
            if exp.is_some() {
                "the token's own exp claim".to_string()
            } else {
                format!("{MISSING_EXPIRES_IN_SECS}s, so the token will be refreshed again soon")
            }
        ),
    );
    exp.unwrap_or(now + MISSING_EXPIRES_IN_SECS)
}

/// Longest error body kept in an [`ApiError`] (chars), after redaction.
const MAX_ERROR_BODY_CHARS: usize = 512;

/// `body` with every value in `secrets` and any well-known credential shape redacted, cut to
/// [`MAX_ERROR_BODY_CHARS`] AFTER redacting so no prefix of a secret survives the cut.
fn scrub_body(body: &str, secrets: &[&str]) -> String {
    let named: std::collections::HashMap<String, String> = secrets
        .iter()
        .enumerate()
        .map(|(i, value)| (format!("codex-secret-{i}"), (*value).to_string()))
        .collect();
    let redacted = chela_context::redactor::SecretRedactor::new(&named).redact_for_display(body);
    redacted.chars().take(MAX_ERROR_BODY_CHARS).collect()
}

/// chela#1110: the `ApiError` for a non-2xx answer from the ChatGPT/Codex auth endpoints. 5xx,
/// 408 and a non-quota 429 are retryable; a `Retry-After` header is read BEFORE the body
/// consumes the response, so `is_rate_limited()` callers can honor it. `secrets` are the
/// credentials this request carried: a server that echoes one back does not get it into the
/// error text.
pub(crate) async fn codex_status_error(response: reqwest::Response, secrets: &[&str]) -> ApiError {
    use reqwest::StatusCode;
    let status = response.status();
    let retry_after = crate::error::retry_after_from_headers(response.headers());
    let body = scrub_body(&crate::error::read_error_body(response).await, secrets);
    let retryable = status.is_server_error()
        || status == StatusCode::REQUEST_TIMEOUT
        || (status == StatusCode::TOO_MANY_REQUESTS
            && !crate::error::is_quota_or_balance(None, Some(&body), &body));
    ApiError::Api {
        status,
        error_type: None,
        message: Some(body.clone()),
        body,
        retryable,
        provider: Some("codex".to_string()),
        rate_limit: Box::new(RateLimitInfo {
            code: None,
            retry_after,
        }),
    }
}

#[derive(Serialize, Deserialize, Clone)]
pub struct CodexAuth {
    pub access_token: String,
    pub refresh_token: String,
    /// Unix epoch seconds — when the access_token expires.
    pub expires_at: i64,
    /// `chatgpt_account_id` extracted from the access_token JWT. Required on
    /// every API request via the `chatgpt-account-id` header.
    pub account_id: String,
}

/// Hand-written, never derived (chela#42 credential hygiene): a derived
/// `Debug` would print the tokens verbatim. `Serialize`/`Deserialize` stay
/// derived because disk persistence is the point of this type — the on-disk
/// file is 0600 and the redaction concern is the PRINT path, exactly the
/// split `Credential` itself takes.
impl std::fmt::Debug for CodexAuth {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CodexAuth")
            .field("access_token", &"[REDACTED]")
            .field("refresh_token", &"[REDACTED]")
            .field("expires_at", &self.expires_at)
            .field("account_id", &self.account_id)
            .finish()
    }
}

impl CodexAuth {
    /// `true` when the access_token is past its expiry minus `skew_secs`.
    /// Callers pass a non-zero skew (e.g. 60) to refresh slightly early
    /// rather than at the exact deadline.
    #[must_use]
    pub fn is_expired(&self, skew_secs: i64) -> bool {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs() as i64;
        self.expires_at - skew_secs <= now
    }
}

#[cfg(test)]
mod tests {
    use super::CodexAuth;

    fn now() -> i64 {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs() as i64
    }

    #[test]
    fn is_expired_with_skew() {
        let auth = CodexAuth {
            access_token: "a".into(),
            refresh_token: "r".into(),
            expires_at: now() + 120,
            account_id: "acc".into(),
        };
        // 120s out, 60s skew → not yet expired.
        assert!(!auth.is_expired(60));
        // Expires in 30s, skew 60 → the refresh window is already open.
        let soon = CodexAuth {
            expires_at: now() + 30,
            ..auth
        };
        assert!(soon.is_expired(60));
        // Past expiry is expired regardless of skew.
        let past = CodexAuth {
            expires_at: now() - 1,
            ..soon
        };
        assert!(past.is_expired(0));
    }

    #[test]
    fn serialization_roundtrip() {
        let auth = CodexAuth {
            access_token: "at".into(),
            refresh_token: "rt".into(),
            expires_at: 1_800_000_000,
            account_id: "acc-1".into(),
        };
        let json = serde_json::to_string(&auth).expect("serialize");
        let back: CodexAuth = serde_json::from_str(&json).expect("deserialize");
        assert_eq!(back.access_token, "at");
        assert_eq!(back.refresh_token, "rt");
        assert_eq!(back.expires_at, 1_800_000_000);
        assert_eq!(back.account_id, "acc-1");
    }
}
