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
/// The registrable domain a Codex verification URL must be on (the host or a subdomain).
pub const CODEX_VERIFY_DOMAIN: &str = "openai.com";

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

/// The queued lines and how many were dropped at the cap.
type WarnQueue = std::sync::Mutex<(Vec<String>, usize)>;

/// chela#1120: warn-once lines waiting to be delivered. Producers (token refresh, login,
/// the profile lock) run with no turn observer in reach, so they queue here. The codex
/// runtime client prepends the queue to its next stream as in-band `ProviderWarning`
/// events (reaching stream-json); where no stream will run (login, a failed stream, process
/// exit) [`flush_pending_warnings_to_stderr`] writes it, so a queued line never vanishes.
static PENDING_WARNINGS: WarnQueue = std::sync::Mutex::new((Vec::new(), 0));
/// Cap on queued lines: each producer is warn-once, so this only guards a future producer.
const MAX_PENDING_WARNINGS: usize = 16;

fn lock_queue(queue: &WarnQueue) -> std::sync::MutexGuard<'_, (Vec<String>, usize)> {
    queue
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

/// Queues `message` into `queue` the first time `flag` is set, and says whether it did, so a
/// condition that repeats on every refresh warns once per process. Past the cap lines are
/// counted, and [`take_from`] reports the count.
pub(crate) fn warn_once_into(
    flag: &std::sync::atomic::AtomicBool,
    queue: &WarnQueue,
    message: &str,
) -> bool {
    let first = !flag.swap(true, std::sync::atomic::Ordering::Relaxed);
    if first {
        let mut queue = lock_queue(queue);
        if queue.0.len() < MAX_PENDING_WARNINGS {
            queue.0.push(message.to_string());
        } else {
            queue.1 += 1;
        }
    }
    first
}

/// Drains `queue`, ending with one "N more warnings suppressed" line when the cap dropped any.
pub(crate) fn take_from(queue: &WarnQueue) -> Vec<String> {
    let (mut lines, dropped) = std::mem::take(&mut *lock_queue(queue));
    if dropped > 0 {
        lines.push(format!("{dropped} more warnings suppressed"));
    }
    lines
}

/// [`warn_once_into`] on the process-wide queue. Never writes stderr itself.
pub(crate) fn warn_once(flag: &std::sync::atomic::AtomicBool, message: &str) -> bool {
    warn_once_into(flag, &PENDING_WARNINGS, message)
}

/// Drains the queued warn-once lines (see [`warn_once`]).
pub fn take_pending_warnings() -> Vec<String> {
    take_from(&PENDING_WARNINGS)
}

/// Test hook: queues one line on the process-wide queue, the same queue [`warn_once`] uses.
/// Grok and Codex share that queue; chela-tools cannot call [`warn_once`] (`pub(crate)`).
#[doc(hidden)]
pub fn push_pending_warning_for_test(message: &str) {
    let mut queue = lock_queue(&PENDING_WARNINGS);
    if queue.0.len() < MAX_PENDING_WARNINGS {
        queue.0.push(message.to_string());
    } else {
        queue.1 += 1;
    }
}

/// Writes and drains `queue` to `out`, best effort.
pub(crate) fn flush_queue_to(queue: &WarnQueue, out: &mut impl std::io::Write) {
    for message in take_from(queue) {
        let _lost = chela_kernel::compact::write_warning_best_effort(
            out,
            &chela_kernel::compact::provider_warning_stderr_line(&message),
        );
    }
}

/// Best-effort stderr fallback for callers with no event path: the login command (success
/// and failure), a stream that fails, and the process exit.
pub fn flush_pending_warnings_to_stderr() {
    flush_queue_to(
        &PENDING_WARNINGS,
        &mut chela_transport::scrub::FinalMaskWriter::new(std::io::stderr()),
    );
}

/// Test hook: empties the process-wide queue.
#[cfg(test)]
pub(crate) fn reset_pending_warnings() {
    *lock_queue(&PENDING_WARNINGS) = (Vec::new(), 0);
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
    let redacted =
        chela_context::redactor::SecretRedactor::new(&named).redact_for_display_json(body);
    redacted.chars().take(MAX_ERROR_BODY_CHARS).collect()
}

/// chela#1110: the `ApiError` for a non-2xx answer from the ChatGPT/Codex auth endpoints. 5xx,
/// 408 and a non-quota 429 are retryable; a `Retry-After` header is read BEFORE the body
/// consumes the response, so `is_rate_limited()` callers can honor it. `secrets` are the
/// credentials this request carried: a server that echoes one back does not get it into the
/// error text.
pub(crate) async fn codex_status_error(response: reqwest::Response, secrets: &[&str]) -> ApiError {
    let status = response.status();
    let retry_after = crate::error::retry_after_from_headers(response.headers());
    let body = crate::error::read_error_body(response).await;
    status_error_from_body(status, retry_after, &body, secrets, "codex")
}

/// The body of [`codex_status_error`] for a caller that already read the response body (the
/// xAI device poll reads it once to look at the RFC 8628 `error` code first, chela#1240). The
/// one scrub path: `raw_body` is redacted of `secrets` and credential shapes, then capped.
pub(crate) fn status_error_from_body(
    status: reqwest::StatusCode,
    retry_after: Option<std::time::Duration>,
    raw_body: &str,
    secrets: &[&str],
    provider: &str,
) -> ApiError {
    use reqwest::StatusCode;
    let body = scrub_body(raw_body, secrets);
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
        provider: Some(provider.to_string()),
        rate_limit: Box::new(RateLimitInfo {
            code: None,
            retry_after,
        }),
    }
}

/// Also the on-disk shape of the xAI Grok subscription credential (chela#1240): there
/// `account_id` is the access-token JWT `sub` claim, or empty.
#[derive(Serialize, Deserialize, Clone)]
pub struct CodexAuth {
    pub access_token: String,
    pub refresh_token: String,
    /// Unix epoch seconds — when the access_token expires.
    pub expires_at: i64,
    /// Codex: the ChatGPT account id (`chatgpt_account_id` from the access_token JWT),
    /// required on every API request via the `chatgpt-account-id` header. Grok: the
    /// access-token JWT `sub` claim — a non-authoritative label that may be empty.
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

    fn queue() -> super::WarnQueue {
        std::sync::Mutex::new((Vec::new(), 0))
    }

    /// chela#1120: a warning is queued once per flag for the in-band path.
    #[test]
    fn warn_once_queues_a_single_line() {
        let (flag, queue) = (std::sync::atomic::AtomicBool::new(false), queue());
        assert!(super::warn_once_into(&flag, &queue, "fake warning"));
        assert!(!super::warn_once_into(&flag, &queue, "fake warning"));
        assert_eq!(super::take_from(&queue), vec!["fake warning".to_string()]);
    }

    /// chela#1120: the stderr fallback (login failure, failed stream, process exit) writes
    /// the line, redacted, and leaves the queue empty: nothing is left to vanish.
    #[test]
    fn the_fallback_flush_writes_and_empties_the_queue() {
        let (flag, queue) = (std::sync::atomic::AtomicBool::new(false), queue());
        let token = format!("ghp_{}", "a".repeat(36));
        super::warn_once_into(&flag, &queue, &format!("lock trouble {token}"));
        let mut out = Vec::new();
        super::flush_queue_to(&queue, &mut out);
        let written = String::from_utf8(out).unwrap();
        assert!(written.contains("lock trouble"), "{written}");
        assert!(!written.contains(&token), "{written}");
        assert!(super::take_from(&queue).is_empty());
    }

    /// chela#1120: past the cap the queue says how many lines it dropped.
    #[test]
    fn the_cap_reports_a_suppressed_count() {
        let queue = queue();
        for i in 0..super::MAX_PENDING_WARNINGS + 3 {
            let flag = std::sync::atomic::AtomicBool::new(false);
            super::warn_once_into(&flag, &queue, &format!("fake warning {i}"));
        }
        let lines = super::take_from(&queue);
        assert_eq!(lines.len(), super::MAX_PENDING_WARNINGS + 1);
        assert_eq!(lines.last().unwrap(), "3 more warnings suppressed");
    }

    /// chela#1120: the process-wide queue is reset by the test hook and drained by the flush.
    #[test]
    fn the_process_queue_is_drained_by_the_flush() {
        let _queue = crate::test_warn_queue_lock();
        super::reset_pending_warnings();
        let flag = std::sync::atomic::AtomicBool::new(false);
        assert!(super::warn_once(&flag, "fake process warning"));
        super::flush_queue_to(&super::PENDING_WARNINGS, &mut Vec::new());
        assert!(!super::take_pending_warnings()
            .iter()
            .any(|line| line == "fake process warning"));
    }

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

    /// The three JSON-escape families on the Codex/Grok login error body path.
    #[test]
    fn provider_auth_error_body_masks_json_escaped_cases() {
        const SECRET: &str = "QaSyntheticBlueCedar7174";
        let esc: String = SECRET
            .encode_utf16()
            .map(|u| format!("\\u{u:04x}"))
            .collect();
        let cases = [
            r"sk\u002dant-api03-Zq7vK9mP2xTabcdQQhJ8wRtY5nBc".to_string(),
            r"sk-ant-api03-Zq7vK9mP2\u200bxTabcdQQhJ8wRtY5nBc".to_string(),
            esc,
        ];
        for body in cases {
            let raw =
                format!(r#"{{"error":"invalid_request","error_description":"bad {body} here"}}"#);
            let error = super::status_error_from_body(
                reqwest::StatusCode::BAD_REQUEST,
                None,
                &raw,
                &[SECRET],
                "codex",
            );
            let shown = error.to_string();
            assert!(shown.contains("[REDACTED:"), "{shown}");
            for part in ["Zq7vK9mP2xT", "xTabcdQQ", "\\u0051\\u0061"] {
                assert!(!shown.contains(part), "leaked {part}: {shown}");
            }
        }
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
