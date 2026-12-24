//! ChatGPT/Codex OAuth device-code login flow (chela#222).
//!
//! Ported from thClaws `crates/core/src/login_codex.rs`:
//!
//! 1. POST `/api/accounts/deviceauth/usercode` → `device_auth_id` + `user_code`
//! 2. Display `user_code` + verification URL; the user approves in a browser
//! 3. Poll `/api/accounts/deviceauth/token` until 200 → `authorization_code`
//!    + a SERVER-provided `code_verifier` (not client-generated PKCE)
//! 4. POST `/oauth/token` (authorization_code grant) → access + refresh tokens
//! 5. Extract `chatgpt_account_id` from the access_token JWT claim
//!    `https://api.openai.com/auth.chatgpt_account_id`

use std::future::Future;
use std::pin::Pin;

use crate::codex_auth::{CodexAuth, CODEX_CLIENT_ID, CODEX_ISSUER};
use crate::error::ApiError;

const JWT_CLAIM_NS: &str = "https://api.openai.com/auth";
const POLL_INTERVAL_DEFAULT_SECS: u64 = 5;
const POLL_TIMEOUT_SECS: u64 = 15 * 60;

/// The words both device-code polls put in their timeout error; the JSON login classifies a
/// timeout by this one constant (chela#50 part B), so a rewording cannot split them.
pub const LOGIN_TIMED_OUT: &str = "login timed out after";

pub struct DeviceCodeInfo {
    pub user_code: String,
    pub verification_uri: String,
}

fn err(message: impl Into<String>) -> ApiError {
    ApiError::Auth(message.into())
}

/// chela#544: bound connect and read so a hung issuer cannot hang login. `read_timeout`, not
/// a total timeout, so a slow-but-alive poll is not cut. A build failure is an
/// [`ApiError::Auth`], not a panic (chela#1088).
pub(crate) fn login_http_client() -> Result<reqwest::Client, ApiError> {
    chela_rpc::tls::client_builder()
        .connect_timeout(std::time::Duration::from_secs(10))
        .read_timeout(std::time::Duration::from_secs(30))
        .build()
        .map_err(|error| err(format!("could not build the login HTTP client: {error}")))
}

/// Start the device-code flow.
///
/// Returns the user-facing code/URL immediately plus a future that polls the
/// token endpoint. The caller MUST display the [`DeviceCodeInfo`] before
/// awaiting the future — the user needs the code to complete the browser
/// step the poll is waiting on.
pub async fn start_device_flow() -> Result<
    (
        DeviceCodeInfo,
        Pin<Box<dyn Future<Output = Result<CodexAuth, ApiError>> + Send + 'static>>,
    ),
    ApiError,
> {
    // chela#544: bound connect and read so a hung issuer cannot hang login.
    // `read_timeout`, not a total timeout, so a slow-but-alive poll is not cut.
    let client = login_http_client()?;

    // Step 1: request a user code (JSON body, JSON response).
    let response = client
        .post(format!("{CODEX_ISSUER}/api/accounts/deviceauth/usercode"))
        .header("Content-Type", "application/json")
        .json(&serde_json::json!({ "client_id": CODEX_CLIENT_ID }))
        .send()
        .await
        .map_err(ApiError::Http)?;

    let status = response.status();
    if !status.is_success() {
        return Err(crate::codex_auth::codex_status_error(response, &[]).await);
    }

    let json: serde_json::Value = response.json().await.map_err(ApiError::Http)?;
    let device_auth_id = json
        .get("device_auth_id")
        .and_then(|v| v.as_str())
        .ok_or_else(|| err("missing device_auth_id in device auth response"))?
        .to_string();
    let user_code = json
        .get("user_code")
        .or_else(|| json.get("usercode"))
        .and_then(|v| v.as_str())
        .ok_or_else(|| err("missing user_code in device auth response"))?
        .to_string();
    let interval = json
        .get("interval")
        .and_then(|v| {
            v.as_u64()
                .or_else(|| v.as_str().and_then(|s| s.parse().ok()))
        })
        .unwrap_or(POLL_INTERVAL_DEFAULT_SECS);

    // The verification URL is fixed — it is not returned by the endpoint.
    let info = DeviceCodeInfo {
        user_code: user_code.clone(),
        verification_uri: format!("{CODEX_ISSUER}/codex/device"),
    };

    let poll =
        Box::pin(async move { poll_for_auth(client, device_auth_id, user_code, interval).await });
    Ok((info, poll))
}

/// chela#1120: consecutive 5xx poll answers tolerated before the login fails naming the status.
const MAX_CONSECUTIVE_5XX: u32 = 5;

/// A poll failure that only means "try again": a timeout or a connect error.
pub(crate) fn poll_error_is_transient(error: &reqwest::Error) -> bool {
    (error.is_timeout() || error.is_connect()) && !chela_rpc::tls::is_untrusted_cert(error)
}

/// Steps 2-3: poll the token endpoint until the user completes the browser
/// step. 403/404 = still pending; 200 = authorization_code + server PKCE.
async fn poll_for_auth(
    client: reqwest::Client,
    device_auth_id: String,
    user_code: String,
    interval: u64,
) -> Result<CodexAuth, ApiError> {
    let timeout = std::time::Duration::from_secs(POLL_TIMEOUT_SECS);
    poll_for_auth_at(
        CODEX_ISSUER,
        client,
        device_auth_id,
        user_code,
        clamp_interval(interval),
        timeout,
    )
    .await
}

/// chela#1110: the server-supplied poll interval, floored at one second so a `0` cannot turn
/// the poll into a hot loop. Applied by [`poll_for_auth`] only: the private
/// [`poll_for_auth_at`] seam stays unclamped so tests can poll with no delay.
pub(crate) fn clamp_interval(interval: u64) -> u64 {
    interval.max(1)
}

/// Issuer-injectable body of [`poll_for_auth`] (tests point it at a local listener).
async fn poll_for_auth_at(
    issuer: &str,
    client: reqwest::Client,
    device_auth_id: String,
    user_code: String,
    interval: u64,
    timeout: std::time::Duration,
) -> Result<CodexAuth, ApiError> {
    let token_url = format!("{issuer}/api/accounts/deviceauth/token");
    let deadline = std::time::Instant::now() + timeout;
    // chela#1110: the last "try again" answer, named in the timeout error.
    let mut last_transient: Option<String> = None;
    let mut consecutive_5xx = 0_u32;

    let mut wait = std::time::Duration::from_secs(interval);

    loop {
        tokio::time::sleep(wait).await;
        wait = std::time::Duration::from_secs(interval);

        if std::time::Instant::now() >= deadline {
            let last = last_transient
                .map(|last| format!(" (last error: {last})"))
                .unwrap_or_default();
            return Err(err(format!(
                "device code {LOGIN_TIMED_OUT} {} minutes{last}",
                timeout.as_secs() / 60
            )));
        }

        let response = client
            .post(&token_url)
            .header("Content-Type", "application/json")
            .json(&serde_json::json!({
                "device_auth_id": device_auth_id,
                "user_code": user_code,
            }))
            .send()
            .await;
        // chela#544: one stalled poll (read timeout) must not end the login;
        // the deadline above still bounds the whole loop.
        let response = match response {
            Ok(response) => response,
            Err(error) if poll_error_is_transient(&error) => {
                consecutive_5xx = 0;
                last_transient = Some(chela_rpc::tls::render_send_error(&error.without_url()));
                continue;
            }
            Err(error) => return Err(ApiError::Http(error)),
        };

        let status = response.status();
        // chela#1120: 5xx is transient (a bounded run of them is waited out); any other
        // answer ends the run.
        if status.is_server_error() {
            consecutive_5xx += 1;
            if consecutive_5xx >= MAX_CONSECUTIVE_5XX {
                // The shared status error: sanitised and redacted body, same classification.
                return Err(crate::codex_auth::codex_status_error(
                    response,
                    &[device_auth_id.as_str(), user_code.as_str()],
                )
                .await);
            }
            last_transient = Some(format!("HTTP {status}"));
            continue;
        }
        consecutive_5xx = 0;
        if status.is_success() {
            let json: serde_json::Value = response.json().await.map_err(ApiError::Http)?;
            let authorization_code = json
                .get("authorization_code")
                .and_then(|v| v.as_str())
                .ok_or_else(|| err("missing authorization_code in token poll response"))?
                .to_string();
            let code_verifier = json
                .get("code_verifier")
                .and_then(|v| v.as_str())
                .ok_or_else(|| err("missing code_verifier in token poll response"))?
                .to_string();
            return exchange_code(issuer, client, authorization_code, code_verifier).await;
        }

        // 403/404 = the user has not completed the browser step yet.
        if status.as_u16() == 403 || status.as_u16() == 404 {
            last_transient = None;
            continue;
        }
        // chela#1110: 408/429 = try again later, not a failed login; the deadline bounds it.
        if matches!(status.as_u16(), 408 | 429) {
            last_transient = Some(format!("HTTP {status}"));
            // Honor Retry-After, but never sleep past the deadline.
            if let Some(retry_after) = crate::error::retry_after_from_headers(response.headers()) {
                wait = wait
                    .max(retry_after)
                    .min(deadline.saturating_duration_since(std::time::Instant::now()));
            }
            continue;
        }

        return Err(crate::codex_auth::codex_status_error(
            response,
            &[device_auth_id.as_str(), user_code.as_str()],
        )
        .await);
    }
}

/// Step 4: exchange the authorization code (+ server-provided code_verifier)
/// for tokens. `application/x-www-form-urlencoded` via reqwest `.form()`.
async fn exchange_code(
    issuer: &str,
    client: reqwest::Client,
    authorization_code: String,
    code_verifier: String,
) -> Result<CodexAuth, ApiError> {
    let redirect_uri = format!("{issuer}/deviceauth/callback");

    let response = client
        .post(format!("{issuer}/oauth/token"))
        .form(&[
            ("grant_type", "authorization_code"),
            ("code", authorization_code.as_str()),
            ("redirect_uri", redirect_uri.as_str()),
            ("client_id", CODEX_CLIENT_ID),
            ("code_verifier", code_verifier.as_str()),
        ])
        .send()
        .await
        .map_err(ApiError::Http)?;

    let status = response.status();
    if !status.is_success() {
        return Err(crate::codex_auth::codex_status_error(
            response,
            &[authorization_code.as_str(), code_verifier.as_str()],
        )
        .await);
    }

    let json: serde_json::Value = response.json().await.map_err(ApiError::Http)?;
    let access_token = json
        .get("access_token")
        .and_then(|v| v.as_str())
        .ok_or_else(|| err("token exchange response missing access_token"))?
        .to_string();
    let refresh_token = json
        .get("refresh_token")
        .and_then(|v| v.as_str())
        .ok_or_else(|| err("token exchange response missing refresh_token"))?
        .to_string();
    let expires_at = crate::codex_auth::expires_at_from(&json, &access_token);

    // Step 5: account_id from the access_token JWT, falling back to id_token.
    let account_id = extract_account_id(&access_token).or_else(|_| {
        json.get("id_token")
            .and_then(|v| v.as_str())
            .ok_or_else(|| err("no id_token to extract account_id from"))
            .and_then(extract_account_id)
    })?;

    Ok(CodexAuth {
        access_token,
        refresh_token,
        expires_at,
        account_id,
    })
}

/// Decode the JWT payload (2nd segment) and read `chatgpt_account_id` under
/// the namespaced claim.
pub fn extract_account_id(jwt: &str) -> Result<String, ApiError> {
    use base64::Engine;
    let parts: Vec<&str> = jwt.split('.').collect();
    if parts.len() < 2 {
        return Err(err("invalid JWT format"));
    }
    let payload_b64 = parts[1];
    let decoded = base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(payload_b64.as_bytes());
    let decoded = match decoded {
        Ok(bytes) => bytes,
        Err(_) => {
            let padded = match payload_b64.len() % 4 {
                2 => format!("{payload_b64}=="),
                3 => format!("{payload_b64}="),
                _ => payload_b64.to_string(),
            };
            base64::engine::general_purpose::URL_SAFE
                .decode(padded.as_bytes())
                .map_err(|e| err(format!("JWT base64 decode error: {e}")))?
        }
    };
    let payload: serde_json::Value =
        serde_json::from_slice(&decoded).map_err(|e| err(format!("JWT JSON parse error: {e}")))?;
    payload
        .get(JWT_CLAIM_NS)
        .and_then(|claims| claims.get("chatgpt_account_id"))
        .and_then(|v| v.as_str())
        .map(std::string::ToString::to_string)
        .ok_or_else(|| err("missing chatgpt_account_id in JWT"))
}

#[cfg(test)]
mod tests {
    /// A real reqwest timeout error, from a local listener that never answers.
    fn timeout_error() -> reqwest::Error {
        use std::io::Read;
        use std::net::TcpListener;
        use std::time::Duration;
        let listener = TcpListener::bind(("127.0.0.1", 0)).expect("bind");
        let port = listener.local_addr().expect("addr").port();
        let hang = std::thread::spawn(move || {
            if let Ok((mut stream, _)) = listener.accept() {
                let mut buffer = [0_u8; 1024];
                let _ = stream.read(&mut buffer);
                std::thread::sleep(Duration::from_secs(2));
            }
        });
        let client = chela_rpc::tls::client_builder()
            .timeout(Duration::from_millis(200))
            .build()
            .expect("client");
        let runtime = tokio::runtime::Runtime::new().expect("runtime");
        let error = runtime
            .block_on(async { client.get(format!("http://127.0.0.1:{port}/")).send().await })
            .expect_err("hung listener must time out");
        drop(hang);
        error
    }

    /// chela#544 review: one stalled poll (read timeout) must not end the login.
    #[test]
    fn poll_error_is_transient_for_a_timeout() {
        assert!(poll_error_is_transient(&timeout_error()));
    }

    #[test]
    fn poll_error_is_transient_for_a_refused_connection() {
        // Port 1 on loopback: nothing listens, the connect is refused.
        let runtime = tokio::runtime::Runtime::new().expect("runtime");
        let error = runtime
            .block_on(
                chela_rpc::tls::client_builder()
                    .build()
                    .expect("HTTP client")
                    .get("http://127.0.0.1:1/")
                    .send(),
            )
            .expect_err("refused");
        assert!(poll_error_is_transient(&error));
    }

    #[test]
    fn poll_error_is_not_transient_for_a_builder_error() {
        let error = chela_rpc::tls::client_builder()
            .build()
            .expect("HTTP client")
            .get("not a url")
            .build()
            .expect_err("bad url");
        assert!(!poll_error_is_transient(&error));
    }

    use super::*;

    /// Serves each scripted `(status line, body)` to one connection in turn.
    fn serve_script(script: Vec<(&'static str, String)>) -> String {
        use std::io::{Read, Write};
        let listener = std::net::TcpListener::bind(("127.0.0.1", 0)).expect("bind");
        let port = listener.local_addr().expect("addr").port();
        std::thread::spawn(move || {
            for (status_line, body) in script {
                let Ok((mut stream, _)) = listener.accept() else {
                    return;
                };
                let mut buffer = [0_u8; 4096];
                let _ = stream.read(&mut buffer);
                let response = format!(
                    "HTTP/1.1 {status_line}\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = stream.write_all(response.as_bytes());
                let _ = stream.flush();
            }
        });
        format!("http://127.0.0.1:{port}")
    }

    /// chela#1088: the whole device poll, end to end against a local issuer: two "not yet"
    /// answers (403, 404) are waited out, then the code exchange yields the credential.
    #[test]
    fn poll_for_auth_waits_out_pending_answers_then_exchanges_the_code() {
        let jwt = jwt_with_claims(serde_json::json!({
            JWT_CLAIM_NS: { "chatgpt_account_id": "acct-from-jwt" }
        }));
        let exchange = serde_json::json!({
            "access_token": jwt,
            "refresh_token": "fake-refresh",
            "expires_in": 600
        })
        .to_string();
        let issuer = serve_script(vec![
            ("403 Forbidden", "{}".to_string()),
            ("404 Not Found", "{}".to_string()),
            (
                "200 OK",
                r#"{"authorization_code":"fake-code","code_verifier":"fake-verifier"}"#.to_string(),
            ),
            ("200 OK", exchange),
        ]);
        let client = login_http_client().expect("client");
        let runtime = tokio::runtime::Runtime::new().expect("runtime");
        let auth = runtime
            .block_on(poll_for_auth_at(
                &issuer,
                client,
                "dev-id".to_string(),
                "USER-CODE".to_string(),
                0,
                std::time::Duration::from_secs(60),
            ))
            .expect("poll succeeds");
        assert_eq!(auth.refresh_token, "fake-refresh");
        assert_eq!(auth.account_id, "acct-from-jwt");
        assert!(auth.expires_at > 0);
    }

    /// chela#1110: 429 and 408 on the poll mean "slow down / try again", not "login failed".
    #[test]
    fn poll_for_auth_keeps_polling_through_429_and_408() {
        let jwt = jwt_with_claims(serde_json::json!({
            JWT_CLAIM_NS: { "chatgpt_account_id": "acct-from-jwt" }
        }));
        let exchange = serde_json::json!({
            "access_token": jwt,
            "refresh_token": "fake-refresh",
            "expires_in": 600
        })
        .to_string();
        let issuer = serve_script(vec![
            ("429 Too Many Requests", "{}".to_string()),
            ("408 Request Timeout", "{}".to_string()),
            (
                "200 OK",
                r#"{"authorization_code":"fake-code","code_verifier":"fake-verifier"}"#.to_string(),
            ),
            ("200 OK", exchange),
        ]);
        let runtime = tokio::runtime::Runtime::new().expect("runtime");
        let result = runtime.block_on(poll_for_auth_at(
            &issuer,
            login_http_client().expect("client"),
            "dev-id".to_string(),
            "USER-CODE".to_string(),
            0,
            std::time::Duration::from_secs(60),
        ));
        assert_eq!(result.expect("poll succeeds").refresh_token, "fake-refresh");
    }

    /// chela#1110: the code exchange and user-code request classify 429/408 like the refresh.
    #[test]
    fn exchange_429_is_a_retryable_rate_limit_with_retry_after() {
        let issuer = serve_script(vec![(
            "429 Too Many Requests\r\nretry-after: 9",
            "{}".to_string(),
        )]);
        let runtime = tokio::runtime::Runtime::new().expect("runtime");
        let error = runtime
            .block_on(exchange_code(
                &issuer,
                login_http_client().expect("client"),
                "fake-code".to_string(),
                "fake-verifier".to_string(),
            ))
            .expect_err("429");
        assert!(error.is_retryable() && error.is_rate_limited(), "{error:?}");
        assert_eq!(error.retry_after(), Some(std::time::Duration::from_secs(9)));
    }

    /// Answers every connection with the next scripted status line, repeating the last one.
    fn serve_repeating(statuses: Vec<&'static str>) -> String {
        use std::io::{Read, Write};
        let listener = std::net::TcpListener::bind(("127.0.0.1", 0)).expect("bind");
        let port = listener.local_addr().expect("addr").port();
        std::thread::spawn(move || {
            let mut next = 0;
            while let Ok((mut stream, _)) = listener.accept() {
                let mut buffer = [0_u8; 4096];
                let _ = stream.read(&mut buffer);
                let status = statuses[next.min(statuses.len() - 1)];
                next += 1;
                let _ = stream.write_all(
                    format!(
                        "HTTP/1.1 {status}\r\ncontent-length: 2\r\nconnection: close\r\n\r\n{{}}"
                    )
                    .as_bytes(),
                );
            }
        });
        format!("http://127.0.0.1:{port}")
    }

    fn poll_for(
        issuer: &str,
        timeout_ms: u64,
    ) -> (Result<CodexAuth, ApiError>, std::time::Duration) {
        let runtime = tokio::runtime::Runtime::new().expect("runtime");
        let started = std::time::Instant::now();
        let result = runtime.block_on(poll_for_auth_at(
            issuer,
            login_http_client().expect("client"),
            "dev-id".to_string(),
            "USER-CODE".to_string(),
            0,
            std::time::Duration::from_millis(timeout_ms),
        ));
        (result, started.elapsed())
    }

    /// chela#1110: the deadline error names the last transient error instead of hiding it.
    #[test]
    fn poll_timeout_reports_the_last_transient_error() {
        let issuer = serve_repeating(vec!["429 Too Many Requests"]);
        let message = poll_for(&issuer, 300)
            .0
            .expect_err("never approved")
            .to_string();
        assert!(message.contains("timed out"), "{message}");
        assert!(message.contains(LOGIN_TIMED_OUT), "{message}");
        assert!(message.contains("429"), "last error named: {message}");
    }

    /// chela#1110 review: an old transient error is dropped once the endpoint is merely
    /// "pending" again, so the timeout does not blame a stale 429.
    #[test]
    fn a_pending_answer_clears_the_stale_transient_error() {
        let issuer = serve_repeating(vec!["429 Too Many Requests", "403 Forbidden"]);
        let message = poll_for(&issuer, 300)
            .0
            .expect_err("never approved")
            .to_string();
        assert!(
            message.contains("timed out") && !message.contains("429"),
            "{message}"
        );
    }

    /// chela#1110 review: a 429 with Retry-After is waited out (the interval here is 0), and
    /// the wait never runs past the deadline.
    #[test]
    fn poll_honors_retry_after_but_never_past_the_deadline() {
        let jwt = jwt_with_claims(serde_json::json!({
            JWT_CLAIM_NS: { "chatgpt_account_id": "acct-from-jwt" }
        }));
        let exchange = serde_json::json!({
            "access_token": jwt, "refresh_token": "fake-refresh", "expires_in": 600
        })
        .to_string();
        let issuer = serve_script(vec![
            ("429 Too Many Requests\r\nretry-after: 1", "{}".to_string()),
            (
                "200 OK",
                r#"{"authorization_code":"fake-code","code_verifier":"fake-verifier"}"#.to_string(),
            ),
            ("200 OK", exchange),
        ]);
        let started = std::time::Instant::now();
        let (result, _) = poll_for(&issuer, 5000);
        assert!(result.is_ok(), "{result:?}");
        assert!(
            started.elapsed() >= std::time::Duration::from_millis(900),
            "Retry-After not honored: {:?}",
            started.elapsed()
        );
        let issuer = serve_repeating(vec!["429 Too Many Requests\r\nretry-after: 3600"]);
        let (result, elapsed) = poll_for(&issuer, 400);
        assert!(result.is_err());
        assert!(elapsed < std::time::Duration::from_secs(3), "{elapsed:?}");
    }

    /// chela#1120: a few 5xx answers are waited out; the login still completes.
    #[test]
    fn poll_waits_out_a_short_run_of_5xx_answers() {
        let jwt = jwt_with_claims(serde_json::json!({
            JWT_CLAIM_NS: { "chatgpt_account_id": "acct-from-jwt" }
        }));
        let exchange = serde_json::json!({
            "access_token": jwt, "refresh_token": "fake-refresh", "expires_in": 600
        })
        .to_string();
        let issuer = serve_script(vec![
            ("503 Service Unavailable", "{}".to_string()),
            ("502 Bad Gateway", "{}".to_string()),
            ("403 Forbidden", "{}".to_string()),
            ("500 Internal Server Error", "{}".to_string()),
            (
                "200 OK",
                r#"{"authorization_code":"fake-code","code_verifier":"fake-verifier"}"#.to_string(),
            ),
            ("200 OK", exchange),
        ]);
        let (result, _) = poll_for(&issuer, 5000);
        assert!(result.is_ok(), "{result:?}");
    }

    /// chela#1120: the final 5xx error carries the sanitised body (a fake secret in it is
    /// masked).
    #[test]
    fn the_exhausted_5xx_error_keeps_a_sanitised_body() {
        let token = format!("ghp_{}", "a".repeat(36));
        let issuer = serve_script(
            (0..MAX_CONSECUTIVE_5XX)
                .map(|_| ("502 Bad Gateway", format!("upstream broke {token}")))
                .collect(),
        );
        let message = poll_for(&issuer, 5000)
            .0
            .expect_err("exhausted")
            .to_string();
        assert!(message.contains("upstream broke"), "{message}");
        assert!(!message.contains(&token), "{message}");
    }

    /// chela#1120: "in a row" is true: a 403 between two runs of four 5xx resets the count.
    #[test]
    fn a_non_5xx_answer_resets_the_5xx_run() {
        let jwt = jwt_with_claims(serde_json::json!({
            JWT_CLAIM_NS: { "chatgpt_account_id": "acct-from-jwt" }
        }));
        let exchange = serde_json::json!({
            "access_token": jwt, "refresh_token": "fake-refresh", "expires_in": 600
        })
        .to_string();
        let mut script = Vec::new();
        for _ in 0..4 {
            script.push(("503 Service Unavailable", "{}".to_string()));
        }
        script.push(("403 Forbidden", "{}".to_string()));
        for _ in 0..4 {
            script.push(("503 Service Unavailable", "{}".to_string()));
        }
        script.push((
            "200 OK",
            r#"{"authorization_code":"fake-code","code_verifier":"fake-verifier"}"#.to_string(),
        ));
        script.push(("200 OK", exchange));
        let (result, _) = poll_for(&serve_script(script), 5000);
        assert!(result.is_ok(), "{result:?}");
    }

    /// chela#1120: a bounded run of consecutive 5xx fails fast, naming the status.
    #[test]
    fn poll_fails_after_consecutive_5xx_naming_the_status() {
        let issuer = serve_repeating(vec!["503 Service Unavailable"]);
        let (result, elapsed) = poll_for(&issuer, 5000);
        let error = result.expect_err("persistent 5xx");
        assert!(error.is_retryable(), "classified like any 5xx: {error:?}");
        let message = error.to_string();
        assert!(message.contains("503"), "{message}");
        assert!(!message.contains("timed out"), "{message}");
        assert!(elapsed < std::time::Duration::from_secs(4), "{elapsed:?}");
    }

    /// chela#1110 review: a server `interval` of 0 cannot make the poll a hot loop.
    #[test]
    fn the_poll_interval_has_a_floor() {
        assert_eq!(clamp_interval(0), 1);
        assert_eq!(clamp_interval(7), 7);
    }

    /// chela#1088: a hard error from the poll endpoint (not 403/404) ends the login.
    #[test]
    fn poll_for_auth_stops_on_a_hard_error() {
        let issuer = serve_script(vec![("400 Bad Request", "boom".to_string())]);
        let client = login_http_client().expect("client");
        let runtime = tokio::runtime::Runtime::new().expect("runtime");
        let result = runtime.block_on(poll_for_auth_at(
            &issuer,
            client,
            "dev-id".to_string(),
            "USER-CODE".to_string(),
            0,
            std::time::Duration::from_secs(60),
        ));
        assert!(
            matches!(
                result,
                Err(ApiError::Api {
                    retryable: false,
                    ..
                })
            ),
            "{result:?}"
        );
    }

    fn jwt_with_claims(claims: serde_json::Value) -> String {
        use base64::Engine;
        let header = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(br#"{"alg":"RS256"}"#);
        let body = base64::engine::general_purpose::URL_SAFE_NO_PAD
            .encode(serde_json::to_vec(&claims).unwrap());
        format!("{header}.{body}.sig")
    }

    #[test]
    fn extract_account_id_valid_jwt() {
        let jwt = jwt_with_claims(serde_json::json!({
            "https://api.openai.com/auth": { "chatgpt_account_id": "acc-42" }
        }));
        assert_eq!(extract_account_id(&jwt).unwrap(), "acc-42");
    }

    #[test]
    fn extract_account_id_invalid() {
        assert!(extract_account_id("one-segment").is_err());
        assert!(extract_account_id("").is_err());
        // Valid JWT shape but the claim is absent → error, not panic.
        let jwt = jwt_with_claims(serde_json::json!({ "exp": 1 }));
        assert!(extract_account_id(&jwt).is_err());
    }

    /// chela#396: the final exchange step, end to end against loopback. A refused connection
    /// is a transport failure; a 200 whose body is not JSON is a decode failure. The CLI maps
    /// the first to `network_error` and the second to `exchange_failed`.
    #[test]
    fn exchange_code_tells_a_transport_failure_from_an_undecodable_body() {
        let runtime = tokio::runtime::Runtime::new().expect("runtime");
        let client = || chela_rpc::tls::client_builder().build().expect("client");
        let refused = runtime
            .block_on(exchange_code(
                "http://127.0.0.1:1",
                client(),
                "c".into(),
                "v".into(),
            ))
            .expect_err("refused");
        assert!(
            matches!(&refused, ApiError::Http(e) if e.is_connect()),
            "{refused:?}"
        );
        let issuer = serve_script(vec![("200 OK", "not json".to_string())]);
        let garbled = runtime
            .block_on(exchange_code(&issuer, client(), "c".into(), "v".into()))
            .expect_err("garbled");
        assert!(
            matches!(&garbled, ApiError::Http(e) if e.is_decode()),
            "{garbled:?}"
        );
    }

    /// chela#402: a certificate failure is permanent, so polling must not retry it.
    fn untrusted_issuer_error() -> reqwest::Error {
        let port = chela_rpc::tls::serve_untrusted_tls();
        let runtime = tokio::runtime::Runtime::new().expect("runtime");
        runtime
            .block_on(async {
                chela_rpc::tls::client_builder()
                    .no_proxy()
                    .build()
                    .expect("client")
                    .get(format!("https://127.0.0.1:{port}/"))
                    .send()
                    .await
            })
            .expect_err("self-signed leaf must be rejected")
    }

    #[test]
    fn poll_error_is_not_transient_for_an_untrusted_certificate() {
        assert!(!poll_error_is_transient(&untrusted_issuer_error()));
    }

    #[test]
    fn poll_fails_fast_on_an_untrusted_certificate_with_its_cause() {
        let port = chela_rpc::tls::serve_untrusted_tls();
        let runtime = tokio::runtime::Runtime::new().expect("runtime");
        let started = std::time::Instant::now();
        let error = runtime
            .block_on(poll_for_auth_at(
                &format!("https://127.0.0.1:{port}"),
                chela_rpc::tls::client_builder()
                    .no_proxy()
                    .build()
                    .expect("client"),
                "dev-id".to_string(),
                "USER-CODE".to_string(),
                1,
                std::time::Duration::from_secs(30),
            ))
            .expect_err("untrusted certificate");
        assert!(started.elapsed() < std::time::Duration::from_secs(10));
        let text = error.to_string();
        assert!(matches!(error, ApiError::Http(_)), "{text}");
        assert!(text.contains("untrusted TLS certificate"), "{text}");
    }

    #[test]
    fn poll_timeout_keeps_the_cause_of_a_transient_failure() {
        let runtime = tokio::runtime::Runtime::new().expect("runtime");
        let error = runtime
            .block_on(poll_for_auth_at(
                "http://127.0.0.1:1",
                chela_rpc::tls::client_builder()
                    .no_proxy()
                    .build()
                    .expect("client"),
                "dev-id".to_string(),
                "USER-CODE".to_string(),
                1,
                std::time::Duration::from_secs(2),
            ))
            .expect_err("refused until the deadline");
        let text = error.to_string();
        assert!(
            text.contains("(last error: error sending request: "),
            "{text}"
        );
    }
}
