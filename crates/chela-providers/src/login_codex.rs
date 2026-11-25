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
fn login_http_client() -> Result<reqwest::Client, ApiError> {
    reqwest::Client::builder()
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
        // chela#901: a decode failure is surfaced, never an empty body.
        let body = crate::error::read_error_body(response).await;
        return Err(ApiError::Api {
            status,
            error_type: None,
            message: Some(body.clone()),
            body,
            retryable: status.is_server_error(),
            provider: Some("codex".to_string()),
            rate_limit: Box::new(crate::error::RateLimitInfo::default()),
        });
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

/// A poll failure that only means "try again": a timeout or a connect error.
fn poll_error_is_transient(error: &reqwest::Error) -> bool {
    error.is_timeout() || error.is_connect()
}

/// Steps 2-3: poll the token endpoint until the user completes the browser
/// step. 403/404 = still pending; 200 = authorization_code + server PKCE.
async fn poll_for_auth(
    client: reqwest::Client,
    device_auth_id: String,
    user_code: String,
    interval: u64,
) -> Result<CodexAuth, ApiError> {
    poll_for_auth_at(CODEX_ISSUER, client, device_auth_id, user_code, interval).await
}

/// Issuer-injectable body of [`poll_for_auth`] (tests point it at a local listener).
async fn poll_for_auth_at(
    issuer: &str,
    client: reqwest::Client,
    device_auth_id: String,
    user_code: String,
    interval: u64,
) -> Result<CodexAuth, ApiError> {
    let token_url = format!("{issuer}/api/accounts/deviceauth/token");
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(POLL_TIMEOUT_SECS);

    loop {
        tokio::time::sleep(std::time::Duration::from_secs(interval)).await;

        if std::time::Instant::now() >= deadline {
            return Err(err(format!(
                "device code login timed out after {} minutes",
                POLL_TIMEOUT_SECS / 60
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
            Err(error) if poll_error_is_transient(&error) => continue,
            Err(error) => return Err(ApiError::Http(error)),
        };

        let status = response.status();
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
            continue;
        }

        // chela#901: a decode failure is surfaced, never an empty body.
        let body = crate::error::read_error_body(response).await;
        return Err(ApiError::Api {
            status,
            error_type: None,
            message: Some(body.clone()),
            body,
            retryable: status.is_server_error(),
            provider: Some("codex".to_string()),
            rate_limit: Box::new(crate::error::RateLimitInfo::default()),
        });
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
        // chela#901: a decode failure is surfaced, never an empty body.
        let body = crate::error::read_error_body(response).await;
        return Err(ApiError::Api {
            status,
            error_type: None,
            message: Some(body.clone()),
            body,
            retryable: status.is_server_error(),
            provider: Some("codex".to_string()),
            rate_limit: Box::new(crate::error::RateLimitInfo::default()),
        });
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
    let expires_in = json
        .get("expires_in")
        .and_then(|v| v.as_i64())
        .unwrap_or(3600);
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs() as i64;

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
        expires_at: now + expires_in,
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
        let client = reqwest::Client::builder()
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
            .block_on(reqwest::Client::new().get("http://127.0.0.1:1/").send())
            .expect_err("refused");
        assert!(poll_error_is_transient(&error));
    }

    #[test]
    fn poll_error_is_not_transient_for_a_builder_error() {
        let error = reqwest::Client::new()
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
            ))
            .expect("poll succeeds");
        assert_eq!(auth.refresh_token, "fake-refresh");
        assert_eq!(auth.account_id, "acct-from-jwt");
        assert!(auth.expires_at > 0);
    }

    /// chela#1088: a hard error from the poll endpoint (not 403/404) ends the login.
    #[test]
    fn poll_for_auth_stops_on_a_hard_error() {
        let issuer = serve_script(vec![("500 Internal Server Error", "boom".to_string())]);
        let client = login_http_client().expect("client");
        let runtime = tokio::runtime::Runtime::new().expect("runtime");
        let result = runtime.block_on(poll_for_auth_at(
            &issuer,
            client,
            "dev-id".to_string(),
            "USER-CODE".to_string(),
            0,
        ));
        assert!(
            matches!(
                result,
                Err(ApiError::Api {
                    retryable: true,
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
}
