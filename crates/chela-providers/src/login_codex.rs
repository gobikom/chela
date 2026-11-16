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
use std::io::Write;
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
    let client = reqwest::Client::new();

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
        // chela#901: a decode failure silently became an empty body — log it
        // so the failure is visible instead of masquerading as an empty
        // error response.
        let body = response.text().await.unwrap_or_else(|decode_error| {
            let _ = writeln!(
                std::io::stderr(),
                "[chela] WARNING: failed to decode {status} response body: {decode_error}"
            );
            String::new()
        });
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

/// Steps 2-3: poll the token endpoint until the user completes the browser
/// step. 403/404 = still pending; 200 = authorization_code + server PKCE.
async fn poll_for_auth(
    client: reqwest::Client,
    device_auth_id: String,
    user_code: String,
    interval: u64,
) -> Result<CodexAuth, ApiError> {
    let token_url = format!("{CODEX_ISSUER}/api/accounts/deviceauth/token");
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
            .await
            .map_err(ApiError::Http)?;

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
            return exchange_code(client, authorization_code, code_verifier).await;
        }

        // 403/404 = the user has not completed the browser step yet.
        if status.as_u16() == 403 || status.as_u16() == 404 {
            continue;
        }

        // chela#901: a decode failure silently became an empty body — log it
        // so the failure is visible instead of masquerading as an empty
        // error response.
        let body = response.text().await.unwrap_or_else(|decode_error| {
            let _ = writeln!(
                std::io::stderr(),
                "[chela] WARNING: failed to decode {status} response body: {decode_error}"
            );
            String::new()
        });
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
    client: reqwest::Client,
    authorization_code: String,
    code_verifier: String,
) -> Result<CodexAuth, ApiError> {
    let redirect_uri = format!("{CODEX_ISSUER}/deviceauth/callback");

    let response = client
        .post(format!("{CODEX_ISSUER}/oauth/token"))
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
        // chela#901: a decode failure silently became an empty body — log it
        // so the failure is visible instead of masquerading as an empty
        // error response.
        let body = response.text().await.unwrap_or_else(|decode_error| {
            let _ = writeln!(
                std::io::stderr(),
                "[chela] WARNING: failed to decode {status} response body: {decode_error}"
            );
            String::new()
        });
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
    use super::*;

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
