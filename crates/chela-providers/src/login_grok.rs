//! xAI Grok subscription device-code login, refresh and resolve (chela#1240).
//!
//! RFC 8628 device authorization against `auth.x.ai` with the Grok CLI public client:
//!
//! 1. POST `/oauth2/device/code` → `device_code`, `user_code`, verification URL, `interval`
//! 2. The caller shows the user code and URL; the user approves in a browser
//! 3. POST `/oauth2/token` (device grant) until 200. Pending answers are 4xx JSON with
//!    `error` = `authorization_pending` or `slow_down` (RFC 8628 §3.5)
//! 4. The token set (access JWT, opaque refresh token) is stored by the caller under
//!    [`AuthStore::Grok`]; [`resolve_grok_for_profile`] refreshes it when expired
//!
//! No token or device-code value is ever put in an error, a log line or a `Debug` rendering.

use std::future::Future;
use std::pin::Pin;
use std::time::Duration;

use crate::codex_auth::CodexAuth;
use crate::codex_auth_store::{self as store, AuthStore};
use crate::error::ApiError;
use crate::grok_auth::{
    grok_status_error, grok_status_error_from_body, GROK_CLIENT_ID, GROK_ISSUER, GROK_SCOPE,
};

const POLL_INTERVAL_DEFAULT_SECS: u64 = 5;
/// The poll never runs past this, whatever the server's `expires_in` says.
const POLL_TIMEOUT_SECS: u64 = 15 * 60;
/// RFC 8628 §3.5: each `slow_down` adds five seconds to the poll interval.
const SLOW_DOWN_STEP: Duration = Duration::from_secs(5);
/// The login fails on this many consecutive 5xx answers, naming the status.
const MAX_CONSECUTIVE_5XX: u32 = 5;
const DEVICE_GRANT: &str = "urn:ietf:params:oauth:grant-type:device_code";

/// What the user needs to approve the login. Holds no secret (the device code stays inside
/// the poll future).
pub struct GrokDeviceCode {
    pub user_code: String,
    /// `verification_uri_complete` when the server sent it, else `verification_uri`.
    pub verification_uri: String,
}

/// The device authorization answer. Not `Debug`: `device_code` is a secret.
struct DeviceGrant {
    info: GrokDeviceCode,
    device_code: String,
    interval: u64,
    expires_in: Option<u64>,
}

/// The poll future returned by [`start_device_flow`].
pub type GrokPoll = Pin<Box<dyn Future<Output = Result<CodexAuth, ApiError>> + Send + 'static>>;

fn err(message: impl Into<String>) -> ApiError {
    ApiError::Auth(message.into())
}

#[rustfmt::skip] // one line: LOC budget
pub const GROK_REFRESH_REJECTED: &str = "Grok refresh token was rejected — run `chela login grok`";
/// A 2xx refresh body that could not be read or was not JSON. Fixed text, no cause.
pub(crate) const GROK_REFRESH_FAILED: &str = "Grok token refresh failed: network/IO error";
#[rustfmt::skip] // one line: LOC budget
pub const GROK_EXPIRED_NO_REFRESH: &str = "the stored Grok access token is expired and there is no refresh token — run `chela login grok`";
#[rustfmt::skip] // one line: LOC budget
pub const GROK_ROTATED_EXPIRED: &str = "another process rotated the Grok credential but the stored access token is already expired — retry, or run `chela login grok`";
#[rustfmt::skip] // one line: LOC budget
pub fn grok_login_failure(error: &ApiError) -> bool { matches!(error, ApiError::Auth(message) if message == GROK_REFRESH_REJECTED || message == GROK_EXPIRED_NO_REFRESH || message == GROK_ROTATED_EXPIRED) }
#[rustfmt::skip] // one line: LOC budget
pub(crate) fn grok_refresh_failure(error: &ApiError) -> bool { matches!(error, ApiError::Auth(message) if message == GROK_REFRESH_FAILED) }

/// Start the device-code flow. Returns the user-facing code and URL plus a future that polls
/// the token endpoint. The caller MUST display the [`GrokDeviceCode`] before awaiting the
/// future: the poll waits for the browser step that needs the code.
pub async fn start_device_flow() -> Result<(GrokDeviceCode, GrokPoll), ApiError> {
    let client = crate::login_codex::login_http_client()?;
    let version = crate::grok_auth::client_version(&client).await;
    let grant = request_device_code_at(GROK_ISSUER, &client, &version).await?;
    let interval = Duration::from_secs(crate::login_codex::clamp_interval(grant.interval));
    let timeout = Duration::from_secs(
        grant
            .expires_in
            .map_or(POLL_TIMEOUT_SECS, |secs| secs.min(POLL_TIMEOUT_SECS)),
    );
    let device_code = grant.device_code;
    let poll = Box::pin(async move {
        poll_device_token_at(
            GROK_ISSUER,
            &client,
            &version,
            &device_code,
            interval,
            SLOW_DOWN_STEP,
            timeout,
        )
        .await
    });
    Ok((grant.info, poll))
}

fn identity_headers(request: reqwest::RequestBuilder, version: &str) -> reqwest::RequestBuilder {
    request
        .header("x-grok-client-version", version)
        .header("x-grok-client-surface", "cli")
}

/// Reads a 2xx body as JSON. The error never carries the body: it may hold tokens.
async fn read_json(response: reqwest::Response, what: &str) -> Result<serde_json::Value, ApiError> {
    let text = response
        .text()
        .await
        .map_err(|error| err(format!("{what} could not be read: {}", error.without_url())))?;
    serde_json::from_str(&text).map_err(|_| err(format!("{what} was not valid JSON")))
}

fn non_empty_str<'a>(json: &'a serde_json::Value, key: &str) -> Option<&'a str> {
    json.get(key)
        .and_then(serde_json::Value::as_str)
        .filter(|value| !value.is_empty())
}

/// Step 1 against `issuer` (tests point it at a local listener).
async fn request_device_code_at(
    issuer: &str,
    client: &reqwest::Client,
    version: &str,
) -> Result<DeviceGrant, ApiError> {
    let response = identity_headers(client.post(format!("{issuer}/oauth2/device/code")), version)
        .form(&[
            ("client_id", GROK_CLIENT_ID),
            ("scope", GROK_SCOPE),
            ("referrer", "grok-build"),
        ])
        .send()
        .await
        .map_err(ApiError::Http)?;
    if !response.status().is_success() {
        return Err(grok_status_error(response, &[]).await);
    }
    let json = read_json(response, "the Grok device code response").await?;
    let field = |key: &str| {
        non_empty_str(&json, key)
            .map(str::to_string)
            .ok_or_else(|| err(format!("the Grok device code response is missing {key}")))
    };
    let device_code = field("device_code")?;
    let user_code = field("user_code")?;
    let verification_uri = non_empty_str(&json, "verification_uri_complete")
        .map(str::to_string)
        .map_or_else(|| field("verification_uri"), Ok)?;
    let as_secs = |key: &str| {
        json.get(key).and_then(|v| {
            v.as_u64()
                .or_else(|| v.as_str().and_then(|s| s.parse().ok()))
        })
    };
    Ok(DeviceGrant {
        info: GrokDeviceCode {
            user_code,
            verification_uri,
        },
        device_code,
        interval: as_secs("interval").unwrap_or(POLL_INTERVAL_DEFAULT_SECS),
        expires_in: as_secs("expires_in"),
    })
}

/// The OAuth `error` code of a JSON error body, if any.
fn oauth_error_code(body: &str) -> Option<String> {
    serde_json::from_str::<serde_json::Value>(body)
        .ok()?
        .get("error")?
        .as_str()
        .map(str::to_string)
}

/// Steps 2-3 against `issuer`. `interval` and `slow_down_step` are not clamped here, so tests
/// can poll fast; [`start_device_flow`] floors the interval at one second.
async fn poll_device_token_at(
    issuer: &str,
    client: &reqwest::Client,
    version: &str,
    device_code: &str,
    mut interval: Duration,
    slow_down_step: Duration,
    timeout: Duration,
) -> Result<CodexAuth, ApiError> {
    let token_url = format!("{issuer}/oauth2/token");
    let deadline = std::time::Instant::now() + timeout;
    let mut last_transient: Option<String> = None;
    let mut consecutive_5xx = 0_u32;
    let mut wait = interval;
    loop {
        // A huge server `interval` (or slow_down growth) never sleeps past the deadline.
        tokio::time::sleep(wait.min(deadline.saturating_duration_since(std::time::Instant::now())))
            .await;
        wait = interval;
        if std::time::Instant::now() >= deadline {
            let last = last_transient
                .map(|last| format!(" (last error: {last})"))
                .unwrap_or_default();
            return Err(err(format!(
                "Grok device code {} {} minutes{last}",
                crate::login_codex::LOGIN_TIMED_OUT,
                timeout.as_secs() / 60
            )));
        }

        let response = identity_headers(client.post(&token_url), version)
            .form(&[
                ("grant_type", DEVICE_GRANT),
                ("device_code", device_code),
                ("client_id", GROK_CLIENT_ID),
            ])
            .send()
            .await;
        let response = match response {
            Ok(response) => response,
            Err(error) if crate::login_codex::poll_error_is_transient(&error) => {
                consecutive_5xx = 0;
                last_transient = Some(chela_rpc::tls::render_send_error(&error.without_url()));
                continue;
            }
            Err(error) => return Err(ApiError::Http(error.without_url())),
        };

        let status = response.status();
        if status.is_server_error() {
            consecutive_5xx += 1;
            if consecutive_5xx >= MAX_CONSECUTIVE_5XX {
                return Err(grok_status_error(response, &[device_code]).await);
            }
            last_transient = Some(format!("HTTP {status}"));
            continue;
        }
        consecutive_5xx = 0;
        if status.is_success() {
            let json = read_json(response, "the Grok token response").await?;
            return parse_token_set(&json, None);
        }
        if matches!(status.as_u16(), 408 | 429) {
            last_transient = Some(format!("HTTP {status}"));
            if let Some(retry_after) = crate::error::retry_after_from_headers(response.headers()) {
                wait = wait
                    .max(retry_after)
                    .min(deadline.saturating_duration_since(std::time::Instant::now()));
            }
            continue;
        }
        // xAI answers "not yet" with an RFC 8628 code in a 4xx body: read it once, then decide.
        let retry_after = crate::error::retry_after_from_headers(response.headers());
        let body = crate::error::read_error_body(response).await;
        match oauth_error_code(&body).as_deref() {
            Some("authorization_pending") => last_transient = None,
            Some("slow_down") => {
                last_transient = None;
                interval += slow_down_step;
                wait = interval;
            }
            _ => {
                return Err(grok_status_error_from_body(
                    status,
                    retry_after,
                    &body,
                    &[device_code],
                ))
            }
        }
    }
}

/// A token response as a stored credential. `refresh_token` is required on login (it needs
/// the `offline_access` scope) and falls back to `kept_refresh` on refresh. Errors name the
/// missing field, never a value.
fn parse_token_set(
    json: &serde_json::Value,
    kept_refresh: Option<&str>,
) -> Result<CodexAuth, ApiError> {
    let access_token = non_empty_str(json, "access_token")
        .ok_or_else(|| err("the Grok token response is missing access_token"))?
        .to_string();
    let refresh_token =
        non_empty_str(json, "refresh_token")
            .or(kept_refresh.filter(|kept| !kept.is_empty()))
            .ok_or_else(|| {
                err("the Grok token response is missing refresh_token (the offline_access scope is \
                 required to refresh)")
            })?
            .to_string();
    let expires_at = crate::codex_auth::expires_at_from(json, &access_token);
    let account_id = store::decode_jwt_payload(&access_token)
        .and_then(|claims| claims.get("sub")?.as_str().map(str::to_string))
        .unwrap_or_default();
    Ok(CodexAuth {
        access_token,
        refresh_token,
        expires_at,
        account_id,
    })
}

/// Refresh an expired Grok access token. A rotated refresh token is kept in the result.
pub async fn refresh_grok(profile: &str, auth: &CodexAuth) -> Result<CodexAuth, ApiError> {
    let http = store::refresh_http_client(store::REFRESH_TOTAL_TIMEOUT)?;
    refresh_grok_with(&http, GROK_ISSUER, profile, auth).await
}

/// [`refresh_grok`] against `issuer` (tests point it at a local listener).
async fn refresh_grok_with(
    http: &reqwest::Client,
    issuer: &str,
    profile: &str,
    auth: &CodexAuth,
) -> Result<CodexAuth, ApiError> {
    let response = http
        .post(format!("{issuer}/oauth2/token"))
        .form(&[
            ("grant_type", "refresh_token"),
            ("refresh_token", auth.refresh_token.as_str()),
            ("client_id", GROK_CLIENT_ID),
        ])
        .send()
        .await
        .map_err(|error| ApiError::Http(error.without_url()))?;
    let status = response.status();
    if status.is_success() {
        // A 2xx body that cannot be read or parsed is one refresh failure, not a store `Json`.
        let json = match read_json(response, "the Grok refresh response").await {
            Ok(json) => json,
            Err(_) => return Err(err(GROK_REFRESH_FAILED)),
        };
        return parse_token_set(&json, Some(&auth.refresh_token));
    }
    let retry_after = crate::error::retry_after_from_headers(response.headers());
    let body = crate::error::read_error_body(response).await;
    let revoked = matches!(status.as_u16(), 400 | 401)
        && matches!(
            oauth_error_code(&body).as_deref(),
            Some("invalid_grant" | "invalid_client")
        );
    if revoked {
        // Compare-and-clear: another process may have rotated the token we sent, and then
        // its fresh credential is used rather than deleted (chela#1088, same as Codex).
        if let Some(stored) =
            store::clear_if_unchanged_in(AuthStore::Grok, profile, &auth.refresh_token)?
        {
            if stored.is_expired(store::REFRESH_SKEW_SECS) {
                return Err(err(GROK_ROTATED_EXPIRED));
            }
            return Ok(stored);
        }
        return Err(err(GROK_REFRESH_REJECTED));
    }
    let secrets = [auth.refresh_token.as_str(), auth.access_token.as_str()];
    Err(grok_status_error_from_body(
        status,
        retry_after,
        &body,
        &secrets,
    ))
}

/// The stored Grok credential for `profile`, refreshed and re-saved when expired (the save is
/// skipped if another process rotated the stored token first). `Ok(None)` when nothing is
/// stored: the caller says to run `chela login grok`. An expired credential with no refresh
/// token is an error naming `chela login grok`.
pub async fn resolve_grok_for_profile(profile: &str) -> Result<Option<CodexAuth>, ApiError> {
    resolve_grok_at(GROK_ISSUER, profile).await
}

/// [`resolve_grok_for_profile`] against `issuer` (`chela usage grok` points tests here).
pub(crate) async fn resolve_grok_at(
    issuer: &str,
    profile: &str,
) -> Result<Option<CodexAuth>, ApiError> {
    let http = store::refresh_http_client(store::REFRESH_TOTAL_TIMEOUT)?;
    resolve_grok_with(&http, issuer, profile).await
}

/// [`resolve_grok_for_profile`] against `issuer`.
async fn resolve_grok_with(
    http: &reqwest::Client,
    issuer: &str,
    profile: &str,
) -> Result<Option<CodexAuth>, ApiError> {
    // A store file that will not parse is an unreadable credential, not a refresh
    // response. Mapped here, before refresh, so a later `Json` is the response.
    let Some(mut auth) = store::load_in(AuthStore::Grok, profile).map_err(store_read_error)? else {
        return Ok(None);
    };
    if auth.is_expired(store::REFRESH_SKEW_SECS) {
        if auth.refresh_token.is_empty() {
            return Err(err(GROK_EXPIRED_NO_REFRESH));
        }
        let sent = auth.refresh_token.clone();
        auth = refresh_grok_with(http, issuer, profile, &auth).await?;
        store::save_refreshed_in(AuthStore::Grok, profile, &sent, &auth)
            .map_err(refreshed_but_not_saved)?;
    }
    Ok(Some(auth))
}

/// Fixed text for a save that failed after a successful refresh. The cause is not
/// included: it can carry a path. `chela usage grok` prints this string and nothing else.
#[rustfmt::skip] // one line: LOC budget
pub(crate) const GROK_REFRESH_NOT_SAVED: &str = "Grok credential was refreshed but could not be saved; the previous refresh token may now be invalid — run chela login grok";

/// A store-read parse error, before refresh runs. The serde text can quote the file,
/// so it is dropped. Callers that print an `Io` error see a fixed line.
fn store_read_error(error: ApiError) -> ApiError {
    match error {
        ApiError::Json(_) => ApiError::Io(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "grok credential file is unreadable",
        )),
        other => other,
    }
}

/// A failed save after a successful refresh. [`ApiError::Auth`] carrying only
/// [`GROK_REFRESH_NOT_SAVED`]. The cause can name a path, so it is dropped.
pub(crate) fn refreshed_but_not_saved(_error: ApiError) -> ApiError {
    ApiError::Auth(GROK_REFRESH_NOT_SAVED.to_string())
}

#[rustfmt::skip] // one line: LOC budget
pub(crate) fn grok_refresh_not_saved(error: &ApiError) -> bool { matches!(error, ApiError::Auth(message) if message == GROK_REFRESH_NOT_SAVED) }

#[cfg(test)]
mod tests {
    use super::*;

    const FAKE_DEVICE_CODE: &str = "fake-grok-device-code-0123456789";
    const FAKE_REFRESH: &str = "fake-grok-refresh-token-0123456789";

    /// A JWT-shaped fake (never a real token) whose payload is `claims`.
    fn fake_jwt(claims: &serde_json::Value) -> String {
        use base64::Engine;
        let b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD;
        let header = b64.encode(br#"{"alg":"RS256"}"#);
        let body = b64.encode(serde_json::to_vec(claims).unwrap());
        format!("{header}.{body}.fakesig")
    }

    fn now() -> i64 {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs() as i64
    }

    fn token_body(access: &str, refresh: Option<&str>) -> String {
        let mut json = serde_json::json!({
            "access_token": access, "token_type": "Bearer", "expires_in": 21600,
            "id_token": fake_jwt(&serde_json::json!({ "sub": "id-sub" })),
        });
        if let Some(refresh) = refresh {
            json["refresh_token"] = refresh.into();
        }
        json.to_string()
    }

    /// Reads one whole HTTP request (headers plus a `content-length` body).
    fn read_request(stream: &mut std::net::TcpStream) -> String {
        use std::io::Read;
        let mut raw = Vec::new();
        let mut buffer = [0_u8; 4096];
        while let Ok(n @ 1..) = stream.read(&mut buffer) {
            raw.extend_from_slice(&buffer[..n]);
            let text = String::from_utf8_lossy(&raw);
            if let Some(end) = text.find("\r\n\r\n") {
                let length = text[..end]
                    .lines()
                    .find_map(|l| {
                        l.to_ascii_lowercase()
                            .strip_prefix("content-length:")
                            .map(|v| v.trim().parse::<usize>().unwrap_or(0))
                    })
                    .unwrap_or(0);
                if raw.len() >= end + 4 + length {
                    break;
                }
            }
        }
        String::from_utf8_lossy(&raw).into_owned()
    }

    /// Serves each scripted `(status line, body)` to one connection in turn (the
    /// `login_codex::serve_script` pattern) and hands back every request it read.
    fn serve_script(
        script: Vec<(&'static str, String)>,
    ) -> (String, std::sync::mpsc::Receiver<String>) {
        serve_script_with_headers(
            script
                .into_iter()
                .map(|(status_line, body)| (status_line, "", body))
                .collect(),
        )
    }

    /// [`serve_script`] with extra response header lines per answer (each ending `\r\n`).
    fn serve_script_with_headers(
        script: Vec<(&'static str, &'static str, String)>,
    ) -> (String, std::sync::mpsc::Receiver<String>) {
        use std::io::Write;
        let listener = std::net::TcpListener::bind(("127.0.0.1", 0)).expect("bind");
        let port = listener.local_addr().expect("addr").port();
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            for (status_line, headers, body) in script {
                let Ok((mut stream, _)) = listener.accept() else {
                    return;
                };
                let _ = tx.send(read_request(&mut stream));
                let response = format!(
                    "HTTP/1.1 {status_line}\r\n{headers}content-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = stream.write_all(response.as_bytes());
                let _ = stream.flush();
            }
        });
        (format!("http://127.0.0.1:{port}"), rx)
    }

    fn pending(code: &str) -> (&'static str, String) {
        (
            "400 Bad Request",
            serde_json::json!({ "error": code }).to_string(),
        )
    }

    fn poll(issuer: &str, step_ms: u64, timeout_ms: u64) -> Result<CodexAuth, ApiError> {
        poll_with_interval(issuer, Duration::ZERO, step_ms, timeout_ms)
    }

    fn poll_with_interval(
        issuer: &str,
        interval: Duration,
        step_ms: u64,
        timeout_ms: u64,
    ) -> Result<CodexAuth, ApiError> {
        let client = crate::login_codex::login_http_client().expect("client");
        tokio::runtime::Runtime::new()
            .expect("runtime")
            .block_on(poll_device_token_at(
                issuer,
                &client,
                "1.0.98",
                FAKE_DEVICE_CODE,
                interval,
                Duration::from_millis(step_ms),
                Duration::from_millis(timeout_ms),
            ))
    }

    /// A 429 `Retry-After` is honoured, and one past the deadline does not stall the login.
    #[test]
    fn grok_poll_429_retry_after() {
        let access = fake_jwt(&serde_json::json!({ "sub": "user-1" }));
        let (issuer, _) = serve_script_with_headers(vec![
            (
                "429 Too Many Requests",
                "retry-after: 1\r\n",
                "{}".to_string(),
            ),
            ("200 OK", "", token_body(&access, Some(FAKE_REFRESH))),
        ]);
        let started = std::time::Instant::now();
        poll(&issuer, 0, 10_000).expect("waits out the 429");
        assert!(
            started.elapsed() >= Duration::from_millis(950),
            "{:?}",
            started.elapsed()
        );

        let (issuer, _) = serve_script_with_headers(vec![(
            "429 Too Many Requests",
            "retry-after: 3600\r\n",
            "{}".to_string(),
        )]);
        let started = std::time::Instant::now();
        let message = poll(&issuer, 0, 300).expect_err("deadline").to_string();
        assert!(message.contains("timed out"), "{message}");
        assert!(
            started.elapsed() < Duration::from_secs(5),
            "{:?}",
            started.elapsed()
        );
    }

    /// A huge server interval is capped at the deadline: the login times out promptly.
    #[test]
    fn grok_poll_huge_interval_is_capped_at_deadline() {
        let (issuer, _) = serve_script(vec![pending("authorization_pending"); 4]);
        let started = std::time::Instant::now();
        let message = poll_with_interval(&issuer, Duration::from_secs(3600), 0, 300)
            .expect_err("deadline")
            .to_string();
        assert!(message.contains("timed out"), "{message}");
        assert!(
            started.elapsed() < Duration::from_secs(5),
            "{:?}",
            started.elapsed()
        );
    }

    fn device_code(issuer: &str) -> Result<DeviceGrant, ApiError> {
        let client = crate::login_codex::login_http_client().expect("client");
        tokio::runtime::Runtime::new()
            .expect("runtime")
            .block_on(request_device_code_at(issuer, &client, "1.0.98"))
    }

    /// B1: the device answer is parsed, `verification_uri_complete` wins, and the request
    /// carries the form and identity headers the real flow uses.
    #[test]
    fn grok_device_code_parsed() {
        let body = serde_json::json!({
            "device_code": FAKE_DEVICE_CODE, "user_code": "ABCD-EFGH",
            "verification_uri": "https://accounts.example/device",
            "verification_uri_complete": "https://accounts.example/device?user_code=ABCD-EFGH",
            "interval": 7, "expires_in": 600,
        });
        let (issuer, requests) = serve_script(vec![("200 OK", body.to_string())]);
        let grant = device_code(&issuer).expect("device code");
        assert_eq!(grant.info.user_code, "ABCD-EFGH");
        assert_eq!(
            grant.info.verification_uri,
            "https://accounts.example/device?user_code=ABCD-EFGH"
        );
        assert_eq!(grant.device_code, FAKE_DEVICE_CODE);
        assert_eq!((grant.interval, grant.expires_in), (7, Some(600)));
        let request = requests.recv().unwrap().to_ascii_lowercase();
        assert!(
            request.starts_with("post /oauth2/device/code "),
            "{request}"
        );
        assert!(
            request.contains("x-grok-client-version: 1.0.98"),
            "{request}"
        );
        assert!(request.contains("x-grok-client-surface: cli"), "{request}");
        assert!(
            request.contains(&format!("client_id={GROK_CLIENT_ID}")),
            "{request}"
        );
        assert!(request.contains("referrer=grok-build"), "{request}");
        assert!(request.contains("offline_access"), "{request}");

        // No `_complete`: the plain URI; no interval: the default.
        let body = serde_json::json!({
            "device_code": FAKE_DEVICE_CODE, "user_code": "ABCD-EFGH",
            "verification_uri": "https://accounts.example/device",
        });
        let (issuer, _) = serve_script(vec![("200 OK", body.to_string())]);
        let grant = device_code(&issuer).expect("device code");
        assert_eq!(
            grant.info.verification_uri,
            "https://accounts.example/device"
        );
        assert_eq!(
            (grant.interval, grant.expires_in),
            (POLL_INTERVAL_DEFAULT_SECS, None)
        );
    }

    /// A device answer without `device_code` names the field; a non-2xx is a `grok` error.
    #[test]
    fn grok_device_code_errors_name_the_field() {
        let body = serde_json::json!({ "user_code": "ABCD", "verification_uri": "u" });
        let (issuer, _) = serve_script(vec![("200 OK", body.to_string())]);
        let message = device_code(&issuer)
            .err()
            .expect("missing field")
            .to_string();
        assert!(message.contains("missing device_code"), "{message}");
        let (issuer, _) = serve_script(vec![("200 OK", "not json".to_string())]);
        let message = device_code(&issuer).err().expect("bad json").to_string();
        assert!(message.contains("not valid JSON"), "{message}");
        let (issuer, _) = serve_script(vec![pending("invalid_client")]);
        let message = device_code(&issuer).err().expect("400").to_string();
        assert!(message.contains("grok returned 400"), "{message}");
    }

    /// B2: `authorization_pending` is waited out, then the token set is returned; the poll
    /// sends the device grant.
    #[test]
    fn grok_poll_pending_then_success() {
        let access = fake_jwt(&serde_json::json!({ "sub": "user-1", "exp": now() + 99 }));
        let (issuer, requests) = serve_script(vec![
            pending("authorization_pending"),
            pending("authorization_pending"),
            ("200 OK", token_body(&access, Some(FAKE_REFRESH))),
        ]);
        let auth = poll(&issuer, 0, 5000).expect("poll succeeds");
        assert_eq!(auth.access_token, access);
        assert_eq!(auth.refresh_token, FAKE_REFRESH);
        assert_eq!(auth.account_id, "user-1");
        let request = requests.recv().unwrap();
        assert!(request.starts_with("POST /oauth2/token "), "{request}");
        assert!(
            request.contains("grant_type=urn%3Aietf%3Aparams%3Aoauth%3Agrant-type%3Adevice_code"),
            "{request}"
        );
        assert!(request.contains(&format!("device_code={FAKE_DEVICE_CODE}")));
    }

    /// B3: each `slow_down` grows the interval by the step, and the growth persists.
    #[test]
    fn grok_poll_slow_down_backs_off() {
        let access = fake_jwt(&serde_json::json!({ "sub": "user-1" }));
        let (issuer, _) = serve_script(vec![
            pending("slow_down"),
            pending("authorization_pending"),
            ("200 OK", token_body(&access, Some(FAKE_REFRESH))),
        ]);
        let started = std::time::Instant::now();
        poll(&issuer, 300, 10_000).expect("poll succeeds");
        // Interval 0 → 300 ms after the slow_down, kept for the next pending answer too.
        assert!(
            started.elapsed() >= Duration::from_millis(600),
            "{:?}",
            started.elapsed()
        );

        let (issuer, _) = serve_script(vec![
            pending("authorization_pending"),
            pending("authorization_pending"),
            ("200 OK", token_body(&access, Some(FAKE_REFRESH))),
        ]);
        let started = std::time::Instant::now();
        poll(&issuer, 2000, 10_000).expect("poll succeeds");
        assert!(
            started.elapsed() < Duration::from_millis(2000),
            "pending alone does not back off"
        );
        assert_eq!(SLOW_DOWN_STEP, Duration::from_secs(5));
    }

    /// B4: `access_denied` ends the login with a non-retryable `grok` error.
    #[test]
    fn grok_poll_access_denied_errors() {
        let (issuer, _) = serve_script(vec![pending("access_denied")]);
        let error = poll(&issuer, 0, 5000).expect_err("denied");
        assert!(
            matches!(&error, ApiError::Api { retryable: false, provider: Some(p), .. } if p == "grok"),
            "{error:?}"
        );
        assert!(error.to_string().contains("access_denied"), "{error}");
    }

    /// B4: `expired_token` ends the login too.
    #[test]
    fn grok_poll_expired_token_errors() {
        let (issuer, _) = serve_script(vec![
            pending("authorization_pending"),
            pending("expired_token"),
        ]);
        let error = poll(&issuer, 0, 5000).expect_err("expired");
        assert!(error.to_string().contains("expired_token"), "{error}");
        assert!(!error.is_retryable());
    }

    /// Invariant: a server that echoes the device code in an error body does not get it
    /// into the error text or its `Debug`.
    #[test]
    fn grok_poll_error_body_scrubs_device_code() {
        let body = serde_json::json!({
            "error": "access_denied", "device_code": FAKE_DEVICE_CODE,
            "error_description": format!("denied for {FAKE_DEVICE_CODE}"),
        });
        let (issuer, _) = serve_script(vec![("403 Forbidden", body.to_string())]);
        let error = poll(&issuer, 0, 5000).expect_err("denied");
        let text = format!("{error} {error:?}");
        assert!(!text.contains(FAKE_DEVICE_CODE), "{text}");
        assert!(text.contains("REDACTED"), "{text}");

        // The exhausted-5xx path scrubs too.
        let (issuer, _) = serve_script(
            (0..MAX_CONSECUTIVE_5XX)
                .map(|_| ("502 Bad Gateway", format!("upstream {FAKE_DEVICE_CODE}")))
                .collect(),
        );
        let error = poll(&issuer, 0, 5000).expect_err("5xx");
        assert!(!format!("{error} {error:?}").contains(FAKE_DEVICE_CODE));
    }

    /// B5: a short run of 5xx is waited out; a long one fails fast, naming the status; the
    /// deadline still bounds pending answers.
    #[test]
    fn grok_poll_5xx_run_is_bounded() {
        let access = fake_jwt(&serde_json::json!({ "sub": "user-1" }));
        let (issuer, _) = serve_script(vec![
            ("503 Service Unavailable", "{}".to_string()),
            ("429 Too Many Requests", "{}".to_string()),
            ("500 Internal Server Error", "{}".to_string()),
            ("200 OK", token_body(&access, Some(FAKE_REFRESH))),
        ]);
        poll(&issuer, 0, 5000).expect("a short 5xx run is waited out");

        let (issuer, _) = serve_script(vec![("503 Service Unavailable", "{}".to_string()); 6]);
        let started = std::time::Instant::now();
        let error = poll(&issuer, 0, 5000).expect_err("persistent 5xx");
        assert!(
            error.is_retryable() && error.to_string().contains("503"),
            "{error}"
        );
        assert!(started.elapsed() < Duration::from_secs(4));

        let (issuer, _) = serve_script(vec![pending("authorization_pending"); 200]);
        let message = poll(&issuer, 0, 300)
            .expect_err("never approved")
            .to_string();
        assert!(message.contains("timed out"), "{message}");
        assert!(
            message.contains(crate::login_codex::LOGIN_TIMED_OUT),
            "{message}"
        );
    }

    /// B6: a login answer without a refresh token is an error naming the field.
    #[test]
    fn grok_token_without_refresh_errors() {
        let json: serde_json::Value =
            serde_json::from_str(&token_body("fake-access-value", None)).unwrap();
        let message = parse_token_set(&json, None)
            .expect_err("no refresh")
            .to_string();
        assert!(message.contains("missing refresh_token"), "{message}");
        assert!(!message.contains("fake-access-value"), "{message}");
        let message = parse_token_set(&serde_json::json!({}), None)
            .expect_err("no access")
            .to_string();
        assert!(message.contains("missing access_token"), "{message}");
        // On refresh, the kept refresh token fills in.
        let kept = parse_token_set(&json, Some(FAKE_REFRESH)).expect("kept");
        assert_eq!(kept.refresh_token, FAKE_REFRESH);
    }

    #[test]
    fn grok_token_sets_expiry_from_expires_in() {
        let json: serde_json::Value =
            serde_json::from_str(&token_body("fake-access-value", Some(FAKE_REFRESH))).unwrap();
        let left = parse_token_set(&json, None).unwrap().expires_at - now();
        assert!((21_590..=21_600).contains(&left), "{left}");
    }

    /// `account_id` is the access token's `sub`, else empty (never the id_token's).
    #[test]
    fn grok_account_id_from_jwt_sub() {
        let access = fake_jwt(&serde_json::json!({ "sub": "user-42" }));
        let json: serde_json::Value =
            serde_json::from_str(&token_body(&access, Some(FAKE_REFRESH))).unwrap();
        assert_eq!(parse_token_set(&json, None).unwrap().account_id, "user-42");
        let json: serde_json::Value =
            serde_json::from_str(&token_body("opaque-access", Some(FAKE_REFRESH))).unwrap();
        assert_eq!(parse_token_set(&json, None).unwrap().account_id, "");
    }

    /// Invariant: `Debug` of a parsed Grok credential prints no token.
    #[test]
    fn grok_debug_redacts_tokens() {
        let access = fake_jwt(&serde_json::json!({ "sub": "user-1" }));
        let json: serde_json::Value =
            serde_json::from_str(&token_body(&access, Some(FAKE_REFRESH))).unwrap();
        let auth = parse_token_set(&json, None).unwrap();
        let debug = format!("{auth:?} {auth:#?}");
        assert!(
            !debug.contains(&access) && !debug.contains(FAKE_REFRESH),
            "{debug}"
        );
        assert!(debug.contains("REDACTED"), "{debug}");
    }

    /// Points `CHELA_HOME` at a temp dir; restores it and removes the dir on drop.
    struct ChelaHome(Option<std::ffi::OsString>, std::path::PathBuf);

    impl ChelaHome {
        fn new(name: &str) -> Self {
            let tmp =
                std::env::temp_dir().join(format!("chela-grok-{name}-{}", std::process::id()));
            std::fs::create_dir_all(&tmp).expect("create temp CHELA_HOME");
            let old = std::env::var_os("CHELA_HOME");
            std::env::set_var("CHELA_HOME", &tmp);
            Self(old, tmp)
        }
    }

    impl Drop for ChelaHome {
        fn drop(&mut self) {
            match self.0.take() {
                Some(old) => std::env::set_var("CHELA_HOME", old),
                None => std::env::remove_var("CHELA_HOME"),
            }
            std::fs::remove_dir_all(&self.1).ok();
        }
    }

    fn stored(refresh: &str, expires_at: i64) -> CodexAuth {
        CodexAuth {
            access_token: "fake-stored-access".to_string(),
            refresh_token: refresh.to_string(),
            expires_at,
            account_id: "user-1".to_string(),
        }
    }

    fn stage(profile: &str, auth: &CodexAuth) {
        store::save_login_in(AuthStore::Grok, profile, auth).expect("stage");
    }

    fn load(profile: &str) -> Option<CodexAuth> {
        store::load_in(AuthStore::Grok, profile).expect("load")
    }

    fn refresh(issuer: &str, profile: &str, auth: &CodexAuth) -> Result<CodexAuth, ApiError> {
        let http = store::refresh_http_client(Duration::from_secs(5)).expect("client");
        tokio::runtime::Runtime::new()
            .expect("runtime")
            .block_on(refresh_grok_with(&http, issuer, profile, auth))
    }

    fn resolve(issuer: &str, profile: &str) -> Result<Option<CodexAuth>, ApiError> {
        let http = store::refresh_http_client(Duration::from_secs(5)).expect("client");
        tokio::runtime::Runtime::new()
            .expect("runtime")
            .block_on(resolve_grok_with(&http, issuer, profile))
    }

    /// B7 + Invariant: the Grok file is 0600 in a 0700 `grok-auth/`, written atomically (a
    /// stale temp file left by a killed process does not block it, and none is left behind).
    #[cfg(unix)]
    #[test]
    fn grok_store_file_is_0600_dir_0700() {
        use std::os::unix::fs::PermissionsExt;
        let _guard = crate::test_env_lock();
        let home = ChelaHome::new("perms");
        let dir = home.1.join("grok-auth");
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o755)).unwrap();
        let stale = dir.join(format!(".default.json.{}.tmp", std::process::id()));
        std::fs::write(&stale, "stale").unwrap();
        stage("default", &stored(FAKE_REFRESH, now() + 3600));
        let file = dir.join("default.json");
        let mode = |p: &std::path::Path| std::fs::metadata(p).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode(&file), 0o600);
        assert_eq!(mode(&dir), 0o700);
        assert!(!stale.exists(), "the temp file was renamed into place");
        assert!(
            !home.1.join("codex-auth").exists(),
            "Grok never writes the Codex store"
        );
        assert_eq!(load("default").unwrap().refresh_token, FAKE_REFRESH);
    }

    /// B8: an expired credential is refreshed through resolve, and the rotated refresh token
    /// is what gets saved. A fresh one is returned without any request.
    #[test]
    fn grok_refresh_saves_rotated_token() {
        let _guard = crate::test_env_lock();
        let _home = ChelaHome::new("rotate");
        assert!(resolve("http://127.0.0.1:1", "default").unwrap().is_none());
        stage("default", &stored(FAKE_REFRESH, now() - 10));
        let access = fake_jwt(&serde_json::json!({ "sub": "user-1" }));
        let (issuer, requests) = serve_script(vec![(
            "200 OK",
            token_body(&access, Some("fake-rotated-refresh")),
        )]);
        let auth = resolve(&issuer, "default").unwrap().expect("resolved");
        assert_eq!(auth.access_token, access);
        assert_eq!(
            load("default").unwrap().refresh_token,
            "fake-rotated-refresh"
        );
        let request = requests.recv().unwrap();
        assert!(request.contains("grant_type=refresh_token"), "{request}");
        assert!(
            request.contains(&format!("refresh_token={FAKE_REFRESH}")),
            "{request}"
        );
        // Now fresh: no request is made (port 1 refuses).
        let again = resolve("http://127.0.0.1:1", "default")
            .unwrap()
            .expect("fresh");
        assert_eq!(again.access_token, access);
    }

    /// B9: `invalid_grant` clears the unchanged store and names `chela login grok`; a 400
    /// with another code does not clear.
    #[test]
    fn grok_refresh_invalid_grant_clears_store() {
        let _guard = crate::test_env_lock();
        let _home = ChelaHome::new("revoked");
        let auth = stored(FAKE_REFRESH, now() - 10);
        stage("default", &auth);
        let (issuer, _) = serve_script(vec![pending("invalid_request")]);
        refresh(&issuer, "default", &auth).expect_err("400");
        assert!(
            load("default").is_some(),
            "only invalid_grant/invalid_client clear"
        );
        for code in ["invalid_grant", "invalid_client"] {
            stage("default", &auth);
            let (issuer, _) = serve_script(vec![pending(code)]);
            let error = refresh(&issuer, "default", &auth).expect_err(code);
            assert!(
                matches!(&error, ApiError::Auth(message) if message == GROK_REFRESH_REJECTED),
                "{error}"
            );
            assert!(grok_login_failure(&error));
            assert!(load("default").is_none(), "{code}: cleared");
        }
        // A 401 with `invalid_grant` is treated like the RFC 6749 400.
        stage("default", &auth);
        let (issuer, _) = serve_script(vec![(
            "401 Unauthorized",
            serde_json::json!({ "error": "invalid_grant" }).to_string(),
        )]);
        let error = refresh(&issuer, "default", &auth).expect_err("401");
        assert!(
            matches!(&error, ApiError::Auth(message) if message == GROK_REFRESH_REJECTED),
            "{error}"
        );
        assert!(grok_login_failure(&error));
        assert!(load("default").is_none(), "401 invalid_grant: cleared");
    }

    /// A refresh answer without `refresh_token` keeps the old one in the store.
    #[test]
    fn grok_refresh_without_refresh_token_keeps_old_one() {
        let _guard = crate::test_env_lock();
        let _home = ChelaHome::new("keep-refresh");
        stage("default", &stored(FAKE_REFRESH, now() - 10));
        let access = fake_jwt(&serde_json::json!({ "sub": "user-1" }));
        let (issuer, _) = serve_script(vec![("200 OK", token_body(&access, None))]);
        let auth = resolve(&issuer, "default").unwrap().expect("resolved");
        assert_eq!(auth.access_token, access);
        let saved = load("default").unwrap();
        assert_eq!(saved.refresh_token, FAKE_REFRESH);
        assert_eq!(saved.access_token, access);
    }

    /// An expired credential with no refresh token is an error naming the login; the store
    /// is left as it was and no request is made (port 1 refuses).
    #[test]
    fn grok_resolve_expired_without_refresh_token_errors() {
        let _guard = crate::test_env_lock();
        let _home = ChelaHome::new("no-refresh");
        stage("default", &stored("", now() - 10));
        let error =
            resolve("http://127.0.0.1:1", "default").expect_err("expired, no refresh token");
        assert!(
            matches!(&error, ApiError::Auth(message) if message == GROK_EXPIRED_NO_REFRESH),
            "{error}"
        );
        assert!(grok_login_failure(&error));
        let kept = load("default").expect("store kept");
        assert_eq!(
            (kept.access_token.as_str(), kept.refresh_token.as_str()),
            ("fake-stored-access", "")
        );
    }

    /// A refresh that the issuer accepts, but that cannot be written because `grok-auth/`
    /// is read-only, says the refresh succeeded and was not saved. The message names no
    /// token. Mode 0500 (not 0555): `ensure_private_dir` chmods a directory that has group
    /// or other bits back to 0700, which would make the save succeed.
    #[cfg(unix)]
    #[test]
    fn grok_refresh_that_cannot_be_saved_says_so_without_the_token() {
        use std::os::unix::fs::PermissionsExt;
        let _guard = crate::test_env_lock();
        let home = ChelaHome::new("unsaved");
        let dir = home.1.join("grok-auth");
        // Drop restores 0700 before `ChelaHome` removes the tree (declared after `home`).
        let _mode = ModeGuard(dir.clone());
        stage("default", &stored(FAKE_REFRESH, now() - 10));
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o500)).unwrap();
        let access = fake_jwt(&serde_json::json!({ "sub": "user-1" }));
        let new_refresh = "fake-rotated-refresh-unsaved";
        let (issuer, _) = serve_script(vec![("200 OK", token_body(&access, Some(new_refresh)))]);
        let error = resolve(&issuer, "default").expect_err("the save must fail");
        let text = format!("{error} {error:?}");
        for part in [
            "refreshed but could not be saved",
            "may now be invalid",
            "chela login grok",
        ] {
            assert!(text.contains(part), "{part}: {text}");
        }
        for secret in [
            FAKE_REFRESH,
            new_refresh,
            access.as_str(),
            "fake-stored-access",
        ] {
            assert!(!text.contains(secret), "{secret} leaked: {text}");
        }
        let kept = load("default").expect("the old login is still on disk");
        assert_eq!(kept.refresh_token, FAKE_REFRESH);
        assert_eq!(kept.access_token, "fake-stored-access");
        let (code, classified) = crate::error::classify_auth_failure(&error);
        assert_ne!(code, crate::error::CODE_CREDENTIAL_UNREADABLE);
        assert_eq!(classified, GROK_REFRESH_NOT_SAVED);
        let reload = format!("credential reload: {error}");
        assert_eq!(
            reload,
            format!("credential reload: {GROK_REFRESH_NOT_SAVED}")
        );
    }

    /// Puts `grok-auth/` back to 0700 so a read-only mode cannot outlive the test.
    #[cfg(unix)]
    struct ModeGuard(std::path::PathBuf);

    #[cfg(unix)]
    impl Drop for ModeGuard {
        fn drop(&mut self) {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(&self.0, std::fs::Permissions::from_mode(0o700));
        }
    }

    /// A failed save after a refresh is the fixed note. The cause is not in the message.
    #[test]
    fn grok_refreshed_but_not_saved_message() {
        let error = refreshed_but_not_saved(ApiError::Io(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            "permission denied",
        )));
        assert!(grok_refresh_not_saved(&error), "{error:?}");
        assert_eq!(error.to_string(), GROK_REFRESH_NOT_SAVED);
        assert!(!error.to_string().contains("permission denied"), "{error}");
        let error = refreshed_but_not_saved(ApiError::Auth("bad dir".to_string()));
        assert_eq!(error.to_string(), GROK_REFRESH_NOT_SAVED);
        assert!(!error.to_string().contains("bad dir"), "{error}");
    }

    /// B10: a 5xx (or an unreachable issuer) is an error and the credential is kept.
    #[test]
    fn grok_refresh_5xx_keeps_store() {
        let _guard = crate::test_env_lock();
        let _home = ChelaHome::new("5xx");
        let auth = stored(FAKE_REFRESH, now() - 10);
        stage("default", &auth);
        let (issuer, _) = serve_script(vec![("503 Service Unavailable", "{}".to_string())]);
        let error = refresh(&issuer, "default", &auth).expect_err("503");
        assert!(error.is_retryable(), "{error:?}");
        assert!(refresh("http://127.0.0.1:1", "default", &auth).is_err());
        assert_eq!(load("default").unwrap().refresh_token, FAKE_REFRESH);
    }

    /// B11: a token rotated by another process between the read and the refresh is used,
    /// not deleted, and a stale refresh never overwrites it.
    #[test]
    fn grok_refresh_keeps_token_another_process_rotated() {
        let _guard = crate::test_env_lock();
        let _home = ChelaHome::new("rotated");
        let sent = stored(FAKE_REFRESH, now() - 10);
        stage("default", &stored("fake-newer-refresh", now() + 3600));
        let (issuer, _) = serve_script(vec![pending("invalid_grant")]);
        let kept = refresh(&issuer, "default", &sent).expect("the rotated credential is used");
        assert_eq!(kept.refresh_token, "fake-newer-refresh");
        assert!(load("default").is_some());

        let mut older = sent.clone();
        older.refresh_token = "fake-network-refresh".to_string();
        store::save_refreshed_in(AuthStore::Grok, "default", FAKE_REFRESH, &older).unwrap();
        assert_eq!(load("default").unwrap().refresh_token, "fake-newer-refresh");

        // Rotated but already expired: an error naming the login, the file kept.
        stage("default", &stored("fake-newer-refresh", now() - 10));
        let (issuer, _) = serve_script(vec![pending("invalid_grant")]);
        let message = refresh(&issuer, "default", &sent)
            .expect_err("expired")
            .to_string();
        assert!(message.contains("`chela login grok`"), "{message}");
        assert!(load("default").is_some());
    }

    /// Invariant: an error body echoing the refresh or access token does not leak it.
    #[test]
    fn grok_refresh_error_scrubs_refresh_token() {
        let _guard = crate::test_env_lock();
        let _home = ChelaHome::new("scrub");
        let auth = stored(FAKE_REFRESH, now() - 10);
        for status in ["400 Bad Request", "500 Internal Server Error"] {
            let body = format!(
                r#"{{"error":"invalid_request","error_description":"bad {FAKE_REFRESH} for {}"}}"#,
                auth.access_token
            );
            let (issuer, _) = serve_script(vec![(status, body)]);
            let error = refresh(&issuer, "throwaway-profile", &auth).expect_err(status);
            let text = format!("{error} {error:?}");
            assert!(!text.contains(FAKE_REFRESH), "{text}");
            assert!(!text.contains(&auth.access_token), "{text}");
        }
        // Startup classifies a 2xx non-JSON body as a refresh failure. Reverting the
        // refresh mapping makes this `provider_auth`.
        let (issuer, _) = serve_script(vec![("200 OK", format!("oops {FAKE_REFRESH}"))]);
        stage("default", &auth);
        let error = resolve(&issuer, "default").expect_err("bad json");
        let (code, message) = crate::error::classify_auth_failure(&error);
        assert_eq!(code, crate::error::CODE_PROVIDER_UNREACHABLE);
        assert_eq!(message, GROK_REFRESH_FAILED);
        assert!(!message.contains("credential store could not be read"));
        assert!(!message.contains(FAKE_REFRESH) && !message.contains("EOF"));
        let reload = format!("credential reload: {error}");
        assert_eq!(reload, format!("credential reload: {GROK_REFRESH_FAILED}"));
    }

    /// The three static login failures are the only resolve errors that name a re-login.
    /// A save failure after refresh is not one of them, and its text does not carry the cause.
    #[test]
    fn grok_login_failure_is_only_the_three_static_auth_strings() {
        assert_eq!(
            GROK_REFRESH_REJECTED,
            format!(
                "Grok refresh token was rejected — run {}",
                AuthStore::Grok.login_hint()
            )
        );
        assert_eq!(
            GROK_EXPIRED_NO_REFRESH,
            format!(
                "the stored Grok access token is expired and there is no refresh token — run {}",
                AuthStore::Grok.login_hint()
            )
        );
        assert_eq!(
            GROK_ROTATED_EXPIRED,
            format!(
                "another process rotated the Grok credential but the stored access token is \
                 already expired — retry, or run {}",
                AuthStore::Grok.login_hint()
            )
        );
        let secret = "SECRET-INNER";
        assert!(grok_login_failure(&err(GROK_REFRESH_REJECTED)));
        assert!(grok_login_failure(&err(GROK_EXPIRED_NO_REFRESH)));
        assert!(grok_login_failure(&err(GROK_ROTATED_EXPIRED)));
        let wrapped = refreshed_but_not_saved(ApiError::Auth(secret.to_string()));
        assert!(!grok_login_failure(&wrapped));
        assert!(!wrapped.to_string().contains(secret), "{wrapped}");
        assert!(
            wrapped.to_string().contains(GROK_REFRESH_NOT_SAVED),
            "{wrapped}"
        );
        assert!(!grok_login_failure(&ApiError::Io(std::io::Error::other(
            secret
        ))));
        let json = ApiError::Json(serde_json::from_str::<serde_json::Value>(secret).unwrap_err());
        assert!(!grok_login_failure(&json));
        assert!(!json.to_string().is_empty());
    }
}
