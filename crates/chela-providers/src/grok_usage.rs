//! `chela usage grok` — subscription credit figures only (chela#1240 PR-3).
//!
//! `userId` is used as the `x-userid` header and then dropped. Email, names,
//! `xUserId` and `principalId` are never stored.

use std::time::Duration;

use serde_json::Value;

const GET_TIMEOUT: Duration = Duration::from_secs(30);
const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
const BODY_CAP: usize = 64 * 1024;
const NO_LOGIN: &str = "no Grok login — run `chela login grok`";
const AUTH_FAILED: &str = "xAI authentication failed — run `chela login grok`";
const REFRESH_TRANSPORT: &str = crate::login_grok::GROK_REFRESH_FAILED;
const UNREADABLE: &str = "usage grok failed: Grok credential unreadable";
/// A save that failed after the refresh succeeded. Fixed text: the inner error is not printed.
const REFRESH_NOT_SAVED: &str = crate::login_grok::GROK_REFRESH_NOT_SAVED;
const BAD_USER: &str = "xAI account id could not be verified; billing not requested";
pub const EMPTY_REPORT: &str = "No Grok usage figures in the response.";

/// Auth is exit 3 (no login, or 401). Everything else is exit 1.
#[derive(Debug)]
pub enum GrokUsageError {
    Auth(String),
    Failed(String),
}

impl GrokUsageError {
    #[must_use]
    pub fn exit_status(&self) -> i32 {
        match self {
            Self::Auth(_) => 3,
            Self::Failed(_) => 1,
        }
    }
}

impl std::fmt::Display for GrokUsageError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Auth(message) | Self::Failed(message) => f.write_str(message),
        }
    }
}

struct Report {
    period: Option<Period>,
    credit_percent: Option<i64>,
    products: Vec<(String, i64)>,
    additional: Option<Additional>,
    prepaid_cents: Option<i64>,
}

struct Period {
    kind: String,
    start: String,
    end: String,
}

struct Additional {
    state: String,
    limit_cents: i64,
    spent_cents: i64,
    resets_at: String,
    reached: Option<bool>,
}

/// Printable credit usage. Errors carry no token and no account identity.
pub async fn fetch_report() -> Result<String, GrokUsageError> {
    fetch_report_at(crate::grok_auth::GROK_ISSUER).await
}

/// [`fetch_report`] against `issuer` (tests point a refresh at a local listener).
async fn fetch_report_at(issuer: &str) -> Result<String, GrokUsageError> {
    let token = match crate::login_grok::resolve_grok_at(issuer, "default").await {
        Ok(Some(auth)) => auth.access_token,
        Ok(None) => return Err(GrokUsageError::Auth(NO_LOGIN.to_string())),
        Err(error) => return Err(usage_error(error)),
    };
    let version = crate::grok_auth::client_version_for_build().await;
    let headers =
        crate::responses_api::grok_proxy_headers(&token, &version, None).map_err(|_| {
            GrokUsageError::Failed("usage grok failed: request headers rejected".into())
        })?;
    let client = reqwest::Client::builder()
        .connect_timeout(CONNECT_TIMEOUT)
        .timeout(GET_TIMEOUT)
        .redirect(reqwest::redirect::Policy::none())
        .no_proxy()
        .build()
        .map_err(|error| failed(&redact(&error.without_url().to_string(), &token)))?;
    let root = crate::grok_proxy_root().map_err(|error| failed(&error.to_string()))?;
    let user = get_json(&client, headers.clone(), &format!("{root}/user"), &token).await?;
    let user_id = user_id_from(&user)?;
    let mut billing_headers = headers;
    billing_headers.insert("x-userid", userid_header(&user_id)?);
    let billing = get_json(
        &client,
        billing_headers,
        &format!("{root}/billing?format=credits"),
        &token,
    )
    .await?;
    publish(
        &token,
        &user_id,
        billing.get("config").unwrap_or(&Value::Null),
    )
}

fn resolve_failure(error: &crate::ApiError) -> GrokUsageError {
    if crate::login_grok::grok_login_failure(error) {
        GrokUsageError::Auth(AUTH_FAILED.to_string())
    } else if crate::login_grok::grok_refresh_failure(error) {
        GrokUsageError::Failed(REFRESH_TRANSPORT.into())
    } else if let crate::ApiError::Api { status, .. } = error {
        GrokUsageError::Failed(format!("Grok token refresh failed: {}", status.as_u16()))
    } else if matches!(
        error,
        crate::ApiError::Http(_) | crate::ApiError::Io(_) | crate::ApiError::Json(_)
    ) {
        // Fixed text: the inner error can carry a token or a URL.
        GrokUsageError::Failed(REFRESH_TRANSPORT.into())
    } else {
        GrokUsageError::Failed(UNREADABLE.into())
    }
}

/// An `Io` error from the load is an unreadable store, except the post-refresh save,
/// which is [`REFRESH_NOT_SAVED`] and nothing else. A refresh-response `Json` is not a
/// store read — [`resolve_failure`] reports it as [`REFRESH_TRANSPORT`].
fn usage_error(error: crate::ApiError) -> GrokUsageError {
    if crate::login_grok::grok_refresh_not_saved(&error) {
        return GrokUsageError::Failed(REFRESH_NOT_SAVED.into());
    }
    if matches!(error, crate::ApiError::Io(_)) {
        return GrokUsageError::Failed(UNREADABLE.into());
    }
    resolve_failure(&error)
}
#[rustfmt::skip] // one line: LOC budget
fn userid_header(user_id: &str) -> Result<reqwest::header::HeaderValue, GrokUsageError> {
    let mut header = reqwest::header::HeaderValue::from_str(user_id).map_err(|_| GrokUsageError::Failed(BAD_USER.to_string()))?;
    header.set_sensitive(true);
    Ok(header)
}
#[rustfmt::skip] // one line: LOC budget
fn publish(token: &str, user_id: &str, config: &Value) -> Result<String, GrokUsageError> {
    let text = redact(&redact(&format_report(&parse_report(config)), token), user_id);
    if text == EMPTY_REPORT { Err(GrokUsageError::Failed(text)) } else { Ok(text) }
}

fn user_id_from(body: &Value) -> Result<String, GrokUsageError> {
    match body.get("userId").and_then(Value::as_str) {
        Some(id) if acceptable_user_id(id) => Ok(id.to_string()),
        _ => Err(GrokUsageError::Failed(BAD_USER.to_string())),
    }
}

fn acceptable_user_id(value: &str) -> bool {
    (1..=128).contains(&value.len()) && value.bytes().all(|byte| (0x21..=0x7e).contains(&byte))
}

async fn get_json(
    client: &reqwest::Client,
    headers: reqwest::header::HeaderMap,
    url: &str,
    token: &str,
) -> Result<Value, GrokUsageError> {
    let response = client
        .get(url)
        .headers(headers)
        .send()
        .await
        .map_err(|error| failed(&redact(&error.without_url().to_string(), token)))?;
    let status = response.status().as_u16();
    if status == 401 {
        let _ = read_body(response).await;
        return Err(GrokUsageError::Auth(AUTH_FAILED.to_string()));
    }
    if status != 200 {
        let _ = read_body(response).await;
        return Err(GrokUsageError::Failed(format!(
            "usage grok failed: HTTP {status}"
        )));
    }
    let (bytes, truncated) = read_body(response)
        .await
        .map_err(|message| failed(&redact(&message, token)))?;
    if truncated {
        return Err(failed("response too large"));
    }
    serde_json::from_slice(&bytes).map_err(|_| failed("unreadable response"))
}

async fn read_body(response: reqwest::Response) -> Result<(Vec<u8>, bool), String> {
    use futures_util::StreamExt;
    let mut bytes = Vec::new();
    let mut stream = response.bytes_stream();
    while let Some(chunk) = stream.next().await {
        let chunk = chunk.map_err(|error| error.without_url().to_string())?;
        let remaining = BODY_CAP.saturating_sub(bytes.len());
        if remaining == 0 {
            break;
        }
        let take = chunk.len().min(remaining);
        bytes.extend_from_slice(&chunk[..take]);
    }
    let truncated = bytes.len() >= BODY_CAP;
    Ok((bytes, truncated))
}

fn failed(message: &str) -> GrokUsageError {
    GrokUsageError::Failed(format!("usage grok failed: {message}"))
}

fn redact(message: &str, secret: &str) -> String {
    if secret.is_empty() {
        message.to_string()
    } else {
        message.replace(secret, "[REDACTED]")
    }
}

fn parse_report(config: &Value) -> Report {
    Report {
        period: period_from(config.get("currentPeriod")),
        credit_percent: config.get("creditUsagePercent").and_then(whole_percent),
        products: products_from(config.get("productUsage")),
        additional: additional_from(config.get("additionalUsageLimit")),
        prepaid_cents: config
            .get("prepaidBalance")
            .and_then(|value| value.get("val"))
            .and_then(json_i64),
    }
}

fn period_from(value: Option<&Value>) -> Option<Period> {
    let value = value?;
    let kind = one_line(value.get("type")?.as_str()?);
    let start = one_line(value.get("start")?.as_str()?);
    let end = one_line(value.get("end")?.as_str()?);
    if kind.is_empty() || start.is_empty() || end.is_empty() {
        return None;
    }
    Some(Period { kind, start, end })
}

fn products_from(value: Option<&Value>) -> Vec<(String, i64)> {
    let mut products = Vec::new();
    let Some(items) = value.and_then(Value::as_array) else {
        return products;
    };
    for item in items {
        if products.len() >= 10 {
            break;
        }
        let Some(name) = item.get("product").and_then(Value::as_str) else {
            continue;
        };
        let name = one_line(name);
        let Some(percent) = item.get("usagePercent").and_then(whole_percent) else {
            continue;
        };
        if name.is_empty() {
            continue;
        }
        products.push((name, percent));
    }
    products
}

fn additional_from(value: Option<&Value>) -> Option<Additional> {
    let value = value?;
    let state = one_line(value.get("state")?.as_str()?);
    let limit_cents = json_i64(value.get("limit")?.get("val")?)?;
    let spent_cents = json_i64(value.get("spent")?.get("val")?)?;
    let resets_at = one_line(value.get("resetsAt")?.as_str()?);
    if state.is_empty() || resets_at.is_empty() {
        return None;
    }
    Some(Additional {
        state,
        limit_cents,
        spent_cents,
        resets_at,
        reached: value.get("reached").and_then(Value::as_bool),
    })
}

fn format_report(report: &Report) -> String {
    let mut lines = Vec::new();
    if let Some(period) = &report.period {
        lines.push(format!(
            "Period: {} {} \u{2192} {}",
            period.kind, period.start, period.end
        ));
    }
    if let Some(percent) = report.credit_percent {
        lines.push(format!("Credits used: {percent}%"));
    }
    for (name, percent) in &report.products {
        lines.push(format!("  {name}: {percent}%"));
    }
    if let Some(extra) = &report.additional {
        // `reached` is stored with the limit (plan T5) and is not printed.
        let _reached = extra.reached;
        lines.push(format!(
            "Additional usage: {} {} of {} (resets {})",
            extra.state,
            money(extra.spent_cents),
            money(extra.limit_cents),
            extra.resets_at
        ));
    }
    if let Some(cents) = report.prepaid_cents {
        lines.push(format!("Prepaid balance: {}", money(cents)));
    }
    if lines.is_empty() {
        EMPTY_REPORT.to_string()
    } else {
        lines.join("\n")
    }
}

fn whole_percent(value: &Value) -> Option<i64> {
    let number = value.as_f64()?;
    if !number.is_finite() || number.abs() > 1_000_000.0 {
        return None;
    }
    Some(number.round() as i64)
}

fn json_i64(value: &Value) -> Option<i64> {
    if let Some(number) = value.as_i64() {
        return Some(number);
    }
    let number = value.as_f64()?;
    if number.is_finite() && number.fract() == 0.0 && (-9.0e15..=9.0e15).contains(&number) {
        Some(number as i64)
    } else {
        None
    }
}

fn money(cents: i64) -> String {
    let sign = if cents < 0 { "-" } else { "" };
    let cents = cents.unsigned_abs();
    format!("{sign}${}.{:02}", cents / 100, cents % 100)
}

fn one_line(value: &str) -> String {
    let mut out = String::new();
    for ch in value.chars() {
        if ch.is_ascii_control() {
            continue;
        }
        out.push(ch);
        if out.chars().count() >= 200 {
            break;
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    const FAKE_BEARER: &str = "fake-usage-bearer-not-real";
    const FAKE_USER: &str = "fake-user-id-0001";

    struct Isolated {
        dir: std::path::PathBuf,
        previous: Option<std::ffi::OsString>,
    }

    impl Isolated {
        fn new(name: &str) -> Self {
            let dir = std::env::temp_dir().join(format!(
                "chela-usage-{name}-{}-{}",
                std::process::id(),
                std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .map(|elapsed| elapsed.as_nanos())
                    .unwrap_or(0)
            ));
            std::fs::create_dir_all(&dir).expect("temp home");
            let previous = std::env::var_os("CHELA_HOME");
            std::env::set_var("CHELA_HOME", &dir);
            Self { dir, previous }
        }
    }

    impl Drop for Isolated {
        fn drop(&mut self) {
            match self.previous.take() {
                Some(value) => std::env::set_var("CHELA_HOME", value),
                None => std::env::remove_var("CHELA_HOME"),
            }
            std::fs::remove_dir_all(&self.dir).ok();
        }
    }

    fn stage() {
        let auth = crate::CodexAuth {
            access_token: FAKE_BEARER.to_string(),
            refresh_token: "fake-usage-refresh-not-real".to_string(),
            expires_at: 4_102_444_800,
            account_id: String::new(),
        };
        crate::codex_auth_store::save_login_in(
            crate::codex_auth_store::AuthStore::Grok,
            "default",
            &auth,
        )
        .expect("stage");
    }

    struct Env<'a>(&'a str, Option<std::ffi::OsString>);

    impl<'a> Env<'a> {
        fn set(name: &'a str, value: &str) -> Self {
            let previous = std::env::var_os(name);
            std::env::set_var(name, value);
            Self(name, previous)
        }
    }

    impl Drop for Env<'_> {
        fn drop(&mut self) {
            match self.1.take() {
                Some(value) => std::env::set_var(self.0, value),
                None => std::env::remove_var(self.0),
            }
        }
    }

    struct Mock {
        url: String,
        user_hits: std::sync::Arc<std::sync::atomic::AtomicUsize>,
        billing_hits: std::sync::Arc<std::sync::atomic::AtomicUsize>,
        requests: std::sync::Arc<std::sync::Mutex<Vec<String>>>,
        shutdown: std::sync::Arc<std::sync::atomic::AtomicBool>,
        thread: Option<std::thread::JoinHandle<()>>,
    }

    impl Mock {
        fn start(user: (u16, String), billing: (u16, String)) -> Self {
            let listener = std::net::TcpListener::bind(("127.0.0.1", 0)).expect("bind");
            let port = listener.local_addr().expect("addr").port();
            listener.set_nonblocking(true).expect("nonblocking");
            let user_hits = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
            let billing_hits = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
            let requests = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
            let shutdown = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
            let (users, bills, recorded, stop) = (
                std::sync::Arc::clone(&user_hits),
                std::sync::Arc::clone(&billing_hits),
                std::sync::Arc::clone(&requests),
                std::sync::Arc::clone(&shutdown),
            );
            let thread = std::thread::spawn(move || {
                while !stop.load(std::sync::atomic::Ordering::Relaxed) {
                    match listener.accept() {
                        Ok((mut stream, _)) => {
                            let _ = stream.set_nonblocking(false);
                            let _ =
                                stream.set_read_timeout(Some(std::time::Duration::from_secs(5)));
                            let request = read_request(&mut stream);
                            let line = request.lines().next().unwrap_or("");
                            let (status, body, counter) = if line.contains("/billing") {
                                (billing.0, billing.1.clone(), &bills)
                            } else if line.contains("/user") {
                                (user.0, user.1.clone(), &users)
                            } else {
                                (500, "{}".to_string(), &users)
                            };
                            counter.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                            recorded.lock().expect("requests").push(request);
                            let reason = if status == 200 { "OK" } else { "ERR" };
                            let response = format!(
                                "HTTP/1.1 {status} {reason}\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}",
                                body.len()
                            );
                            let _ = std::io::Write::write_all(&mut stream, response.as_bytes());
                        }
                        Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                            std::thread::sleep(std::time::Duration::from_millis(5));
                        }
                        Err(_) => break,
                    }
                }
            });
            Self {
                url: format!("http://127.0.0.1:{port}/v1/responses"),
                user_hits,
                billing_hits,
                requests,
                shutdown,
                thread: Some(thread),
            }
        }
    }

    impl Drop for Mock {
        fn drop(&mut self) {
            self.shutdown
                .store(true, std::sync::atomic::Ordering::Relaxed);
            if let Some(thread) = self.thread.take() {
                let _ = thread.join();
            }
        }
    }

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
                    .find_map(|line| {
                        line.to_ascii_lowercase()
                            .strip_prefix("content-length:")
                            .map(|value| value.trim().parse::<usize>().unwrap_or(0))
                    })
                    .unwrap_or(0);
                if raw.len() >= end + 4 + length {
                    break;
                }
            }
        }
        String::from_utf8_lossy(&raw).into_owned()
    }

    fn run() -> Result<String, GrokUsageError> {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("runtime");
        runtime.block_on(fetch_report())
    }

    fn user_body() -> String {
        serde_json::json!({
            "userId": FAKE_USER,
            "email": "nobody@example.invalid",
            "firstName": "FAKEFIRST",
            "lastName": "FAKELAST",
            "xUserId": "FAKEXUSER",
            "principalId": "FAKEPRINCIPAL"
        })
        .to_string()
    }

    fn billing_body() -> String {
        serde_json::json!({
            "config": {
                "currentPeriod": {"type": "monthly", "start": "2026-12-01", "end": "2027-01-01"},
                "creditUsagePercent": 9.0,
                "productUsage": [{"product": "grok", "usagePercent": 8.0}],
                "isUnifiedBillingUser": true,
                "prepaidBalance": {"val": 0},
                "topUpMethod": "none",
                "additionalUsageLimit": {
                    "state": "ok",
                    "limit": {"val": 200},
                    "spent": {"val": 0},
                    "resetsAt": "2027-01-01T00:00:00Z",
                    "reached": false
                },
                "billingPeriodStart": "2026-12-01",
                "billingPeriodEnd": "2027-01-01"
            }
        })
        .to_string()
    }

    fn assert_no_identity(text: &str) {
        for secret in [
            FAKE_BEARER,
            FAKE_USER,
            "nobody@example.invalid",
            "FAKEFIRST",
            "FAKELAST",
            "FAKEXUSER",
            "FAKEPRINCIPAL",
        ] {
            assert!(!text.contains(secret), "{secret} in {text}");
        }
    }

    #[test]
    fn billing_fixture_prints_usage_without_identity() {
        let _lock = crate::test_env_lock();
        let _home = Isolated::new("ok");
        stage();
        let mock = Mock::start((200, user_body()), (200, billing_body()));
        let _base = Env::set("GROK_SUB_BASE_URL", &mock.url);
        let _version = Env::set("CHELA_GROK_CLIENT_VERSION", "1.2.3");
        let text = run().expect("report");
        assert_eq!(
            text,
            "Period: monthly 2026-12-01 \u{2192} 2027-01-01\n\
             Credits used: 9%\n\
             \u{20} grok: 8%\n\
             Additional usage: ok $0.00 of $2.00 (resets 2027-01-01T00:00:00Z)\n\
             Prepaid balance: $0.00"
        );
        assert_no_identity(&text);
        assert_eq!(mock.user_hits.load(std::sync::atomic::Ordering::SeqCst), 1);
        assert_eq!(
            mock.billing_hits.load(std::sync::atomic::Ordering::SeqCst),
            1
        );
        let requests = mock.requests.lock().expect("requests").clone();
        assert!(requests[1]
            .to_ascii_lowercase()
            .contains(&format!("x-userid: {FAKE_USER}")));
        assert!(requests[0].contains(&format!("Bearer {FAKE_BEARER}")));
    }

    #[test]
    fn user_id_with_crlf_skips_billing() {
        let _lock = crate::test_env_lock();
        let _home = Isolated::new("crlf");
        stage();
        let user =
            r#"{"userId":"bad\r\nid","email":"nobody@example.invalid","firstName":"FAKEFIRST"}"#;
        let mock = Mock::start((200, user.to_string()), (200, billing_body()));
        let _base = Env::set("GROK_SUB_BASE_URL", &mock.url);
        let _version = Env::set("CHELA_GROK_CLIENT_VERSION", "1.2.3");
        let error = run().expect_err("bad id");
        assert_eq!(error.to_string(), BAD_USER);
        assert_eq!(error.exit_status(), 1);
        assert_eq!(mock.user_hits.load(std::sync::atomic::Ordering::SeqCst), 1);
        assert_eq!(
            mock.billing_hits.load(std::sync::atomic::Ordering::SeqCst),
            0
        );
        assert_no_identity(&error.to_string());
    }

    #[test]
    fn http_401_is_exit_3() {
        let _lock = crate::test_env_lock();
        let _home = Isolated::new("auth");
        stage();
        let mock = Mock::start(
            (
                401,
                format!(r#"{{"email":"nobody@example.invalid","token":"{FAKE_BEARER}"}}"#),
            ),
            (200, billing_body()),
        );
        let _base = Env::set("GROK_SUB_BASE_URL", &mock.url);
        let _version = Env::set("CHELA_GROK_CLIENT_VERSION", "1.2.3");
        let error = run().expect_err("401");
        assert_eq!(error.to_string(), AUTH_FAILED);
        assert_eq!(error.exit_status(), 3);
        assert!(matches!(error, GrokUsageError::Auth(_)));
        assert_eq!(
            mock.billing_hits.load(std::sync::atomic::Ordering::SeqCst),
            0
        );
        assert_no_identity(&error.to_string());
    }

    #[test]
    fn no_login_is_exit_3() {
        let _lock = crate::test_env_lock();
        let _home = Isolated::new("none");
        let _base = Env::set("GROK_SUB_BASE_URL", "http://127.0.0.1:9/v1/responses");
        let _version = Env::set("CHELA_GROK_CLIENT_VERSION", "1.2.3");
        let error = run().expect_err("no login");
        assert_eq!(error.to_string(), NO_LOGIN);
        assert_eq!(error.exit_status(), 3);
        assert!(!error.to_string().contains('@'));
    }

    #[test]
    fn resolve_failure_maps_static_login_errors_and_hides_the_rest() {
        let rejected = crate::ApiError::Auth(crate::login_grok::GROK_REFRESH_REJECTED.into());
        let expired = crate::ApiError::Auth(crate::login_grok::GROK_EXPIRED_NO_REFRESH.into());
        for error in [rejected, expired] {
            let mapped = resolve_failure(&error);
            assert_eq!(mapped.to_string(), AUTH_FAILED);
            assert_eq!(mapped.exit_status(), 3);
            assert!(matches!(mapped, GrokUsageError::Auth(_)));
        }
    }

    /// B2: a transport `Http` names the refresh, hides the inner text, and stays exit 1.
    #[test]
    fn resolve_failure_http_names_transport_and_hides_the_inner_text() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
        let port = listener.local_addr().expect("addr").port();
        drop(listener);
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("runtime");
        let error = runtime
            .block_on(async {
                reqwest::Client::builder()
                    .no_proxy()
                    .connect_timeout(std::time::Duration::from_secs(2))
                    .timeout(std::time::Duration::from_secs(2))
                    .build()
                    .expect("client")
                    .get(format!("http://127.0.0.1:{port}/SECRET-INNER"))
                    .send()
                    .await
            })
            .expect_err("connection refused");
        let error = crate::ApiError::Http(error.without_url());
        let via_resolve = resolve_failure(&error);
        let via_usage = usage_error(error);
        for mapped in [via_resolve, via_usage] {
            assert_eq!(mapped.to_string(), REFRESH_TRANSPORT);
            assert_eq!(mapped.exit_status(), 1);
            assert!(matches!(mapped, GrokUsageError::Failed(_)));
            assert!(!mapped.to_string().contains("SECRET-INNER"), "{mapped}");
            assert!(
                !mapped.to_string().contains("credential unreadable"),
                "{mapped}"
            );
        }
    }

    /// B3: `Io` and `Json` name the refresh and hide the inner text.
    #[test]
    fn resolve_failure_io_and_json_name_transport_and_hide_the_inner_text() {
        let secret = "SECRET-INNER";
        let io = crate::ApiError::Io(std::io::Error::other(secret));
        let json_error = serde_json::from_str::<Value>(secret).expect_err("json");
        let json_inner = json_error.to_string();
        let json = crate::ApiError::Json(json_error);
        for error in [io, json] {
            let mapped = resolve_failure(&error);
            assert_eq!(mapped.to_string(), REFRESH_TRANSPORT);
            assert_eq!(mapped.exit_status(), 1);
            assert!(!mapped.to_string().contains(secret), "{mapped}");
            assert!(
                !json_inner.is_empty() && !mapped.to_string().contains(&json_inner),
                "inner json text in {mapped}"
            );
        }
        // The usage path keeps a pre-refresh store failure on the unreadable message.
        let store = crate::ApiError::Io(std::io::Error::other(secret));
        let unread = usage_error(store);
        assert_eq!(unread.to_string(), UNREADABLE);
        assert!(!unread.to_string().contains(secret), "{unread}");
    }

    /// chela#1256: Io, Json and Auth save failures after a refresh all say the refresh
    /// token may be invalid, and none of them print the cause.
    #[test]
    fn save_failure_after_refresh_uses_the_fixed_note_and_hides_the_cause() {
        let sentinel = "SENTINEL-SAVE-CAUSE";
        let json_error = serde_json::from_str::<Value>(sentinel).expect_err("json");
        let json_text = json_error.to_string();
        assert!(json_text.contains("expected"), "{json_text}");
        let errors = [
            crate::login_grok::refreshed_but_not_saved(crate::ApiError::Io(std::io::Error::other(
                sentinel,
            ))),
            crate::login_grok::refreshed_but_not_saved(crate::ApiError::Json(json_error)),
            crate::login_grok::refreshed_but_not_saved(crate::ApiError::Auth(sentinel.into())),
        ];
        for error in errors {
            let mapped = usage_error(error);
            assert_eq!(mapped.to_string(), REFRESH_NOT_SAVED);
            assert_eq!(mapped.exit_status(), 1);
            assert!(!mapped.to_string().contains(sentinel), "{mapped}");
            assert!(!mapped.to_string().contains(&json_text), "{mapped}");
        }
        // Through `resolve_grok_with`: dropping `.map_err(refreshed_but_not_saved)` is UNREADABLE.
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _lock = crate::test_env_lock();
            let home = Isolated::new("unsaved");
            let dir = home.dir.join("grok-auth");
            stage_dead(sentinel);
            std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o500)).unwrap();
            let body = r#"{"access_token":"n","refresh_token":"r","expires_in":3600}"#;
            let error = at(&serve_refresh_body(body, 0)).expect_err("save");
            let _ = std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700));
            assert_eq!(error.to_string(), REFRESH_NOT_SAVED);
            assert!(!error.to_string().contains(sentinel), "{error}");
        }
    }

    /// B4: a non-static auth error, and variants that are not transport, stay unreadable.
    #[test]
    fn resolve_failure_keeps_auth_and_other_variants() {
        let secret = "SECRET-INNER";
        let auth = crate::ApiError::Auth(secret.into());
        let mapped = resolve_failure(&auth);
        assert_eq!(mapped.to_string(), UNREADABLE);
        assert_eq!(mapped.exit_status(), 1);
        assert!(matches!(mapped, GrokUsageError::Failed(_)));
        assert!(!mapped.to_string().contains(secret), "{mapped}");
        let other = resolve_failure(&crate::ApiError::MissingCodexAuth);
        assert_eq!(other.to_string(), UNREADABLE);
        assert_eq!(other.exit_status(), 1);
        assert!(matches!(other, GrokUsageError::Failed(_)));
    }

    /// B9: a rotated credential that is already expired is a login failure (exit 3).
    #[test]
    fn rotated_expired_refresh_maps_to_login_hint_exit_3() {
        let error = crate::ApiError::Auth(crate::login_grok::GROK_ROTATED_EXPIRED.into());
        let mapped = resolve_failure(&error);
        assert_eq!(mapped.to_string(), AUTH_FAILED);
        assert!(mapped.to_string().contains("chela login grok"), "{mapped}");
        assert_eq!(mapped.exit_status(), 3);
        assert!(matches!(mapped, GrokUsageError::Auth(_)));
    }

    /// B10: a token-endpoint 500 names the status and is not "credential unreadable".
    #[test]
    fn token_refresh_http_500_names_the_status_and_exits_1() {
        let error = crate::grok_auth::grok_status_error_from_body(
            reqwest::StatusCode::INTERNAL_SERVER_ERROR,
            None,
            "boom-secret-body",
            &[],
        );
        let shown = error.to_string();
        assert!(shown.contains("grok returned 500"), "{shown}");
        let mapped = resolve_failure(&error);
        let text = mapped.to_string();
        assert!(text.contains("Grok token refresh failed"), "{text}");
        assert!(text.contains("500"), "{text}");
        assert_eq!(mapped.exit_status(), 1);
        assert!(!text.contains("credential unreadable"), "{text}");
        assert!(!text.contains("boom-secret-body"), "{text}");
    }

    #[test]
    fn expired_credential_without_refresh_exits_3() {
        let _lock = crate::test_env_lock();
        let _home = Isolated::new("expired");
        let auth = crate::CodexAuth {
            access_token: "expired-access-not-a-token".to_string(),
            refresh_token: String::new(),
            expires_at: 1,
            account_id: String::new(),
        };
        crate::codex_auth_store::save_login_in(
            crate::codex_auth_store::AuthStore::Grok,
            "default",
            &auth,
        )
        .expect("stage");
        let _base = Env::set("GROK_SUB_BASE_URL", "http://127.0.0.1:9/v1/responses");
        let error = run().expect_err("expired");
        assert_eq!(error.to_string(), AUTH_FAILED);
        assert_eq!(error.exit_status(), 3);
        assert!(!error.to_string().contains("expired-access-not-a-token"));
    }

    /// chela#1256: a 2xx non-JSON refresh is a refresh failure, not an unreadable store.
    #[test]
    fn refresh_response_that_is_not_json_is_a_refresh_failure() {
        let _lock = crate::test_env_lock();
        let _home = Isolated::new("refresh-json");
        let auth = crate::CodexAuth {
            access_token: "fake-expired-access-not-real".to_string(),
            refresh_token: "fake-usage-refresh-not-real".to_string(),
            expires_at: 1,
            account_id: String::new(),
        };
        crate::codex_auth_store::save_login_in(
            crate::codex_auth_store::AuthStore::Grok,
            "default",
            &auth,
        )
        .expect("stage");
        let sentinel = "SENTINEL-NOT-JSON";
        let issuer = serve_refresh_body(sentinel, 0);
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("runtime");
        let error = runtime
            .block_on(fetch_report_at(&issuer))
            .expect_err("invalid refresh json");
        assert_eq!(error.to_string(), REFRESH_TRANSPORT);
        assert_eq!(error.exit_status(), 1);
        assert!(!error.to_string().contains(sentinel), "{error}");
        assert!(
            !error.to_string().contains("credential unreadable"),
            "{error}"
        );
    }

    #[rustfmt::skip] // one line: LOC budget
    fn stage_dead(refresh: &str) {
        crate::codex_auth_store::save_login_in(crate::codex_auth_store::AuthStore::Grok, "default", &crate::CodexAuth { access_token: "fake-expired-access-not-real".into(), refresh_token: refresh.into(), expires_at: 1, account_id: String::new() }).expect("stage");
    }

    #[rustfmt::skip] // one line: LOC budget
    fn at(issuer: &str) -> Result<String, GrokUsageError> {
        tokio::runtime::Builder::new_current_thread().enable_all().build().expect("runtime").block_on(fetch_report_at(issuer))
    }

    #[rustfmt::skip] // one line: LOC budget
    fn at_err(issuer: &str) -> crate::ApiError {
        tokio::runtime::Builder::new_current_thread().enable_all().build().expect("runtime").block_on(crate::login_grok::resolve_grok_at(issuer, "default")).expect_err("resolve")
    }

    /// `extra` bytes are claimed and never sent, so `response.text()` fails.
    fn serve_refresh_body(body: &str, extra: usize) -> String {
        let listener = std::net::TcpListener::bind(("127.0.0.1", 0)).expect("bind");
        let port = listener.local_addr().expect("addr").port();
        let body = body.to_string();
        std::thread::spawn(move || {
            let Ok((mut stream, _)) = listener.accept() else {
                return;
            };
            let _ = read_request(&mut stream);
            let response = format!(
                "HTTP/1.1 200 OK\r\ncontent-type: text/plain\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}",
                body.len().saturating_add(extra)
            );
            let _ = std::io::Write::write_all(&mut stream, response.as_bytes());
            let _ = std::io::Write::flush(&mut stream);
            let _ = stream.shutdown(std::net::Shutdown::Both);
        });
        format!("http://127.0.0.1:{port}")
    }

    /// A short 2xx body is a refresh failure. `Auth("could not be read")` would be UNREADABLE.
    #[test]
    fn refresh_body_that_cannot_be_read_is_a_refresh_failure() {
        let _lock = crate::test_env_lock();
        let _home = Isolated::new("refresh-short");
        stage_dead("SENTINEL-BODY-READ");
        let body = r#"{"access_token":"a","refresh_token":"b","expires_in":3600}"#;
        let error = at(&serve_refresh_body(body, 64)).expect_err("short");
        assert_eq!(error.to_string(), REFRESH_TRANSPORT);
        assert!(!error.to_string().contains("SENTINEL-BODY-READ"), "{error}");
    }

    /// A corrupt store file stays unreadable. Deleting the load-step `Json` mapping
    /// makes this expect [`REFRESH_TRANSPORT`].
    #[test]
    fn unreadable_store_exits_1_without_inner_text() {
        let _lock = crate::test_env_lock();
        let home = Isolated::new("corrupt");
        let dir = home.dir.join("grok-auth");
        std::fs::create_dir_all(&dir).expect("dir");
        std::fs::write(dir.join("default.json"), "SECRET-INNER not json").expect("write");
        let error = run().expect_err("json");
        assert_eq!(
            error.to_string(),
            "usage grok failed: Grok credential unreadable"
        );
        assert_eq!(error.exit_status(), 1);
        assert!(!error.to_string().contains("SECRET-INNER"), "{error}");
        let raw = at_err("http://127.0.0.1:1");
        let (code, message) = crate::error::classify_auth_failure(&raw);
        assert_eq!(code, crate::error::CODE_CREDENTIAL_UNREADABLE);
        assert!(
            message.contains("credential store could not be read"),
            "{message}"
        );
        assert!(!message.contains("SECRET-INNER"), "{message}");
        std::fs::remove_file(dir.join("default.json")).expect("remove");
        std::fs::create_dir(dir.join("default.json")).expect("dir file");
        let error = run().expect_err("io");
        assert_eq!(
            error.to_string(),
            "usage grok failed: Grok credential unreadable"
        );
        assert_eq!(error.exit_status(), 1);
        assert!(!error.to_string().contains("Is a directory"), "{error}");
    }

    #[test]
    fn billing_strings_redact_user_id_and_bearer() {
        let _lock = crate::test_env_lock();
        let _home = Isolated::new("redact");
        stage();
        let billing = serde_json::json!({
            "config": {
                "currentPeriod": {
                    "type": FAKE_BEARER,
                    "start": FAKE_USER,
                    "end": "2027-01-01"
                },
                "creditUsagePercent": 9.0,
                "productUsage": [{"product": format!("{FAKE_USER}-plan"), "usagePercent": 8.0}]
            }
        })
        .to_string();
        let mock = Mock::start((200, user_body()), (200, billing));
        let _base = Env::set("GROK_SUB_BASE_URL", &mock.url);
        let _version = Env::set("CHELA_GROK_CLIENT_VERSION", "1.2.3");
        let text = run().expect("report");
        assert!(!text.contains(FAKE_BEARER), "{text}");
        assert!(!text.contains(FAKE_USER), "{text}");
        assert!(text.contains("[REDACTED]"), "{text}");
        assert!(text.contains("Credits used: 9%"), "{text}");
    }

    #[test]
    fn x_userid_header_is_sensitive() {
        let header = userid_header(FAKE_USER).expect("header");
        assert!(header.is_sensitive());
        assert_eq!(header.to_str().expect("ascii"), FAKE_USER);
        assert!(userid_header("bad\nid").is_err());
    }

    #[test]
    fn empty_billing_report_exits_1_and_keeps_the_message() {
        let _lock = crate::test_env_lock();
        let _home = Isolated::new("empty");
        stage();
        let mock = Mock::start((200, user_body()), (200, r#"{"config":{}}"#.to_string()));
        let _base = Env::set("GROK_SUB_BASE_URL", &mock.url);
        let _version = Env::set("CHELA_GROK_CLIENT_VERSION", "1.2.3");
        let error = run().expect_err("empty");
        assert_eq!(error.to_string(), EMPTY_REPORT);
        assert_eq!(error.exit_status(), 1);
        assert!(matches!(error, GrokUsageError::Failed(_)));
        assert_no_identity(&error.to_string());
        assert_eq!(
            mock.billing_hits.load(std::sync::atomic::Ordering::SeqCst),
            1
        );
    }
}
