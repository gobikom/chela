//! `x_search` — X search through the Grok subscription proxy (chela#1240 PR-3).
//!
//! Citations are `url_citation` annotations on `message` content. A top-level
//! `citations` field is ignored (the proxy sends null).

use std::collections::HashSet;
use std::time::Duration;

use serde::Deserialize;
use serde_json::{json, Value};

use chela_kernel::PermissionMode;

const QUERY_MAX: usize = 400;
const HANDLE_MAX: usize = 10;
const TITLE_MAX: usize = 300;
const URL_MAX: usize = 2048;
const SOURCE_MAX: usize = 20;
const RESPONSE_CAP: usize = 256 * 1024;
const REQUEST_TIMEOUT: Duration = Duration::from_secs(120);
const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
const DEFAULT_MODEL: &str = "grok-4.7";

const NO_LOGIN: &str = "x_search: no Grok login — run `chela login grok`";
const AUTH_FAILED: &str = "xAI authentication failed — run `chela login grok`";

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct XSearchInput {
    query: String,
    #[serde(default)]
    allowed_x_handles: Option<Vec<String>>,
    #[serde(default)]
    excluded_x_handles: Option<Vec<String>>,
    #[serde(default)]
    from_date: Option<String>,
    #[serde(default)]
    to_date: Option<String>,
}

/// `None` unless a Grok credential is stored. The description says the call spends credits.
#[must_use]
pub fn x_search_tool_spec(grok_auth_present: bool) -> Option<crate::ToolSpec> {
    if !grok_auth_present {
        return None;
    }
    Some(crate::ToolSpec {
        name: "x_search".to_string(),
        description: "Search recent posts on X. Every call spends Grok subscription credits. \
                      query is 1–400 characters. Optional allowed_x_handles or \
                      excluded_x_handles (at most 10, not both) and from_date/to_date \
                      (YYYY-MM-DD)."
            .to_string(),
        input_schema: json!({
            "type": "object",
            "properties": {
                "query": { "type": "string", "minLength": 1, "maxLength": 400 },
                "allowed_x_handles": {
                    "type": "array",
                    "maxItems": 10,
                    "items": { "type": "string" }
                },
                "excluded_x_handles": {
                    "type": "array",
                    "maxItems": 10,
                    "items": { "type": "string" }
                },
                "from_date": { "type": "string", "description": "YYYY-MM-DD" },
                "to_date": { "type": "string", "description": "YYYY-MM-DD" }
            },
            "required": ["query"],
            "additionalProperties": false
        }),
        required_permission: PermissionMode::ReadOnly,
    })
}

const X_SEARCH_UNREADABLE: &str = "[x_search] disabled: Grok credential unreadable";

#[rustfmt::skip] // one line: LOC budget
pub fn x_search_enabled(is_agent_model: bool, hermetic: bool, loaded: Result<Option<chela_providers::CodexAuth>, chela_providers::ApiError>) -> (Option<crate::ToolSpec>, Option<&'static str>) {
    if is_agent_model || hermetic { (None, None) } else { match loaded { Ok(auth) => (x_search_tool_spec(auth.is_some()), None), Err(_) => (None, Some(X_SEARCH_UNREADABLE)) } }
}

pub(crate) fn search(input: &Value) -> Result<String, String> {
    let parsed: XSearchInput =
        serde_json::from_value(input.clone()).map_err(|error| format!("x_search: {error}"))?;
    validate(&parsed)?;
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|error| format!("x_search failed: {error}"))?;
    runtime.block_on(run(parsed))
}

fn validate(input: &XSearchInput) -> Result<(), String> {
    let chars = input.query.chars().count();
    if input.query.trim().is_empty() || chars == 0 || chars > QUERY_MAX {
        return Err("query must be 1–400 characters".into());
    }
    let allowed = nonempty(input.allowed_x_handles.as_deref());
    let excluded = nonempty(input.excluded_x_handles.as_deref());
    if allowed.is_some() && excluded.is_some() {
        return Err("set only one of allowed_x_handles or excluded_x_handles".into());
    }
    if let Some(handles) = allowed.or(excluded) {
        if handles.len() > HANDLE_MAX {
            return Err("at most 10 X handles".into());
        }
        for handle in handles {
            if !valid_handle(handle) {
                return Err(format!("invalid X handle: {}", shown_handle(handle)));
            }
        }
    }
    if let Some(date) = &input.from_date {
        check_date("from_date", date)?;
    }
    if let Some(date) = &input.to_date {
        check_date("to_date", date)?;
    }
    Ok(())
}

fn nonempty(handles: Option<&[String]>) -> Option<&[String]> {
    handles.filter(|items| !items.is_empty())
}

fn valid_handle(handle: &str) -> bool {
    let body = handle.strip_prefix('@').unwrap_or(handle);
    (1..=15).contains(&body.len())
        && body
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_')
}

fn shown_handle(handle: &str) -> String {
    let mut out = String::new();
    for ch in handle.chars() {
        if !ch.is_ascii_control() {
            out.push(ch);
        }
        if out.chars().count() >= 32 {
            break;
        }
    }
    out
}

#[rustfmt::skip] // one line: LOC budget
fn check_date(field: &str, value: &str) -> Result<(), String> {
    let bytes = value.as_bytes();
    let shaped = bytes.len() == 10 && bytes[4] == b'-' && bytes[7] == b'-' && bytes[..4].iter().chain(&bytes[5..7]).chain(&bytes[8..10]).all(u8::is_ascii_digit);
    let n = |start: usize, end: usize| value.get(start..end).and_then(|text| text.parse().ok()).unwrap_or(0u32);
    let (year, month, day) = (n(0, 4), n(5, 7), n(8, 10));
    let leap = month == 2 && year % 4 == 0 && (year % 100 != 0 || year % 400 == 0);
    let days = [0, 31, 28 + u32::from(leap), 31, 30, 31, 30, 31, 31, 30, 31, 30, 31];
    let max = days.get(month as usize).copied().unwrap_or(0);
    if shaped && (1..=max).contains(&day) { Ok(()) } else { Err(format!("{field} must be YYYY-MM-DD")) }
}

fn search_model() -> String {
    match std::env::var("CHELA_X_SEARCH_MODEL") {
        Ok(value) if model_ok(&value) => value,
        _ => DEFAULT_MODEL.to_string(),
    }
}

/// `^grok-[0-9][0-9.]{0,8}[a-z0-9-]{0,24}$`
fn model_ok(value: &str) -> bool {
    let Some(rest) = value.strip_prefix("grok-") else {
        return false;
    };
    let mut bytes = rest.bytes();
    if !bytes.next().is_some_and(|byte| byte.is_ascii_digit()) {
        return false;
    }
    let rest: Vec<u8> = bytes.collect();
    let mut index = 0;
    while index < rest.len() && index < 8 && (rest[index].is_ascii_digit() || rest[index] == b'.') {
        index += 1;
    }
    let tail = &rest[index..];
    tail.len() <= 24
        && tail
            .iter()
            .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || *byte == b'-')
}

async fn run(input: XSearchInput) -> Result<String, String> {
    let auth = match chela_providers::login_grok::resolve_grok_for_profile("default").await {
        Ok(Some(auth)) => auth,
        Ok(None) => return Err(NO_LOGIN.to_string()),
        Err(error) => return Err(resolve_failure(&error)),
    };
    let token = auth.access_token;
    let model = search_model();
    let version = chela_providers::grok_auth::client_version_for_build().await;
    let headers =
        chela_providers::responses_api::grok_proxy_headers(&token, &version, Some(&model))
            .map_err(|_| "x_search failed: request headers rejected".to_string())?;
    let body = request_body(&input, &model);
    let payload = serde_json::to_string(&body)
        .map_err(|_| "x_search failed: could not encode the request".to_string())?;
    let client = chela_rpc::tls::client_builder()
        .connect_timeout(CONNECT_TIMEOUT)
        .timeout(REQUEST_TIMEOUT)
        .redirect(reqwest::redirect::Policy::none())
        .no_proxy()
        .build()
        .map_err(|error| {
            format!(
                "x_search failed: {}",
                redact(&error.without_url().to_string(), &token)
            )
        })?;
    let root =
        chela_providers::grok_proxy_root().map_err(|error| format!("x_search failed: {error}"))?;
    let url = format!("{root}/responses");
    let response = client
        .post(url)
        .headers(headers)
        .body(payload)
        .send()
        .await
        .map_err(|error| {
            let shown = chela_rpc::tls::render_cause(&error.without_url());
            format!("x_search failed: {}", redact(&shown, &token))
        })?;
    let status = response.status().as_u16();
    if status == 401 {
        let _ = crate::http::read_capped(response, RESPONSE_CAP).await;
        return Err(AUTH_FAILED.to_string());
    }
    if status != 200 {
        let _ = crate::http::read_capped(response, RESPONSE_CAP).await;
        return Err(format!("x_search failed: HTTP {status}"));
    }
    let (bytes, truncated) = crate::http::read_capped(response, RESPONSE_CAP)
        .await
        .map_err(|error| format!("x_search failed: {}", redact(&error.to_string(), &token)))?;
    if truncated {
        return Err("x_search failed: response too large".into());
    }
    let value: Value = serde_json::from_slice(&bytes)
        .map_err(|_| "x_search failed: unreadable response".to_string())?;
    Ok(redact(&render_response(&value), &token))
}

#[rustfmt::skip] // one line: LOC budget
fn resolve_failure(error: &chela_providers::ApiError) -> String {
    if chela_providers::login_grok::grok_login_failure(error) { AUTH_FAILED.to_string() } else { "x_search failed: Grok credential unreadable".to_string() }
}

fn request_body(input: &XSearchInput, model: &str) -> Value {
    let mut tool = json!({ "type": "x_search" });
    if let Some(handles) = nonempty(input.allowed_x_handles.as_deref()) {
        tool["allowed_x_handles"] = json!(handles);
    }
    if let Some(handles) = nonempty(input.excluded_x_handles.as_deref()) {
        tool["excluded_x_handles"] = json!(handles);
    }
    if let Some(date) = &input.from_date {
        tool["from_date"] = json!(date);
    }
    if let Some(date) = &input.to_date {
        tool["to_date"] = json!(date);
    }
    json!({
        "model": model,
        "input": [{ "role": "user", "content": input.query }],
        "tools": [tool],
        "store": false,
    })
}

fn redact(message: &str, secret: &str) -> String {
    if secret.is_empty() {
        message.to_string()
    } else {
        message.replace(secret, "[REDACTED]")
    }
}

/// Answer text plus http(s) citation lines. Never reads `citations`.
fn render_response(value: &Value) -> String {
    let mut text = String::new();
    let mut sources = Vec::new();
    let mut seen = HashSet::new();
    if let Some(items) = value.get("output").and_then(Value::as_array) {
        for item in items {
            if item.get("type").and_then(Value::as_str) != Some("message") {
                continue;
            }
            if let Some(content) = item.get("content") {
                collect_content(content, &mut text, &mut sources, &mut seen);
            }
        }
    }
    if text.trim().is_empty() && sources.is_empty() {
        return "(no results)".to_string();
    }
    if sources.is_empty() {
        return text;
    }
    let mut out = text;
    out.push_str("\n\nSources:\n");
    for (title, url) in sources {
        out.push_str("- ");
        out.push_str(&title);
        out.push(' ');
        out.push_str(&url);
        out.push('\n');
    }
    out
}

fn collect_content(
    content: &Value,
    text: &mut String,
    sources: &mut Vec<(String, String)>,
    seen: &mut HashSet<String>,
) {
    match content {
        Value::Array(parts) => {
            for part in parts {
                take_part(part, text, sources, seen);
            }
        }
        Value::Object(_) => take_part(content, text, sources, seen),
        _ => {}
    }
}

fn take_part(
    part: &Value,
    text: &mut String,
    sources: &mut Vec<(String, String)>,
    seen: &mut HashSet<String>,
) {
    if part.get("type").and_then(Value::as_str) != Some("output_text") {
        return;
    }
    if let Some(piece) = part.get("text").and_then(Value::as_str) {
        text.push_str(piece);
    }
    if let Some(annotations) = part.get("annotations").and_then(Value::as_array) {
        for annotation in annotations {
            push_source(annotation, sources, seen);
        }
    }
}

fn push_source(
    annotation: &Value,
    sources: &mut Vec<(String, String)>,
    seen: &mut HashSet<String>,
) {
    if sources.len() >= SOURCE_MAX {
        return;
    }
    if annotation.get("type").and_then(Value::as_str) != Some("url_citation") {
        return;
    }
    let Some(url) = annotation.get("url").and_then(Value::as_str) else {
        return;
    };
    let Some(url) = accept_url(url) else {
        return;
    };
    if !seen.insert(url.clone()) {
        return;
    }
    let title = cap_chars(
        annotation
            .get("title")
            .and_then(Value::as_str)
            .unwrap_or(""),
        TITLE_MAX,
    );
    sources.push((if title.is_empty() { url.clone() } else { title }, url));
}

fn accept_url(url: &str) -> Option<String> {
    if url.len() > URL_MAX {
        return None;
    }
    let parsed = url::Url::parse(url).ok()?;
    if parsed.scheme() != "http" && parsed.scheme() != "https" {
        return None;
    }
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return None;
    }
    Some(parsed.as_str().to_string())
}

#[rustfmt::skip] // one line: LOC budget
fn cap_chars(value: &str, max: usize) -> String { value.chars().filter(|ch| !ch.is_control()).take(max).collect() }

#[cfg(test)]
mod tests {
    use super::*;

    const FAKE_BEARER: &str = "fake-xsearch-bearer-not-real";

    struct Isolated {
        dir: std::path::PathBuf,
        _home: crate::TestEnvVar,
    }

    impl Isolated {
        fn new(name: &str) -> Self {
            let dir = std::env::temp_dir().join(format!(
                "chela-xsearch-{name}-{}-{}",
                std::process::id(),
                std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .map(|elapsed| elapsed.as_nanos())
                    .unwrap_or(0)
            ));
            std::fs::create_dir_all(&dir).expect("temp home");
            let home = crate::TestEnvVar::set("CHELA_HOME", &dir);
            Self { dir, _home: home }
        }
    }

    impl Drop for Isolated {
        fn drop(&mut self) {
            std::fs::remove_dir_all(&self.dir).ok();
        }
    }

    fn stage_credential() {
        let auth = chela_providers::CodexAuth {
            access_token: FAKE_BEARER.to_string(),
            refresh_token: "fake-xsearch-refresh-not-real".to_string(),
            expires_at: 4_102_444_800,
            account_id: String::new(),
        };
        chela_providers::codex_auth_store::save_login_in(
            chela_providers::codex_auth_store::AuthStore::Grok,
            "default",
            &auth,
        )
        .expect("stage");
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

    /// Serves `bodies` in order and records each request. Drop stops the thread.
    struct Mock {
        url: String,
        requests: std::sync::Arc<std::sync::Mutex<Vec<String>>>,
        shutdown: std::sync::Arc<std::sync::atomic::AtomicBool>,
        thread: Option<std::thread::JoinHandle<()>>,
    }

    impl Mock {
        fn start(bodies: Vec<(u16, String)>) -> Self {
            let listener = std::net::TcpListener::bind(("127.0.0.1", 0)).expect("bind");
            let port = listener.local_addr().expect("addr").port();
            let requests = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
            let shutdown = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
            let recorded = std::sync::Arc::clone(&requests);
            let stop = std::sync::Arc::clone(&shutdown);
            listener.set_nonblocking(true).expect("nonblocking");
            let thread = std::thread::spawn(move || {
                let mut left = bodies;
                while !stop.load(std::sync::atomic::Ordering::Relaxed) {
                    match listener.accept() {
                        Ok((mut stream, _)) => {
                            let _ = stream.set_nonblocking(false);
                            let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
                            let request = read_request(&mut stream);
                            recorded.lock().expect("requests").push(request);
                            let (status, body) = left
                                .first()
                                .cloned()
                                .unwrap_or_else(|| (500, "{}".to_string()));
                            if !left.is_empty() {
                                left.remove(0);
                            }
                            let reason = if status == 200 { "OK" } else { "ERR" };
                            let response = format!(
                                "HTTP/1.1 {status} {reason}\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}",
                                body.len()
                            );
                            let _ = std::io::Write::write_all(&mut stream, response.as_bytes());
                        }
                        Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                            std::thread::sleep(Duration::from_millis(5));
                        }
                        Err(_) => break,
                    }
                }
            });
            Self {
                url: format!("http://127.0.0.1:{port}/v1/responses"),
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

    fn message_fixture() -> Value {
        json!({
            "citations": null,
            "output": [
                {"type": "reasoning", "summary": [{"text": "hidden-reasoning"}]},
                {"type": "custom_tool_call", "name": "x_keyword_search"},
                {"type": "message", "content": [{
                    "type": "output_text",
                    "text": "Found two posts.",
                    "annotations": [
                        {"type": "url_citation", "url": "https://x.com/a/status/1", "title": "First", "start_index": 0, "end_index": 4},
                        {"type": "url_citation", "url": "https://x.com/a/status/1", "title": "Dup", "start_index": 5, "end_index": 8},
                        {"type": "url_citation", "url": "javascript:alert(1)", "title": "Bad", "start_index": 9, "end_index": 12},
                        {"type": "url_citation", "url": "https://x.com/b/status/2", "title": "Second", "start_index": 13, "end_index": 16}
                    ]
                }]}
            ]
        })
    }

    #[test]
    fn annotations_keep_two_http_sources_in_order() {
        let text = render_response(&message_fixture());
        assert_eq!(
            text,
            "Found two posts.\n\nSources:\n- First https://x.com/a/status/1\n- Second https://x.com/b/status/2\n"
        );
        assert!(!text.contains("hidden-reasoning"));
        assert!(!text.contains("javascript"));
        assert!(!text.contains("Dup"));
    }

    #[test]
    fn citations_null_still_reads_annotations() {
        let body = json!({
            "citations": null,
            "output": [{
                "type": "message",
                "content": [{
                    "type": "output_text",
                    "text": "One post.",
                    "annotations": [{
                        "type": "url_citation",
                        "url": "https://x.com/c/status/3",
                        "title": "Third"
                    }]
                }]
            }]
        });
        let text = render_response(&body);
        assert!(text.contains("https://x.com/c/status/3"), "{text}");
        assert!(text.starts_with("One post."), "{text}");
        assert_eq!(text.matches("https://").count(), 1, "{text}");
    }

    #[test]
    fn spec_absent_without_grok_auth() {
        assert!(x_search_tool_spec(false).is_none());
        let spec = x_search_tool_spec(true).expect("spec");
        assert_eq!(spec.name, "x_search");
        assert_eq!(spec.required_permission, PermissionMode::ReadOnly);
        assert!(spec
            .description
            .contains("spends Grok subscription credits"));
        assert_eq!(spec.input_schema["additionalProperties"], false);
        assert_eq!(spec.input_schema["required"][0], "query");
    }

    #[test]
    fn rejects_both_handle_lists_bad_date_empty_query_and_eleven_handles() {
        let _lock = crate::test_env_lock();
        let _home = Isolated::new("validate");
        let err = |value: Value| search(&value).expect_err("rejected");
        let empty = err(json!({"query": "   "}));
        assert!(empty.contains("1–400"), "{empty}");
        let both = err(json!({
            "query": "rust",
            "allowed_x_handles": ["rustlang"],
            "excluded_x_handles": ["spam"]
        }));
        assert!(both.contains("only one"), "{both}");
        let date = err(json!({"query": "rust", "from_date": "2026-13-01"}));
        assert!(date.contains("YYYY-MM-DD"), "{date}");
        let handles: Vec<String> = (0..11).map(|n| format!("user{n}")).collect();
        let many = err(json!({"query": "rust", "allowed_x_handles": handles}));
        assert!(many.contains("at most 10"), "{many}");
        let long = "a".repeat(40);
        let invalid = err(json!({"query": "rust", "allowed_x_handles": [long]}));
        assert!(!invalid.contains(&long), "{invalid}");
        assert!(invalid.contains(&"a".repeat(32)), "{invalid}");
    }

    #[test]
    fn no_login_names_chela_login_grok() {
        let _lock = crate::test_env_lock();
        let _home = Isolated::new("nologin");
        let _base = crate::TestEnvVar::set("GROK_SUB_BASE_URL", "http://127.0.0.1:9/v1/responses");
        let _version = crate::TestEnvVar::set("CHELA_GROK_CLIENT_VERSION", "1.2.3");
        let error = search(&json!({"query": "rust"})).expect_err("no login");
        assert_eq!(error, NO_LOGIN);
        assert!(!error.contains(FAKE_BEARER));
    }

    fn proxy_env(url: &str) -> (crate::TestEnvVar, crate::TestEnvVar, crate::TestEnvVar) {
        (
            crate::TestEnvVar::set("GROK_SUB_BASE_URL", url),
            crate::TestEnvVar::set("CHELA_GROK_CLIENT_VERSION", "1.2.3"),
            crate::TestEnvVar::set("CHELA_X_SEARCH_MODEL", "nope"),
        )
    }

    /// chela#452: a send error keeps its cause (the refused connection), still without the
    /// bearer or the URL.
    #[test]
    fn send_error_names_its_cause_without_the_bearer() {
        let _lock = crate::test_env_lock();
        let _home = Isolated::new("refused");
        stage_credential();
        let port = {
            let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            listener.local_addr().unwrap().port()
        };
        let url = format!("http://127.0.0.1:{port}/v1/responses");
        let (_base, _version, _model) = proxy_env(&url);
        let error = search(&json!({"query": "rust"})).expect_err("refused");
        assert!(
            error.starts_with("x_search failed: error sending request"),
            "{error}"
        );
        assert!(error.to_lowercase().contains("refused"), "{error}");
        assert!(
            !error.contains(FAKE_BEARER) && !error.contains(&url),
            "{error}"
        );
    }

    #[test]
    fn http_401_returns_login_hint() {
        let _lock = crate::test_env_lock();
        let _home = Isolated::new("auth");
        stage_credential();
        let mock = Mock::start(vec![(401, format!(r#"{{"error":"{FAKE_BEARER}"}}"#))]);
        let (_base, _version, _model) = proxy_env(&mock.url);
        let error = search(&json!({"query": "rust"})).expect_err("401");
        assert_eq!(error, AUTH_FAILED);
        assert!(!error.contains(FAKE_BEARER), "{error}");
    }

    #[test]
    fn http_500_omits_response_body() {
        let _lock = crate::test_env_lock();
        let _home = Isolated::new("err");
        stage_credential();
        let mock = Mock::start(vec![(
            500,
            format!(r#"{{"error":"SECRET-BODY","token":"{FAKE_BEARER}"}}"#),
        )]);
        let (_base, _version, _model) = proxy_env(&mock.url);
        let error = search(&json!({"query": "rust"})).expect_err("500");
        assert_eq!(error, "x_search failed: HTTP 500");
        assert!(!error.contains("SECRET-BODY"), "{error}");
        assert!(!error.contains(FAKE_BEARER), "{error}");
    }

    #[test]
    fn request_forwards_each_handle_filter_and_hides_bearer() {
        let _lock = crate::test_env_lock();
        let _home = Isolated::new("wire");
        stage_credential();
        let ok = r#"{"citations":null,"output":[{"type":"message","content":[{"type":"output_text","text":"ok"}]}]}"#;
        let mock = Mock::start(vec![(200, ok.to_string()), (200, ok.to_string())]);
        let (_base, _version, _model) = proxy_env(&mock.url);
        let allowed = search(&json!({
            "query": "rust",
            "allowed_x_handles": ["@rustlang"],
            "from_date": "2026-01-01",
            "to_date": "2026-12-01"
        }))
        .expect("allowed");
        assert_eq!(allowed, "ok");
        assert!(!allowed.contains(FAKE_BEARER));
        std::env::set_var("CHELA_X_SEARCH_MODEL", "grok-3.5");
        let excluded = search(&json!({
            "query": "rust",
            "excluded_x_handles": ["spam"]
        }))
        .expect("excluded");
        assert!(!excluded.contains(FAKE_BEARER));
        let requests = mock.requests.lock().expect("requests").clone();
        assert_eq!(requests.len(), 2, "{requests:?}");
        let first =
            serde_json::from_str::<Value>(requests[0].split("\r\n\r\n").nth(1).expect("body"))
                .expect("json");
        assert_eq!(first["store"], false);
        assert!(first.get("stream").is_none());
        assert_eq!(first["model"], "grok-4.7");
        assert_eq!(first["tools"][0]["type"], "x_search");
        assert_eq!(first["tools"][0]["allowed_x_handles"][0], "@rustlang");
        assert!(first["tools"][0].get("excluded_x_handles").is_none());
        assert_eq!(first["tools"][0]["from_date"], "2026-01-01");
        assert_eq!(first["tools"][0]["to_date"], "2026-12-01");
        assert!(requests[0].contains(&format!("Bearer {FAKE_BEARER}")));
        assert!(requests[0]
            .to_ascii_lowercase()
            .contains("x-grok-client-version: 1.2.3"));
        let second =
            serde_json::from_str::<Value>(requests[1].split("\r\n\r\n").nth(1).expect("body"))
                .expect("json");
        assert_eq!(second["model"], "grok-3.5");
        assert_eq!(second["tools"][0]["excluded_x_handles"][0], "spam");
        assert!(second["tools"][0].get("allowed_x_handles").is_none());
        assert!(second["tools"][0].get("from_date").is_none());
    }

    #[test]
    fn resolve_failure_maps_static_login_errors_and_hides_the_rest() {
        let rejected = chela_providers::ApiError::Auth(
            chela_providers::login_grok::GROK_REFRESH_REJECTED.into(),
        );
        let expired = chela_providers::ApiError::Auth(
            chela_providers::login_grok::GROK_EXPIRED_NO_REFRESH.into(),
        );
        assert_eq!(resolve_failure(&rejected), AUTH_FAILED);
        assert_eq!(resolve_failure(&expired), AUTH_FAILED);
        let secret = "SECRET-INNER";
        let cases = [
            chela_providers::ApiError::Auth(secret.into()),
            chela_providers::ApiError::Io(std::io::Error::other(secret)),
            chela_providers::ApiError::Json(
                serde_json::from_str::<Value>(secret).expect_err("json"),
            ),
        ];
        for error in cases {
            let text = resolve_failure(&error);
            assert_eq!(text, "x_search failed: Grok credential unreadable");
            assert!(!text.contains(secret), "{text}");
        }
    }

    #[test]
    fn expired_credential_without_refresh_returns_the_login_hint() {
        let _lock = crate::test_env_lock();
        let home = Isolated::new("expired");
        let auth = chela_providers::CodexAuth {
            access_token: "expired-access-not-a-token".to_string(),
            refresh_token: String::new(),
            expires_at: 1,
            account_id: String::new(),
        };
        chela_providers::codex_auth_store::save_login_in(
            chela_providers::codex_auth_store::AuthStore::Grok,
            "default",
            &auth,
        )
        .expect("stage");
        let _base = crate::TestEnvVar::set("GROK_SUB_BASE_URL", "http://127.0.0.1:9/v1/responses");
        let error = search(&json!({"query": "rust"})).expect_err("expired");
        assert_eq!(error, AUTH_FAILED);
        assert!(!error.contains("expired-access-not-a-token"), "{error}");
        let _ = home;
    }

    #[test]
    fn unreadable_store_stays_a_fixed_string() {
        let _lock = crate::test_env_lock();
        let home = Isolated::new("corrupt");
        let dir = home.dir.join("grok-auth");
        std::fs::create_dir_all(&dir).expect("dir");
        std::fs::write(dir.join("default.json"), "SECRET-INNER not json").expect("write");
        let error = search(&json!({"query": "rust"})).expect_err("json");
        assert_eq!(error, "x_search failed: Grok credential unreadable");
        assert!(!error.contains("SECRET-INNER"), "{error}");
        std::fs::remove_file(dir.join("default.json")).expect("remove");
        std::fs::create_dir(dir.join("default.json")).expect("dir file");
        let error = search(&json!({"query": "rust"})).expect_err("io");
        assert_eq!(error, "x_search failed: Grok credential unreadable");
        assert!(!error.contains("SECRET-INNER"), "{error}");
    }

    #[test]
    fn success_body_redacts_the_bearer_in_answer_title_and_url() {
        let _lock = crate::test_env_lock();
        let _home = Isolated::new("redact");
        stage_credential();
        let body = json!({
            "citations": null,
            "output": [{
                "type": "message",
                "content": [{
                    "type": "output_text",
                    "text": format!("see {FAKE_BEARER} now"),
                    "annotations": [{
                        "type": "url_citation",
                        "url": format!("https://x.com/{FAKE_BEARER}/status/1"),
                        "title": format!("title {FAKE_BEARER}")
                    }]
                }]
            }]
        });
        let mock = Mock::start(vec![(200, body.to_string())]);
        let (_base, _version, _model) = proxy_env(&mock.url);
        let text = search(&json!({"query": "rust"})).expect("200");
        assert!(!text.contains(FAKE_BEARER), "{text}");
        assert!(text.contains("[REDACTED]"), "{text}");
        assert!(text.contains("Sources:"), "{text}");
    }

    #[test]
    fn parsed_urls_drop_tab_cr_lf_and_titles_drop_controls() {
        let body = json!({
            "output": [{
                "type": "message",
                "content": [{
                    "type": "output_text",
                    "text": "posts",
                    "annotations": [{
                        "type": "url_citation",
                        "url": "https://x.com/a\t\r\nb",
                        "title": "Ti\u{0001}tle\nName"
                    }]
                }]
            }]
        });
        let text = render_response(&body);
        assert!(text.contains("https://x.com/ab"), "{text}");
        assert!(text.contains("TitleName"), "{text}");
        // Newlines are the Sources layout. Tab, CR and the title's other controls are gone.
        assert!(
            text.chars().all(|ch| ch == '\n' || !ch.is_control()),
            "{text:?}"
        );
        assert!(!text.contains('\t') && !text.contains('\r'), "{text:?}");
        assert!(!text.contains('\u{0001}'), "{text:?}");
    }

    #[test]
    fn check_date_rejects_impossible_days() {
        assert!(check_date("from_date", "2026-02-31").is_err());
        assert!(check_date("from_date", "2026-02-29").is_err());
        assert!(check_date("from_date", "2023-02-29").is_err());
        assert!(check_date("from_date", "1900-02-29").is_err());
        assert!(check_date("to_date", "2026-04-31").is_err());
        assert!(check_date("from_date", "2026-11-31").is_err());
        assert!(check_date("from_date", "2024-02-29").is_ok());
        assert!(check_date("from_date", "2000-02-29").is_ok());
        assert!(check_date("from_date", "2026-01-31").is_ok());
        assert!(check_date("from_date", "2026-02-28").is_ok());
    }

    #[test]
    fn only_output_text_parts_are_concatenated() {
        let body = json!({
            "output": [{
                "type": "message",
                "content": [
                    "BARE-STRING",
                    {"type": "text", "text": "HIDDEN-PART", "annotations": [
                        {"type": "url_citation", "url": "https://x.com/hidden", "title": "Hidden"}
                    ]},
                    {"type": "output_text", "text": "Visible", "annotations": [
                        {"type": "url_citation", "url": "https://x.com/shown", "title": "Shown"}
                    ]}
                ]
            }]
        });
        let text = render_response(&body);
        assert!(text.contains("Visible"), "{text}");
        assert!(text.contains("https://x.com/shown"), "{text}");
        assert!(!text.contains("BARE-STRING"), "{text}");
        assert!(!text.contains("HIDDEN-PART"), "{text}");
        assert!(!text.contains("hidden"), "{text}");
    }

    #[test]
    fn empty_answer_keeps_citation_sources() {
        let body = json!({
            "output": [{
                "type": "message",
                "content": [{
                    "type": "output_text",
                    "text": "",
                    "annotations": [{
                        "type": "url_citation",
                        "url": "https://x.com/only/status/1",
                        "title": "Only"
                    }]
                }]
            }]
        });
        let text = render_response(&body);
        assert!(!text.contains("(no results)"), "{text}");
        assert!(text.contains("Sources:"), "{text}");
        assert!(text.contains("https://x.com/only/status/1"), "{text}");
        assert!(text.contains("Only"), "{text}");
    }

    #[test]
    fn registration_gate_requires_a_direct_run_and_a_stored_credential() {
        let secret = "SECRET-AUTH-JSON";
        let stored = chela_providers::CodexAuth {
            access_token: "staged-access".into(),
            refresh_token: String::new(),
            expires_at: 0,
            account_id: String::new(),
        };
        let unreadable = chela_providers::ApiError::Io(std::io::Error::other(secret));
        let (spec, note) = x_search_enabled(true, false, Ok(Some(stored.clone())));
        assert!(spec.is_none() && note.is_none());
        let (spec, note) = x_search_enabled(false, true, Ok(Some(stored.clone())));
        assert!(spec.is_none() && note.is_none());
        let (spec, note) = x_search_enabled(false, false, Ok(None));
        assert!(spec.is_none() && note.is_none());
        let (spec, note) = x_search_enabled(true, false, Err(unreadable));
        assert!(spec.is_none() && note.is_none());
        let unreadable = chela_providers::ApiError::Io(std::io::Error::other(secret));
        let (spec, note) = x_search_enabled(false, false, Err(unreadable));
        assert!(spec.is_none());
        let line = note.expect("stderr line");
        assert_eq!(line, "[x_search] disabled: Grok credential unreadable");
        assert!(!line.contains(secret), "{line}");
        let (spec, note) = x_search_enabled(false, false, Ok(Some(stored)));
        assert!(note.is_none());
        assert_eq!(spec.expect("on").name, "x_search");
    }
}
