//! xAI Grok subscription auth constants and the Grok CLI version lookup (chela#1240).
//!
//! The device-code login and refresh live in [`crate::login_grok`]; the credential is stored
//! by [`crate::codex_auth_store`] under [`crate::codex_auth_store::AuthStore::Grok`].

use std::time::Duration;

use crate::error::ApiError;

/// OAuth issuer for the xAI device flow and token refresh.
pub const GROK_ISSUER: &str = "https://auth.x.ai";
/// The registrable domain a Grok verification URL must be on (the host or a subdomain).
pub const GROK_VERIFY_DOMAIN: &str = "x.ai";

/// The public client id of the official Grok CLI. Using it is an accepted risk recorded on
/// chela#1240 (xAI may refuse it); the flow is reachable only through `chela login grok`.
pub const GROK_CLIENT_ID: &str = "b1a00492-073a-47ea-816f-4c329264a828";

/// Scopes requested at login. `offline_access` is what makes xAI return a refresh token.
pub const GROK_SCOPE: &str = "openid profile email offline_access grok-cli:access api:access \
                              conversations:read conversations:write";

/// The client version sent when neither version source gives a usable answer.
pub const GROK_VERSION_FLOOR: &str = "1.0.46";

/// Where the current Grok CLI version is published, tried in order.
const GROK_VERSION_URLS: [&str; 2] = [
    "https://x.ai/cli/stable",
    "https://storage.googleapis.com/grok-build-public-artifacts/cli/stable",
];

/// Bound on each version lookup.
const VERSION_TIMEOUT: Duration = Duration::from_secs(15);

/// How long a version lookup may run before one slow-lookup line is queued.
/// Two hosts at [`VERSION_TIMEOUT`] each is the 30s that line names. Tests use a
/// tiny threshold so a delayed mock stays fast.
#[cfg(not(test))]
const SLOW_VERSION_LOOKUP: Duration = Duration::from_secs(2);
#[cfg(test)]
const SLOW_VERSION_LOOKUP: Duration = Duration::from_millis(80);

/// Queued once, through the warn-once path, when a lookup outlasts [`SLOW_VERSION_LOOKUP`].
const SLOW_VERSION_WARNING: &str = "Grok client version lookup is slow (up to 30 s)\u{2026}";

static SLOW_VERSION_WARNED: std::sync::atomic::AtomicBool =
    std::sync::atomic::AtomicBool::new(false);

/// Longest version text accepted.
const MAX_VERSION_CHARS: usize = 32;

/// Env override for [`client_version`]. Tests set it so a build never reaches the network.
/// Accepted only when the whole value is `[0-9.]` and 1–32 characters; anything else is
/// ignored (a bad value must not become a header).
const CLIENT_VERSION_ENV: &str = "CHELA_GROK_CLIENT_VERSION";

/// The value for the `x-grok-client-version` header. Never an error: a failed or unusable
/// lookup falls back to [`GROK_VERSION_FLOOR`] with one warn-once line. Not cached across
/// processes. [`CLIENT_VERSION_ENV`], when it matches, wins and no request is made.
/// A fast lookup queues nothing. One still running after [`SLOW_VERSION_LOOKUP`] queues
/// [`SLOW_VERSION_WARNING`] once, on the warn-once path (chela#1062), and writes no stderr.
pub async fn client_version(http: &reqwest::Client) -> String {
    if let Some(version) = client_version_override() {
        return version;
    }
    version_warning_if_slow(http, &GROK_VERSION_URLS).await
}

/// [`client_version_from`] raced against [`SLOW_VERSION_LOOKUP`]. The slow line is queued
/// only while the lookup is still running, and only once per process.
async fn version_warning_if_slow(http: &reqwest::Client, urls: &[&str]) -> String {
    let lookup = client_version_from(http, urls);
    tokio::pin!(lookup);
    tokio::select! {
        biased;
        version = &mut lookup => version,
        () = tokio::time::sleep(SLOW_VERSION_LOOKUP) => {
            crate::codex_auth::warn_once(&SLOW_VERSION_WARNED, SLOW_VERSION_WARNING);
            lookup.await
        }
    }
}

/// One version lookup for a provider build arm: [`client_version`] against a short-lived
/// client. The `chela` crate does not depend on reqwest, so the client is built here.
pub async fn client_version_for_build() -> String {
    let client = chela_rpc::tls::client_builder().build();
    client_version(&client.expect("HTTP client")).await
}

/// [`CLIENT_VERSION_ENV`] when it is only digits and dots, 1–32 characters.
fn client_version_override() -> Option<String> {
    let value = std::env::var(CLIENT_VERSION_ENV).ok()?;
    let ok = (1..=MAX_VERSION_CHARS).contains(&value.len())
        && value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || byte == b'.');
    ok.then_some(value)
}

/// [`client_version`] with the sources injected (tests point it at a local listener).
pub(crate) async fn client_version_from(http: &reqwest::Client, urls: &[&str]) -> String {
    static WARNED: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
    let mut reasons = Vec::new();
    for url in urls {
        match fetch_version(http, url).await {
            Ok(version) => return version,
            Err(reason) => reasons.push(reason),
        }
    }
    crate::codex_auth::warn_once(
        &WARNED,
        &format!(
            "could not read the Grok CLI version ({}); sending {GROK_VERSION_FLOOR}",
            reasons.join("; ")
        ),
    );
    GROK_VERSION_FLOOR.to_string()
}

async fn fetch_version(http: &reqwest::Client, url: &str) -> Result<String, String> {
    let response = http
        .get(url)
        .timeout(VERSION_TIMEOUT)
        .send()
        .await
        .map_err(|error| error.without_url().to_string())?;
    let status = response.status();
    if !status.is_success() {
        return Err(format!("HTTP {status}"));
    }
    let text = response
        .text()
        .await
        .map_err(|error| error.without_url().to_string())?;
    validate_version(&text).ok_or_else(|| "the answer is not a version number".to_string())
}

/// The version in `text`, or `None`. The text is untrusted and goes into an HTTP header, so
/// only `[0-9.]`, digit-led, at most [`MAX_VERSION_CHARS`] is accepted (no CR/LF injection).
fn validate_version(text: &str) -> Option<String> {
    let trimmed = text.trim();
    let version = trimmed.strip_prefix('v').unwrap_or(trimmed);
    let ok = !version.is_empty()
        && version.len() <= MAX_VERSION_CHARS
        && version.starts_with(|c: char| c.is_ascii_digit())
        && version.chars().all(|c| c.is_ascii_digit() || c == '.');
    ok.then(|| version.to_string())
}

/// The `ApiError` for a non-2xx answer from `auth.x.ai`: the Codex classification and scrub
/// path, labelled `grok`. `secrets` are the values the request carried.
pub(crate) async fn grok_status_error(response: reqwest::Response, secrets: &[&str]) -> ApiError {
    let status = response.status();
    let retry_after = crate::error::retry_after_from_headers(response.headers());
    let body = crate::error::read_error_body(response).await;
    grok_status_error_from_body(status, retry_after, &body, secrets)
}

/// [`grok_status_error`] for a body that was already read.
pub(crate) fn grok_status_error_from_body(
    status: reqwest::StatusCode,
    retry_after: Option<Duration>,
    body: &str,
    secrets: &[&str],
) -> ApiError {
    crate::codex_auth::status_error_from_body(status, retry_after, body, secrets, "grok")
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Answers one connection with `status_line` and `body`; returns the URL.
    fn serve_once(status_line: &'static str, body: String) -> String {
        serve_after(status_line, body, None)
    }

    /// Like [`serve_once`], but holds the response until `release` is signalled, so the
    /// lookup is still running when the slow-lookup timer fires.
    fn serve_until_released(body: String) -> (String, std::sync::mpsc::Sender<()>) {
        let (release, gate) = std::sync::mpsc::channel();
        (serve_after("200 OK", body, Some(gate)), release)
    }

    fn serve_after(
        status_line: &'static str,
        body: String,
        gate: Option<std::sync::mpsc::Receiver<()>>,
    ) -> String {
        use std::io::{Read, Write};
        let listener = std::net::TcpListener::bind(("127.0.0.1", 0)).expect("bind");
        let port = listener.local_addr().expect("addr").port();
        std::thread::spawn(move || {
            if let Ok((mut stream, _)) = listener.accept() {
                let mut buffer = [0_u8; 4096];
                let _ = stream.read(&mut buffer);
                if let Some(gate) = gate {
                    let _ = gate.recv();
                }
                let response = format!(
                    "HTTP/1.1 {status_line}\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = stream.write_all(response.as_bytes());
                let _ = stream.flush();
            }
        });
        format!("http://127.0.0.1:{port}/cli/stable")
    }

    /// Runs one injected lookup and returns the version plus the slow-lookup lines it queued.
    /// Caller must not already hold [`crate::test_warn_queue_lock`] (the mutex is not reentrant).
    fn lookup_noting_slow(urls: &[&str]) -> (String, Vec<String>) {
        let _order = crate::test_warn_queue_lock();
        SLOW_VERSION_WARNED.store(false, std::sync::atomic::Ordering::Relaxed);
        let prior = crate::codex_auth::take_pending_warnings();
        let version =
            tokio::runtime::Runtime::new()
                .expect("runtime")
                .block_on(version_warning_if_slow(
                    &chela_rpc::tls::client_builder()
                        .build()
                        .expect("HTTP client"),
                    urls,
                ));
        let queued = crate::codex_auth::take_pending_warnings();
        for line in prior {
            crate::codex_auth::push_pending_warning_for_test(&line);
        }
        let (slow, other): (Vec<_>, Vec<_>) = queued
            .into_iter()
            .partition(|line| line == SLOW_VERSION_WARNING);
        for line in &other {
            crate::codex_auth::push_pending_warning_for_test(line);
        }
        (version, slow)
    }

    fn version_from(urls: &[&str]) -> String {
        tokio::runtime::Runtime::new()
            .expect("runtime")
            .block_on(client_version_from(
                &chela_rpc::tls::client_builder()
                    .build()
                    .expect("HTTP client"),
                urls,
            ))
    }

    #[test]
    fn version_accepts_plain_semver() {
        let url = serve_once("200 OK", "1.0.98\n".to_string());
        assert_eq!(version_from(&[&url]), "1.0.98");
    }

    #[test]
    fn version_strips_v_prefix() {
        let url = serve_once("200 OK", "  v2.3.4  ".to_string());
        assert_eq!(version_from(&[&url]), "2.3.4");
    }

    #[test]
    fn version_rejects_header_injection_and_long_text() {
        for bad in [
            "1.0.98\r\nx-evil: 1",
            "1.0.98 x",
            "beta",
            "",
            ".1",
            "v",
            &"1".repeat(MAX_VERSION_CHARS + 1),
        ] {
            assert_eq!(validate_version(bad), None, "{bad:?}");
        }
        assert_eq!(
            validate_version(&"1".repeat(MAX_VERSION_CHARS)).as_deref(),
            Some("1".repeat(MAX_VERSION_CHARS).as_str())
        );
        let url = serve_once("200 OK", "1.0.98\r\nx-evil: 1".to_string());
        assert_eq!(version_from(&[&url]), GROK_VERSION_FLOOR);
    }

    /// A failed first source falls through to the second; both failing gives the floor.
    #[test]
    fn version_falls_back_to_floor_on_error() {
        let second = serve_once("200 OK", "1.0.99".to_string());
        assert_eq!(version_from(&["http://127.0.0.1:1/", &second]), "1.0.99");
        let failing = serve_once("500 Internal Server Error", "boom".to_string());
        assert_eq!(
            version_from(&[&failing, "http://127.0.0.1:1/"]),
            GROK_VERSION_FLOOR
        );
    }

    #[test]
    fn grok_status_error_is_labelled_and_scrubbed() {
        let error = grok_status_error_from_body(
            reqwest::StatusCode::BAD_REQUEST,
            None,
            "bad fake-device-code-123456",
            &["fake-device-code-123456"],
        );
        let text = format!("{error} {error:?}");
        assert!(text.contains("grok returned 400"), "{text}");
        assert!(!text.contains("fake-device-code-123456"), "{text}");
    }

    #[test]
    fn client_version_override_accepts_only_digits_and_dots() {
        let _guard = crate::test_env_lock();
        let old = std::env::var_os(CLIENT_VERSION_ENV);
        let check = |value: &str, accepted: bool| {
            if value.is_empty() {
                std::env::remove_var(CLIENT_VERSION_ENV);
            } else {
                std::env::set_var(CLIENT_VERSION_ENV, value);
            }
            assert_eq!(
                client_version_override().as_deref(),
                accepted.then_some(value),
                "{value:?}"
            );
        };
        check("1.2.3", true);
        check("9", true);
        check("...", true);
        check("", false);
        check("v1.2.3", false);
        check("1.2.3 ", false);
        check("1.2.3-dev", false);
        check("1.2.3\n4", false);
        check(&"1".repeat(MAX_VERSION_CHARS), true);
        check(&"1".repeat(MAX_VERSION_CHARS + 1), false);
        // A matching override is what `client_version` returns, with no request.
        std::env::set_var(CLIENT_VERSION_ENV, "4.5.6");
        let got = tokio::runtime::Runtime::new()
            .expect("runtime")
            .block_on(client_version(
                &chela_rpc::tls::client_builder()
                    .build()
                    .expect("HTTP client"),
            ));
        assert_eq!(got, "4.5.6");
        match old {
            Some(old) => std::env::set_var(CLIENT_VERSION_ENV, old),
            None => std::env::remove_var(CLIENT_VERSION_ENV),
        }
    }

    /// A lookup that answers at once queues no slow-lookup warning.
    #[test]
    fn fast_version_lookup_queues_no_slow_warning() {
        let url = serve_once("200 OK", "1.2.3\n".to_string());
        let (version, slow) = lookup_noting_slow(&[&url]);
        assert_eq!(version, "1.2.3");
        assert!(slow.is_empty(), "{slow:?}");
    }

    /// A lookup still running after the threshold queues exactly one warn-once line.
    #[test]
    fn slow_version_lookup_queues_one_warning() {
        let (url, release) = serve_until_released("9.8.7".to_string());
        let _order = crate::test_warn_queue_lock();
        SLOW_VERSION_WARNED.store(false, std::sync::atomic::Ordering::Relaxed);
        let prior = crate::codex_auth::take_pending_warnings();
        let client = chela_rpc::tls::client_builder()
            .build()
            .expect("HTTP client");
        let urls = [url.as_str()];
        let observed = async {
            let lookup = version_warning_if_slow(&client, &urls);
            tokio::pin!(lookup);
            tokio::select! {
                biased;
                version = &mut lookup => panic!("lookup finished before the threshold: {version}"),
                () = tokio::time::sleep(SLOW_VERSION_LOOKUP + Duration::from_millis(40)) => {
                    let queued = crate::codex_auth::take_pending_warnings();
                    let slow: Vec<_> = queued
                        .iter()
                        .filter(|line| line.as_str() == SLOW_VERSION_WARNING)
                        .cloned()
                        .collect();
                    for line in queued
                        .iter()
                        .filter(|line| line.as_str() != SLOW_VERSION_WARNING)
                    {
                        crate::codex_auth::push_pending_warning_for_test(line);
                    }
                    assert_eq!(slow, vec![SLOW_VERSION_WARNING.to_string()], "{queued:?}");
                    let _ = release.send(());
                    let version = lookup.await;
                    let again = crate::codex_auth::take_pending_warnings();
                    assert!(
                        again.iter().all(|line| line != SLOW_VERSION_WARNING),
                        "a second line was queued: {again:?}"
                    );
                    for line in again {
                        crate::codex_auth::push_pending_warning_for_test(&line);
                    }
                    version
                }
            }
        };
        let version = tokio::runtime::Runtime::new()
            .expect("runtime")
            .block_on(observed);
        for line in prior {
            crate::codex_auth::push_pending_warning_for_test(&line);
        }
        assert_eq!(version, "9.8.7");
    }

    #[test]
    fn constants_match_the_observed_flow() {
        assert_eq!(GROK_ISSUER, "https://auth.x.ai");
        assert!(GROK_SCOPE.split(' ').any(|s| s == "offline_access"));
        assert_eq!(GROK_SCOPE.split(' ').count(), 8);
        assert!(validate_version(GROK_VERSION_FLOOR).is_some());
    }
}
