//! xAI Grok subscription auth constants and the Grok CLI version lookup (chela#1240).
//!
//! The device-code login and refresh live in [`crate::login_grok`]; the credential is stored
//! by [`crate::codex_auth_store`] under [`crate::codex_auth_store::AuthStore::Grok`].

use std::time::Duration;

use crate::error::ApiError;

/// OAuth issuer for the xAI device flow and token refresh.
pub const GROK_ISSUER: &str = "https://auth.x.ai";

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

/// Longest version text accepted.
const MAX_VERSION_CHARS: usize = 32;

/// Env override for [`client_version`]. Tests set it so a build never reaches the network.
/// Accepted only when the whole value is `[0-9.]` and 1–32 characters; anything else is
/// ignored (a bad value must not become a header).
const CLIENT_VERSION_ENV: &str = "CHELA_GROK_CLIENT_VERSION";

/// The value for the `x-grok-client-version` header. Never an error: a failed or unusable
/// lookup falls back to [`GROK_VERSION_FLOOR`] with one warn-once line. Not cached across
/// processes. [`CLIENT_VERSION_ENV`], when it matches, wins and no request is made.
pub async fn client_version(http: &reqwest::Client) -> String {
    if let Some(version) = client_version_override() {
        return version;
    }
    client_version_from(http, &GROK_VERSION_URLS).await
}

/// One version lookup for a provider build arm: [`client_version`] against a short-lived
/// client. The `chela` crate does not depend on reqwest, so the client is built here.
pub async fn client_version_for_build() -> String {
    client_version(&reqwest::Client::new()).await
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
        use std::io::{Read, Write};
        let listener = std::net::TcpListener::bind(("127.0.0.1", 0)).expect("bind");
        let port = listener.local_addr().expect("addr").port();
        std::thread::spawn(move || {
            if let Ok((mut stream, _)) = listener.accept() {
                let mut buffer = [0_u8; 4096];
                let _ = stream.read(&mut buffer);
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

    fn version_from(urls: &[&str]) -> String {
        tokio::runtime::Runtime::new()
            .expect("runtime")
            .block_on(client_version_from(&reqwest::Client::new(), urls))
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
            .block_on(client_version(&reqwest::Client::new()));
        assert_eq!(got, "4.5.6");
        match old {
            Some(old) => std::env::set_var(CLIENT_VERSION_ENV, old),
            None => std::env::remove_var(CLIENT_VERSION_ENV),
        }
    }

    #[test]
    fn constants_match_the_observed_flow() {
        assert_eq!(GROK_ISSUER, "https://auth.x.ai");
        assert!(GROK_SCOPE.split(' ').any(|s| s == "offline_access"));
        assert_eq!(GROK_SCOPE.split(' ').count(), 8);
        assert!(validate_version(GROK_VERSION_FLOOR).is_some());
    }
}
