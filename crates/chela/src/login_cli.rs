//! chela#50 part A: `chela logout <claude|codex|grok> [--json]`.
//!
//! Removes only chela's own stored login (codex and grok device-auth profile files, and the
//! `oauth` key of chela's credentials file). Never Claude Code's credential file and never an
//! environment variable, so the state reported afterwards can still be "signed in". Nothing
//! printed carries a token, a store path or an error text: a failure is a fixed code.

use std::future::Future;
use std::io::Write;
use std::ops::ControlFlow;
use std::pin::Pin;

use chela_providers::codex_auth::CodexAuth;
use chela_providers::codex_auth_store::ClearError;
use chela_providers::{ApiError, LoginError, LoginProgress};
use serde_json::{json, Value};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum LogoutTarget {
    Claude,
    Codex,
    Grok,
    /// An API-key provider or an unknown name. The name is never echoed back.
    Unsupported,
}

impl LogoutTarget {
    fn from_name(name: &str) -> Self {
        match name {
            "claude" | "anthropic" | "claude-sub" => Self::Claude,
            "codex" => Self::Codex,
            "grok" => Self::Grok,
            _ => Self::Unsupported,
        }
    }

    /// The `auth status` provider label.
    const fn label(self) -> &'static str {
        match self {
            Self::Claude => "anthropic",
            Self::Codex => "codex",
            Self::Grok => "grok",
            Self::Unsupported => "unsupported",
        }
    }

    /// The fixed failure code is the only thing a failed clear returns: no path, no text.
    fn clear(self) -> Result<bool, &'static str> {
        use chela_providers::codex_auth_store::{clear_login_in, AuthStore, ClearError};
        let store = |store| {
            clear_login_in(store, "default").map_err(|error| match error {
                ClearError::Locked => "store_locked",
                ClearError::Unsafe => "store_unsafe",
                ClearError::Failed => "store_clear_failed",
            })
        };
        match self {
            Self::Claude => {
                chela_providers::clear_chela_oauth_credentials().map_err(|e| match e.kind() {
                    std::io::ErrorKind::WouldBlock => "store_locked",
                    std::io::ErrorKind::PermissionDenied => "store_unsafe",
                    _ => "store_clear_failed",
                })
            }
            Self::Codex => store(AuthStore::Codex),
            Self::Grok => store(AuthStore::Grok),
            Self::Unsupported => Err("unsupported_provider"),
        }
    }
}

const LOGOUT_USAGE: &str = "usage: chela logout <claude|codex|grok> [--json]";

/// Parses the words after `logout`: one provider and an optional `--json`, in either order.
pub(crate) fn parse_logout(rest: &[String]) -> Result<(LogoutTarget, bool), String> {
    let json = rest.iter().filter(|a| *a == "--json").count();
    let names: Vec<_> = rest.iter().filter(|a| *a != "--json").collect();
    match (names.as_slice(), json) {
        ([name], 0 | 1) if !name.starts_with('-') => Ok((LogoutTarget::from_name(name), json == 1)),
        _ => Err(LOGOUT_USAGE.to_string()),
    }
}

/// The one JSON document for a finished logout and the exit code. `state` is the
/// `(signed_in, source)` pair `auth status` reports after the clear.
fn logout_document(
    label: &str,
    cleared: Result<bool, &str>,
    state: (Option<bool>, &str),
) -> (Value, i32) {
    match cleared {
        Ok(removed) => (
            json!({
                "schema": 1,
                "provider": label,
                "result": if removed { "signed_out" } else { "already_signed_out" },
                "signed_in": state.0,
                "source": state.1,
            }),
            0,
        ),
        Err(code) => (
            json!({"schema": 1, "provider": label, "result": "failed", "code": code}),
            chela_transport::ExitCode::Internal.code(),
        ),
    }
}

pub(crate) fn run_logout(target: LogoutTarget, json: bool) -> i32 {
    if target == LogoutTarget::Unsupported {
        let code = chela_transport::ExitCode::PolicyBlock.code();
        if json {
            let doc = json!({"schema": 1, "result": "failed", "code": "unsupported_provider"});
            return match super::write_status_json(&doc) {
                0 => code,
                other => other,
            };
        }
        chela_transport::feprintln!(
            "chela: logout supports claude, codex and grok; other providers have no stored login"
        );
        return code;
    }
    let label = target.label();
    let cleared = target.clear();
    let state = super::provider_auth_rows()
        .into_iter()
        .find(|row| row.provider == label)
        .map_or((None, "unknown"), |row| (row.signed_in, row.source));
    let (doc, code) = logout_document(label, cleared, state);
    if json {
        return match super::write_status_json(&doc) {
            0 => code,
            other => other,
        };
    }
    match doc["result"].as_str() {
        Some("signed_out") => chela_transport::fprintln!("{label}: signed out"),
        Some("already_signed_out") => chela_transport::fprintln!("{label}: already signed out"),
        _ => chela_transport::feprintln!(
            "chela: {label}: {}",
            match doc["code"].as_str() {
                Some("store_locked") =>
                    "the store is locked by another process; retry (a stale \
                    lock from a crashed process clears after about 30 s)",
                Some("store_unsafe") => "refusing a symlinked store; the stored login was kept",
                _ => "could not clear the stored login",
            }
        ),
    }
    if code == 0 && state.0 == Some(true) {
        chela_transport::fprintln!("{label}: still signed in (source: {})", state.1);
    }
    code
}

// ---- chela#50 part B: `chela login <codex|grok> --json` (NDJSON on stdout) ----------------
//
// Device-code providers only (claude-sub is a later part). One object per line, flushed per
// line, closed by exactly one terminal event. The only provider text that is printed is the
// user code and the verification URL the user must see; a failure is a fixed code, never a
// response body, a token or a path. Nothing is stored before the exchange succeeds.

pub(crate) type LoginTarget = LogoutTarget;

const LOGIN_JSON_USAGE: &str = "usage: chela login [claude|codex|grok] --json";
/// How often a login save that found the store lock busy is tried again (chela#396).
const SAVE_RETRIES: u32 = 4;
/// The pause between those tries (each try also waits for the lock itself).
const SAVE_RETRY_PAUSE: std::time::Duration = std::time::Duration::from_secs(1);
/// A device code or URL longer than this is not a real one.
const MAX_FIELD: usize = 200;

/// Parses the words after `login` when `--json` is among them: an optional provider (bare
/// `login` is claude-sub) and exactly one `--json`, in either order.
pub(crate) fn parse_login_json(rest: &[String]) -> Result<LoginTarget, String> {
    let json = rest.iter().filter(|a| *a == "--json").count();
    let names: Vec<_> = rest.iter().filter(|a| *a != "--json").collect();
    match (names.as_slice(), json) {
        ([], 1) => Ok(LoginTarget::Claude),
        ([name], 1) if !name.starts_with('-') => Ok(LoginTarget::from_name(name)),
        _ => Err(LOGIN_JSON_USAGE.to_string()),
    }
}

type Poll = Pin<Box<dyn Future<Output = Result<CodexAuth, ApiError>>>>;

/// Retryable flag and exit code for every fixed failure code.
fn code_info(code: &str) -> (bool, chela_transport::ExitCode) {
    use chela_transport::ExitCode::{Internal, PolicyBlock, ProviderAuth, Stopped};
    match code {
        "unsupported_provider" => (false, PolicyBlock),
        "provider_response_invalid" => (false, ProviderAuth),
        "store_unsafe" | "config_invalid" | "internal_error" => (false, Internal),
        "store_locked" | "store_write_failed" | "callback_unavailable" => (true, Internal),
        "cancelled" => (true, Stopped),
        // device_code_request_failed, exchange_failed, network_error, timed_out,
        // authorization_denied
        _ => (true, ProviderAuth),
    }
}

/// Writes one event line and flushes it. `false` when stdout is gone.
fn emit<W: Write>(out: &mut W, event: &Value) -> bool {
    serde_json::to_writer(&mut *out, event).is_ok() && writeln!(out).is_ok() && out.flush().is_ok()
}

/// The terminal failure event and the exit code. `provider` is absent for an unknown name,
/// which is never echoed.
fn login_failed<W: Write>(out: &mut W, provider: Option<&str>, code: &str) -> i32 {
    let (retryable, exit) = code_info(code);
    let mut event =
        json!({"schema": 1, "event": "login_failed", "code": code, "retryable": retryable});
    if let Some(provider) = provider {
        event["provider"] = json!(provider);
    }
    if emit(out, &event) {
        exit.code()
    } else {
        1
    }
}

/// Control and invisible formatting characters (Cc, and the Cf and line-separator ones that
/// can reorder or hide text or split a line: bidi marks and overrides, zero-width, BOM).
fn is_hidden(c: char) -> bool {
    c.is_control()
        || matches!(c,
            '\u{ad}' | '\u{61c}' | '\u{180e}' | '\u{200b}'..='\u{200f}'
            | '\u{2028}'..='\u{202e}' | '\u{2060}'..='\u{206f}' | '\u{feff}'
            | '\u{fff9}'..='\u{fffb}')
}

/// Hidden characters dropped, then non-empty and at most `cap` bytes; `None` when it is not
/// usable.
fn clean_capped(value: &str, cap: usize) -> Option<String> {
    let cleaned: String = value.chars().filter(|c| !is_hidden(*c)).collect();
    let cleaned = cleaned.trim();
    (!cleaned.is_empty() && cleaned.len() <= cap).then(|| cleaned.to_string())
}

/// The longest device user code accepted.
const MAX_USER_CODE: usize = 32;

/// A user code is only what a device code can contain: ASCII letters, digits and `-`, 1 to
/// [`MAX_USER_CODE`] characters. Anything else is refused whole, never stripped, so no
/// invisible or formatting character can reach a GUI (chela#396).
fn clean_user_code(value: &str) -> Option<String> {
    let ok = (1..=MAX_USER_CODE).contains(&value.len())
        && value.chars().all(|c| c.is_ascii_alphanumeric() || c == '-');
    ok.then(|| value.to_string())
}

/// An `https` URL pinned to the issuer's registrable `domain`: the parsed host is the domain or
/// one of its subdomains (no empty label) and the port is the default one, so a server-supplied URL cannot send
/// the person to another site (chela#396). The printed string is the parsed copy.
fn pinned_uri(value: &str, domain: &str) -> Option<String> {
    // A control or invisible character inside the URL is refused, not deleted (edge
    // whitespace is trimmed): deleting one could turn `evil.com<TAB>.x.ai` into a real host.
    if value.trim().chars().any(is_hidden) {
        return None;
    }
    let url = normalise_https(value, MAX_FIELD)?;
    let host = url.host_str()?;
    let on_domain = host == domain
        || host
            .strip_suffix(domain)
            .is_some_and(|front| front.ends_with('.'));
    let whole_labels = host.split('.').all(|label| !label.is_empty());
    (url.port().is_none() && on_domain && whole_labels).then(|| url.to_string())
}

/// The Grok verification URL for the text login, pinned like the JSON one (chela#396).
pub(crate) fn grok_verification_uri(value: &str) -> Option<String> {
    pinned_uri(value, chela_providers::grok_auth::GROK_VERIFY_DOMAIN)
}

/// The parsed `https` URL (punycode, ASCII, at most `cap` bytes once printed), or `None`.
/// Rejects whitespace, `\`, userinfo in any form (even an empty `@`), and IP hosts, so no
/// other parser can read a different host from what is printed. The printed string is the
/// parsed copy, never the original.
fn normalise_https(value: &str, cap: usize) -> Option<url::Url> {
    let cleaned = clean_capped(value, cap)?;
    if cleaned.contains(char::is_whitespace) || cleaned.contains('\\') {
        return None;
    }
    let authority = cleaned.split_once("://")?.1;
    let authority = authority.split(['/', '?', '#']).next()?;
    if authority.contains('@') {
        return None;
    }
    let url = url::Url::parse(&cleaned).ok()?;
    if url.scheme() != "https"
        || !url.username().is_empty()
        || url.password().is_some()
        || !matches!(url.host()?, url::Host::Domain(_))
    {
        return None;
    }
    let normal = url.as_str();
    (normal.is_ascii() && normal.len() <= cap).then_some(url)
}

/// The poll's failure as a fixed code. A timeout is the only Auth text told apart, and a
/// transport failure (`ApiError::Http` that is a connect, timeout or request error, in practice
/// the final token exchange: the poll retries those until the deadline) is `network_error`;
/// every other poll error (rejected, 5xx cap, a response body that does not decode) is
/// `exchange_failed`.
fn classify_poll_error(error: &ApiError) -> &'static str {
    match error {
        ApiError::Auth(message)
            if message.contains(chela_providers::login_codex::LOGIN_TIMED_OUT) =>
        {
            "timed_out"
        }
        // Only a transport failure; a body that could not be decoded stays `exchange_failed`.
        ApiError::Http(e) if e.is_connect() || e.is_timeout() || e.is_request() => "network_error",
        _ => "exchange_failed",
    }
}

/// One device-code login over injected `start` and `save`. Returns the exit code.
async fn device_flow<W, Fut>(
    label: &'static str,
    domain: &str,
    retry_pause: std::time::Duration,
    out: &mut W,
    start: impl FnOnce() -> Fut,
    mut save: impl FnMut(&CodexAuth) -> Result<(), ClearError>,
) -> i32
where
    W: Write,
    Fut: Future<Output = Result<((String, String), Poll), ApiError>>,
{
    let Ok(((code, uri), poll)) = start().await else {
        return login_failed(out, Some(label), "device_code_request_failed");
    };
    let (Some(user_code), Some(verification_uri)) =
        (clean_user_code(&code), pinned_uri(&uri, domain))
    else {
        return login_failed(out, Some(label), "provider_response_invalid");
    };
    let shown = json!({"schema": 1, "event": "device_code", "provider": label,
        "user_code": user_code, "verification_uri": verification_uri});
    let waiting = json!({"schema": 1, "event": "waiting", "provider": label});
    if !emit(out, &shown) || !emit(out, &waiting) {
        return 1;
    }
    let auth = match poll.await {
        Ok(auth) => auth,
        Err(error) => return login_failed(out, Some(label), classify_poll_error(&error)),
    };
    // A real write is the only way to learn the reader is gone (SIGPIPE is ignored): if it
    // fails, the credential is not stored and the flow stops.
    let authorized = json!({"schema": 1, "event": "authorized", "provider": label});
    if !emit(out, &authorized) {
        return 1;
    }
    // The approval is one-time, so a busy lock is waited out a few times before it is given up.
    let mut saved = save(&auth);
    for _ in 0..SAVE_RETRIES {
        if saved != Err(ClearError::Locked) {
            break;
        }
        tokio::time::sleep(retry_pause).await;
        saved = save(&auth);
    }
    if let Err(error) = saved {
        let code = match error {
            ClearError::Locked => "store_locked",
            ClearError::Unsafe => "store_unsafe",
            ClearError::Failed => "store_write_failed",
        };
        return login_failed(out, Some(label), code);
    }
    if emit(
        out,
        &json!({"schema": 1, "event": "login_complete", "provider": label}),
    ) {
        0
    } else {
        1
    }
}

/// The device-auth store a login target writes. One place, so the wiring is testable.
fn store_for(target: LoginTarget) -> chela_providers::codex_auth_store::AuthStore {
    use chela_providers::codex_auth_store::AuthStore;
    if target == LoginTarget::Grok {
        AuthStore::Grok
    } else {
        AuthStore::Codex
    }
}

pub(crate) fn run_login_json(target: LoginTarget) -> i32 {
    use chela_providers::codex_auth_store::save_login_checked;
    let mut out = chela_transport::scrub::FinalMaskWriter::new(std::io::stdout());
    let label = target.label();
    if target == LoginTarget::Claude {
        return run_claude_login_json(&mut out);
    }
    if !matches!(target, LoginTarget::Codex | LoginTarget::Grok) {
        // API-key providers and unknown names have no stored login.
        return login_failed(&mut out, None, "unsupported_provider");
    }
    let Ok(runtime) = tokio::runtime::Runtime::new() else {
        return login_failed(&mut out, Some(label), "internal_error");
    };
    let store = store_for(target);
    let save = |auth: &CodexAuth| {
        // The queued warn-once lines (such as the slow Grok version lookup) are dropped, not
        // printed: a client that reads stderr with stdout must only ever see event lines.
        drop(chela_providers::codex_auth::take_pending_warnings());
        save_login_checked(store, "default", auth)
    };
    let host = if target == LoginTarget::Codex {
        chela_providers::codex_auth::CODEX_VERIFY_DOMAIN
    } else {
        chela_providers::grok_auth::GROK_VERIFY_DOMAIN
    };

    if target == LoginTarget::Codex {
        let start = || async {
            let (info, poll) = chela_providers::login_codex::start_device_flow().await?;
            Ok(((info.user_code, info.verification_uri), poll as Poll))
        };
        runtime.block_on(device_flow(
            label,
            host,
            SAVE_RETRY_PAUSE,
            &mut out,
            start,
            save,
        ))
    } else {
        let start = || async {
            let (info, poll) = chela_providers::login_grok::start_device_flow().await?;
            Ok(((info.user_code, info.verification_uri), poll as Poll))
        };
        runtime.block_on(device_flow(
            label,
            host,
            SAVE_RETRY_PAUSE,
            &mut out,
            start,
            save,
        ))
    }
}

// ---- chela#50 part C: `chela login claude --json` (browser plus loopback) ------------------
//
// Same NDJSON stream and fixed codes as the device-code logins. There is no user code: a
// `browser` event says whether chela opened the page, and carries the one-time authorize URL
// only when it could not (the exposure the text mode already has). `authorized` is written
// after the code is exchanged and before the store is touched, so a closed stdout stops the
// login with nothing stored. No response body, code, token or path is ever printed.

const CLAUDE_LABEL: &str = LogoutTarget::Claude.label();
/// An authorize URL carries a client id, scopes, a PKCE challenge and a state: longer than a
/// device-code URL, still bounded.
const MAX_AUTHORIZE_URL: usize = 2048;

/// The host the Anthropic authorize endpoint lives on, read from the shipped constant.
fn pinned_authorize_host() -> Option<String> {
    let url = url::Url::parse(chela_providers::ANTHROPIC_AUTHORIZE_URL).ok()?;
    url.host_str().map(str::to_string)
}

/// The authorize URL as it may be printed: `https`, the pinned Anthropic host on the default
/// port, normalised, hidden characters dropped, length capped. `None` for anything else, so a
/// configured or hostile URL is never forwarded to a GUI that may open it.
fn authorize_event_url(value: &str) -> Option<String> {
    let url = normalise_https(value, MAX_AUTHORIZE_URL)?;
    let pinned = pinned_authorize_host()?;
    (url.port().is_none() && url.host_str() == Some(pinned.as_str())).then(|| url.to_string())
}

/// The fixed code for a failed claude-sub login. No wildcard arm: a new `LoginError` variant
/// fails to compile here until it is classified. No error text is ever returned.
fn login_error_code(error: &LoginError) -> &'static str {
    match error {
        LoginError::Denied { .. } | LoginError::StateMismatch => "authorization_denied",
        LoginError::Malformed(_) | LoginError::Exchange(_) => "exchange_failed",
        LoginError::TimedOut => "timed_out",
        LoginError::Config(_) => "config_invalid",
        LoginError::Bind(_) => "callback_unavailable",
        LoginError::Store(_) => "store_write_failed",
        LoginError::Aborted => "cancelled",
        LoginError::Io(_) => "internal_error",
    }
}

/// One claude-sub login over an injected `run`, which drives the flow and reports its progress
/// to the observer it is handed. Returns the exit code.
fn claude_flow<W: Write>(
    out: &mut W,
    run: impl FnOnce(&mut dyn FnMut(LoginProgress<'_>) -> ControlFlow<()>) -> Result<(), LoginError>,
) -> i32 {
    let (mut gone, mut bad_url) = (false, false);
    let result = {
        let mut observer = |progress: LoginProgress<'_>| {
            let event = match progress {
                LoginProgress::Listening { .. } | LoginProgress::Complete => {
                    return ControlFlow::Continue(());
                }
                LoginProgress::BrowserOpened => {
                    json!({"schema": 1, "event": "browser", "provider": CLAUDE_LABEL,
                        "opened": true})
                }
                LoginProgress::ManualUrl { url, .. } => match authorize_event_url(url) {
                    Some(url) => json!({"schema": 1, "event": "browser",
                        "provider": CLAUDE_LABEL, "opened": false, "authorize_url": url}),
                    None => {
                        bad_url = true;
                        return ControlFlow::Break(());
                    }
                },
                LoginProgress::Authorized => {
                    json!({"schema": 1, "event": "authorized", "provider": CLAUDE_LABEL})
                }
            };
            if emit(out, &event) {
                ControlFlow::Continue(())
            } else {
                gone = true;
                ControlFlow::Break(())
            }
        };
        run(&mut observer)
    };
    match result {
        Ok(()) => {
            let done = json!({"schema": 1, "event": "login_complete", "provider": CLAUDE_LABEL});
            if emit(out, &done) {
                0
            } else {
                1
            }
        }
        Err(_) if gone => 1,
        Err(_) if bad_url => login_failed(out, Some(CLAUDE_LABEL), "config_invalid"),
        Err(error) => login_failed(out, Some(CLAUDE_LABEL), login_error_code(&error)),
    }
}

/// A configured authorize URL is used as written: the browser is handed that exact string, so
/// it must be the string any URL shown to a person is made from. One with a hidden, control or
/// format character anywhere, or with edge whitespace, is not identical to its stripped form
/// and is refused (a zero-width character in the host would pass the pin on the stripped copy
/// while the opener reads the raw one). The host is not checked here: that pin is applied only
/// where a URL is emitted, so a configured issuer works as in text mode.
fn authorize_config_is_plain(value: &str) -> bool {
    !value.is_empty() && value == value.trim() && !value.chars().any(is_hidden)
}

fn run_claude_login_json<W: Write>(out: &mut W) -> i32 {
    // The load error names a path; it is dropped, not printed.
    let Ok(config) = chela_kernel::ChelaConfig::load() else {
        return login_failed(out, Some(CLAUDE_LABEL), "config_invalid");
    };
    let oauth = config.oauth();
    let authorize = oauth.map_or(chela_providers::ANTHROPIC_AUTHORIZE_URL, |o| {
        o.authorize_url.as_str()
    });
    claude_login_checked(out, authorize, |observer| {
        chela_providers::run_login_with(oauth, observer)
    })
}

/// Refuses a non-plain configured URL before `run` (which binds the listener) is called.
fn claude_login_checked<W: Write>(
    out: &mut W,
    authorize: &str,
    run: impl FnOnce(&mut dyn FnMut(LoginProgress<'_>) -> ControlFlow<()>) -> Result<(), LoginError>,
) -> i32 {
    if !authorize_config_is_plain(authorize) {
        return login_failed(out, Some(CLAUDE_LABEL), "config_invalid");
    }
    claude_flow(out, run)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The pinned form of `uri` for the test issuer host.
    fn clean_uri(uri: &str) -> Option<String> {
        pinned_uri(uri, "example.test")
    }

    fn words(args: &[&str]) -> Vec<String> {
        args.iter().map(|a| (*a).to_string()).collect()
    }

    #[test]
    fn parse_accepts_names_aliases_and_either_flag_order() {
        for (name, want) in [
            ("claude", LogoutTarget::Claude),
            ("anthropic", LogoutTarget::Claude),
            ("claude-sub", LogoutTarget::Claude),
            ("codex", LogoutTarget::Codex),
            ("grok", LogoutTarget::Grok),
            ("openai", LogoutTarget::Unsupported),
            ("nope", LogoutTarget::Unsupported),
        ] {
            assert_eq!(parse_logout(&words(&[name])), Ok((want, false)), "{name}");
            assert_eq!(parse_logout(&words(&[name, "--json"])), Ok((want, true)));
            assert_eq!(parse_logout(&words(&["--json", name])), Ok((want, true)));
        }
    }

    #[test]
    fn parse_rejects_missing_extra_and_repeated_words() {
        for bad in [
            &[][..],
            &["--json"],
            &["codex", "grok"],
            &["codex", "--json", "--json"],
            &["codex", "--bogus"],
            &["--bogus"],
        ] {
            assert_eq!(
                parse_logout(&words(bad)),
                Err(LOGOUT_USAGE.to_string()),
                "{bad:?}"
            );
        }
    }

    #[test]
    fn document_reports_each_result_with_fixed_fields_only() {
        let (doc, code) = logout_document("codex", Ok(true), (Some(false), "none"));
        assert_eq!(
            doc,
            json!({"schema":1,"provider":"codex","result":"signed_out",
                   "signed_in":false,"source":"none"})
        );
        assert_eq!(code, 0);
        let (doc, code) = logout_document("codex", Ok(false), (Some(false), "none"));
        assert_eq!(doc["result"], "already_signed_out");
        assert_eq!(code, 0);
        let (doc, code) = logout_document("anthropic", Ok(true), (Some(true), "env"));
        assert_eq!(
            (&doc["signed_in"], &doc["source"]),
            (&json!(true), &json!("env"))
        );
        assert_eq!(code, 0);
        let (doc, code) = logout_document(
            "grok",
            Err("store_clear_failed"),
            (Some(true), "device_auth"),
        );
        assert_eq!(
            doc,
            json!({"schema":1,"provider":"grok","result":"failed","code":"store_clear_failed"})
        );
        assert_eq!(code, 10);
    }

    // ---- part B: device-code login events -------------------------------------------------

    const CANARY_ACCESS: &str = "fake-login-access-canary";
    const CANARY_REFRESH: &str = "fake-login-refresh-canary";
    const CANARY_BODY: &str = "secret-body-canary";

    fn auth() -> CodexAuth {
        CodexAuth {
            access_token: CANARY_ACCESS.into(),
            refresh_token: CANARY_REFRESH.into(),
            expires_at: 4_102_444_800,
            account_id: "fake-login-account-canary".into(),
        }
    }

    type Start = Result<((String, String), Poll), ApiError>;

    fn start_with(code: &str, uri: &str, poll: Result<CodexAuth, ApiError>) -> Start {
        Ok((
            (code.to_string(), uri.to_string()),
            Box::pin(async move { poll }),
        ))
    }

    /// Runs `device_flow` with a fake start; returns the exit code, the stdout text and whether
    /// `save` was called (and with which access token).
    fn drive(start: Start, save: Result<(), ClearError>) -> (i32, String, Option<String>) {
        let mut out = Vec::new();
        let saved = std::cell::RefCell::new(None);
        let code = tokio::runtime::Builder::new_current_thread()
            .enable_time()
            .build()
            .unwrap()
            .block_on(device_flow(
                "codex",
                "example.test",
                std::time::Duration::ZERO,
                &mut out,
                || async { start },
                |auth: &CodexAuth| {
                    *saved.borrow_mut() = Some(auth.access_token.clone());
                    save
                },
            ));
        (code, String::from_utf8(out).unwrap(), saved.into_inner())
    }

    fn lines(text: &str) -> Vec<Value> {
        assert!(text.is_empty() || text.ends_with('\n'), "{text:?}");
        text.lines()
            .map(|l| serde_json::from_str(l).unwrap())
            .collect()
    }

    #[test]
    fn device_flow_emits_code_waiting_complete_in_order_and_saves_once() {
        let (exit, text, saved) = drive(
            start_with("ABCD-1234", "https://auth.example.test/device", Ok(auth())),
            Ok(()),
        );
        assert_eq!(exit, 0);
        assert_eq!(
            lines(&text),
            vec![
                json!({"schema":1,"event":"device_code","provider":"codex",
                       "user_code":"ABCD-1234","verification_uri":"https://auth.example.test/device"}),
                json!({"schema":1,"event":"waiting","provider":"codex"}),
                json!({"schema":1,"event":"authorized","provider":"codex"}),
                json!({"schema":1,"event":"login_complete","provider":"codex"}),
            ]
        );
        assert_eq!(saved.as_deref(), Some(CANARY_ACCESS));
        for needle in [CANARY_ACCESS, CANARY_REFRESH, "account-canary"] {
            assert!(!text.contains(needle), "{needle} leaked");
        }
    }

    #[test]
    fn poll_failure_is_a_fixed_code_and_never_the_response_text_and_nothing_is_saved() {
        let cases = [
            (ApiError::Auth(CANARY_BODY.into()), "exchange_failed", 3),
            (
                ApiError::Auth(format!(
                    "device code login timed out after 15 minutes {CANARY_BODY}"
                )),
                "timed_out",
                3,
            ),
            (ApiError::MissingApiKey, "exchange_failed", 3),
        ];
        for (error, want, exit_want) in cases {
            let (exit, text, saved) = drive(
                start_with("ABCD-1234", "https://auth.example.test/d", Err(error)),
                Ok(()),
            );
            let events = lines(&text);
            assert_eq!(events.len(), 3, "{text}");
            assert_eq!(
                events[2],
                json!({"schema":1,"event":"login_failed","provider":"codex",
                       "code":want,"retryable":true})
            );
            assert_eq!(exit, exit_want, "{want}");
            assert!(saved.is_none(), "{want}: nothing may be saved");
            assert!(
                !text.contains(CANARY_BODY) && !text.contains("login_complete"),
                "{text}"
            );
        }
    }

    #[test]
    fn start_failure_is_device_code_request_failed_with_no_code_event() {
        let (exit, text, saved) = drive(Err(ApiError::Auth(CANARY_BODY.into())), Ok(()));
        assert_eq!(
            lines(&text),
            vec![json!({"schema":1,"event":"login_failed","provider":"codex",
                        "code":"device_code_request_failed","retryable":true})]
        );
        assert_eq!(exit, chela_transport::ExitCode::ProviderAuth.code());
        assert!(saved.is_none() && !text.contains(CANARY_BODY));
    }

    #[test]
    fn unusable_user_code_or_url_is_provider_response_invalid_before_any_event() {
        let long = "x".repeat(MAX_FIELD + 1);
        let long_url = format!("https://auth.example.test/{}", "p".repeat(MAX_FIELD));
        for (code, uri) in [
            ("", "https://auth.example.test/d"),
            ("   ", "https://auth.example.test/d"),
            (long.as_str(), "https://auth.example.test/d"),
            ("ABCD", "javascript:alert(1)"),
            ("ABCD", "http://auth.example.test/d"),
            ("ABCD", "ftp://auth.example.test/d"),
            ("ABCD", "https://user:pw@auth.example.test/d"),
            ("ABCD", "https://auth.example.test/a b"),
            ("ABCD", "not a url"),
            ("ABCD", long_url.as_str()),
        ] {
            let (exit, text, saved) = drive(start_with(code, uri, Ok(auth())), Ok(()));
            assert_eq!(
                lines(&text),
                vec![json!({"schema":1,"event":"login_failed","provider":"codex",
                            "code":"provider_response_invalid","retryable":false})],
                "{code:?} {uri:?}"
            );
            assert_eq!(exit, chela_transport::ExitCode::ProviderAuth.code());
            assert!(saved.is_none());
        }
    }

    #[test]
    fn urls_are_emitted_normalised_and_hidden_characters_are_stripped() {
        // Loopback http is not a production need: https only, domain hosts only.
        for uri in [
            "http://127.0.0.1:8080/d",
            "http://localhost/d",
            "https://127.0.0.1/d",
            "https://0x7f.1/d",
            "https://[::1]/d",
            "https://@auth.example.test/d",
            "https://:@auth.example.test/d",
            "https://auth.example.test\\@evil.test/d",
            "https://auth.example.test/a\\b",
            "https:evil.test/x",
            "https://auth.example.test/d?x=a@b#f@g",
        ] {
            let ok_at_query = uri.ends_with("?x=a@b#f@g");
            assert_eq!(clean_uri(uri).is_some(), ok_at_query, "{uri}");
        }
        // The printed form is the parsed copy: scheme lower-cased, IDN as punycode.
        assert_eq!(
            clean_uri("HTTPS://AUTH.Example.test/d").as_deref(),
            Some("https://auth.example.test/d")
        );
        let idn = normalise_https("https://\u{430}pple.test/d", MAX_FIELD).expect("idn");
        let idn = idn.as_str();
        assert!(idn.is_ascii() && idn.starts_with("https://xn--"), "{idn}");
        let (exit, text, _) = drive(
            start_with("ABCD-1234", "https://auth.example.test/d\r\n", Ok(auth())),
            Ok(()),
        );
        assert_eq!(exit, 0);
        let first = &lines(&text)[0];
        assert_eq!(first["user_code"], "ABCD-1234");
        assert_eq!(first["verification_uri"], "https://auth.example.test/d");
        assert!(text.chars().all(|c| !is_hidden(c) || c == '\n'), "{text:?}");
        let url =
            normalise_https("https://auth.example.test/\u{202e}txt\u{200b}", MAX_FIELD).unwrap();
        let url = url.as_str();
        assert_eq!(url, "https://auth.example.test/txt");
    }

    /// The device code and the waiting line reach the writer before the poll runs: the poll
    /// itself checks, so emitting them after the poll goes red.
    #[test]
    fn device_code_and_waiting_are_written_before_the_poll_completes() {
        use std::cell::RefCell;
        use std::rc::Rc;
        #[derive(Clone, Default)]
        struct Shared(Rc<RefCell<Vec<u8>>>);
        impl Write for Shared {
            fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
                self.0.borrow_mut().extend_from_slice(buf);
                Ok(buf.len())
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }
        for fail in [false, true] {
            let shared = Shared::default();
            let seen = shared.clone();
            let poll: Poll = Box::pin(async move {
                let text = String::from_utf8(seen.0.borrow().clone()).unwrap();
                let events = lines(&text);
                assert_eq!(
                    events
                        .iter()
                        .map(|e| e["event"].clone())
                        .collect::<Vec<_>>(),
                    vec![json!("device_code"), json!("waiting")],
                    "the user must see the code before the poll finishes: {text}"
                );
                if fail {
                    Err(ApiError::Auth("x".into()))
                } else {
                    Ok(auth())
                }
            });
            let mut out = shared.clone();
            let exit = tokio::runtime::Builder::new_current_thread()
                .build()
                .unwrap()
                .block_on(device_flow(
                    "codex",
                    "example.test",
                    std::time::Duration::ZERO,
                    &mut out,
                    || async {
                        Ok((
                            (
                                "ABCD".to_string(),
                                "https://auth.example.test/d".to_string(),
                            ),
                            poll,
                        ))
                    },
                    |_: &CodexAuth| Ok(()),
                ));
            assert_eq!(exit == 0, !fail);
        }
    }

    /// Every event line is followed by its own flush (a GUI reads line by line).
    #[test]
    fn every_event_line_is_flushed_before_the_next() {
        #[derive(Default)]
        struct Recorder {
            pending: Vec<u8>,
            flushed: Vec<String>,
        }
        impl Write for Recorder {
            fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
                self.pending.extend_from_slice(buf);
                Ok(buf.len())
            }
            fn flush(&mut self) -> std::io::Result<()> {
                let chunk = String::from_utf8(std::mem::take(&mut self.pending)).unwrap();
                self.flushed.push(chunk);
                Ok(())
            }
        }
        let mut out = Recorder::default();
        let exit = tokio::runtime::Builder::new_current_thread()
            .build()
            .unwrap()
            .block_on(device_flow(
                "grok",
                "example.test",
                std::time::Duration::ZERO,
                &mut out,
                || async { start_with("ABCD", "https://auth.example.test/d", Ok(auth())) },
                |_: &CodexAuth| Ok(()),
            ));
        assert_eq!(exit, 0);
        assert!(out.pending.is_empty(), "bytes written but never flushed");
        assert_eq!(out.flushed.len(), 4);
        for chunk in &out.flushed {
            assert_eq!(
                chunk.matches('\n').count(),
                1,
                "one line per flush: {chunk:?}"
            );
            assert!(chunk.ends_with('\n'));
        }
    }

    /// A writer that works for the first `ok_lines` event lines and then fails every write.
    struct DiesAfter {
        ok_lines: usize,
        lines: usize,
    }
    impl Write for DiesAfter {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            if self.lines >= self.ok_lines {
                return Err(std::io::ErrorKind::BrokenPipe.into());
            }
            if buf.contains(&b'\n') {
                self.lines += 1;
            }
            Ok(buf.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    #[test]
    fn stdout_closed_at_any_point_before_the_save_stops_the_flow_and_saves_nothing() {
        for ok_lines in [0, 1, 2] {
            let saved = std::cell::Cell::new(false);
            let exit = tokio::runtime::Builder::new_current_thread()
                .build()
                .unwrap()
                .block_on(device_flow(
                    "codex",
                    "example.test",
                    std::time::Duration::ZERO,
                    &mut DiesAfter { ok_lines, lines: 0 },
                    || async { start_with("ABCD", "https://auth.example.test/d", Ok(auth())) },
                    |_: &CodexAuth| {
                        saved.set(true);
                        Ok(())
                    },
                ));
            assert_eq!(exit, 1, "{ok_lines}");
            assert!(
                !saved.get(),
                "stdout died after {ok_lines} lines: saved anyway"
            );
        }
    }

    /// The save already happened when `login_complete` cannot be written: the exit is 1, not 0.
    #[test]
    fn a_failed_login_complete_write_is_exit_1_not_success() {
        let saved = std::cell::Cell::new(false);
        let exit = tokio::runtime::Builder::new_current_thread()
            .build()
            .unwrap()
            .block_on(device_flow(
                "codex",
                "example.test",
                std::time::Duration::ZERO,
                &mut DiesAfter {
                    ok_lines: 3,
                    lines: 0,
                },
                || async { start_with("ABCD", "https://auth.example.test/d", Ok(auth())) },
                |_: &CodexAuth| {
                    saved.set(true);
                    Ok(())
                },
            ));
        assert_eq!(exit, 1);
        assert!(saved.get());
    }

    #[test]
    fn each_login_target_writes_its_own_store() {
        use chela_providers::codex_auth_store::AuthStore;
        assert!(matches!(store_for(LoginTarget::Codex), AuthStore::Codex));
        assert!(matches!(store_for(LoginTarget::Grok), AuthStore::Grok));
    }

    /// The classifier recognises the timeout text the real polls produce (both providers
    /// build it from the shared constant), and nothing else.
    #[test]
    fn timeout_classification_follows_the_shared_marker() {
        use chela_providers::login_codex::LOGIN_TIMED_OUT;
        for message in [
            format!("device code {LOGIN_TIMED_OUT} 15 minutes (last error: x)"),
            format!("Grok device code {LOGIN_TIMED_OUT} 15 minutes"),
        ] {
            assert_eq!(classify_poll_error(&ApiError::Auth(message)), "timed_out");
        }
        assert_eq!(
            classify_poll_error(&ApiError::Auth("device code was denied".into())),
            "exchange_failed"
        );
    }

    #[test]
    fn store_failures_map_to_fixed_codes_and_login_complete_never_precedes_the_save() {
        for (error, want, retryable, exit_want) in [
            (ClearError::Locked, "store_locked", true, 10),
            (ClearError::Unsafe, "store_unsafe", false, 10),
            (ClearError::Failed, "store_write_failed", true, 10),
        ] {
            let (exit, text, saved) = drive(
                start_with("ABCD", "https://auth.example.test/d", Ok(auth())),
                Err(error),
            );
            let events = lines(&text);
            assert_eq!(events.len(), 4, "{text}");
            assert_eq!(events[2]["event"], "authorized");
            assert_eq!(
                events[3],
                json!({"schema":1,"event":"login_failed","provider":"codex",
                       "code":want,"retryable":retryable})
            );
            assert_eq!(exit, exit_want, "{want}");
            assert!(saved.is_some(), "the save was attempted once");
            assert!(!text.contains("login_complete"), "{want}");
        }
    }

    #[test]
    fn a_closed_stdout_stops_the_flow_with_exit_1_and_saves_nothing() {
        struct Closed;
        impl Write for Closed {
            fn write(&mut self, _: &[u8]) -> std::io::Result<usize> {
                Err(std::io::ErrorKind::BrokenPipe.into())
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }
        let saved = std::cell::Cell::new(false);
        let exit = tokio::runtime::Builder::new_current_thread()
            .build()
            .unwrap()
            .block_on(device_flow(
                "grok",
                "example.test",
                std::time::Duration::ZERO,
                &mut Closed,
                || async { start_with("ABCD", "https://auth.example.test/d", Ok(auth())) },
                |_: &CodexAuth| {
                    saved.set(true);
                    Ok(())
                },
            ));
        assert_eq!(exit, 1);
        assert!(!saved.get());
    }

    #[test]
    fn login_json_parse_accepts_names_aliases_and_either_order() {
        for (name, want) in [
            ("claude", LoginTarget::Claude),
            ("anthropic", LoginTarget::Claude),
            ("codex", LoginTarget::Codex),
            ("grok", LoginTarget::Grok),
            ("openai", LoginTarget::Unsupported),
        ] {
            assert_eq!(parse_login_json(&words(&[name, "--json"])), Ok(want));
            assert_eq!(parse_login_json(&words(&["--json", name])), Ok(want));
        }
        assert_eq!(
            parse_login_json(&words(&["--json"])),
            Ok(LoginTarget::Claude)
        );
        for bad in [
            &["codex", "grok", "--json"][..],
            &["codex", "--json", "--json"],
            &["--bogus", "--json"],
            &["codex", "--bogus", "--json"],
        ] {
            assert_eq!(
                parse_login_json(&words(bad)),
                Err(LOGIN_JSON_USAGE.to_string()),
                "{bad:?}"
            );
        }
    }

    #[test]
    fn every_failure_code_has_its_fixed_exit_and_retry_flag() {
        use chela_transport::ExitCode::{Internal, PolicyBlock, ProviderAuth};
        for (code, retry, exit) in [
            ("unsupported_provider", false, PolicyBlock),
            ("device_code_request_failed", true, ProviderAuth),
            ("provider_response_invalid", false, ProviderAuth),
            ("exchange_failed", true, ProviderAuth),
            ("timed_out", true, ProviderAuth),
            ("store_locked", true, Internal),
            ("store_unsafe", false, Internal),
            ("store_write_failed", true, Internal),
            ("internal_error", false, Internal),
        ] {
            let (r, e) = code_info(code);
            assert_eq!((r, e.code()), (retry, exit.code()), "{code}");
        }
    }

    // ---- part C: claude-sub login events ------------------------------------------------------

    type Observer<'a> = &'a mut dyn FnMut(LoginProgress<'_>) -> ControlFlow<()>;

    const AUTHORIZE: &str =
        "https://platform.claude.com/oauth/authorize?client_id=c&state=fake-state&code_challenge=x";

    /// A fake flow: reports `steps` in order (stopping the way the real flow does when the
    /// observer breaks), then returns `end`.
    fn claude_drive(
        steps: Vec<LoginProgress<'static>>,
        end: Result<(), LoginError>,
    ) -> (i32, String) {
        let mut out = Vec::new();
        let exit = claude_flow(&mut out, |observer: Observer<'_>| {
            for step in steps {
                if observer(step).is_break() {
                    return Err(LoginError::Aborted);
                }
            }
            end
        });
        (exit, String::from_utf8(out).unwrap())
    }

    fn manual(url: &'static str) -> LoginProgress<'static> {
        LoginProgress::ManualUrl {
            url,
            reason: chela_providers::ManualReason::NoDisplay,
        }
    }

    fn listening() -> LoginProgress<'static> {
        LoginProgress::Listening {
            authorize_host: "platform.claude.com",
            redirect_uri: "http://localhost:54545/callback",
        }
    }

    #[test]
    fn claude_flow_with_a_browser_is_browser_authorized_complete_with_no_url() {
        let (exit, text) = claude_drive(
            vec![
                listening(),
                LoginProgress::BrowserOpened,
                LoginProgress::Authorized,
                LoginProgress::Complete,
            ],
            Ok(()),
        );
        assert_eq!(exit, 0);
        assert_eq!(
            lines(&text),
            vec![
                json!({"schema":1,"event":"browser","provider":"anthropic","opened":true}),
                json!({"schema":1,"event":"authorized","provider":"anthropic"}),
                json!({"schema":1,"event":"login_complete","provider":"anthropic"}),
            ]
        );
        assert!(!text.contains("authorize_url") && !text.contains("fake-state"));
    }

    #[test]
    fn claude_flow_without_a_browser_carries_the_authorize_url_once() {
        let (exit, text) = claude_drive(
            vec![
                listening(),
                manual(AUTHORIZE),
                LoginProgress::Authorized,
                LoginProgress::Complete,
            ],
            Ok(()),
        );
        assert_eq!(exit, 0);
        let events = lines(&text);
        assert_eq!(
            events[0],
            json!({"schema":1,"event":"browser","provider":"anthropic","opened":false,
                   "authorize_url":AUTHORIZE})
        );
        assert_eq!(events.len(), 3);
        assert_eq!(
            text.matches("fake-state").count(),
            1,
            "the URL appears once"
        );
    }

    #[test]
    fn a_configured_authorize_url_must_equal_its_stripped_form() {
        for ok in [
            "https://platform.claude.com/oauth/authorize",
            "https://staging.issuer.test/oauth/authorize?x=y",
        ] {
            assert!(authorize_config_is_plain(ok), "{ok}");
        }
        for bad in [
            "",
            "https://platform.claude.com\u{200b}/oauth/authorize",
            "https://platform.claude.com/oauth/auth\u{ad}orize",
            "https://platform.claude.com/oauth/authorize\u{202e}",
            "https://platform.claude.com/\u{0}oauth",
            "https://platform.claude.com/oauth/authorize\n",
            " https://platform.claude.com/oauth/authorize",
        ] {
            assert!(!authorize_config_is_plain(bad), "{bad:?}");
        }
    }

    #[test]
    fn a_hidden_character_url_never_reaches_the_flow() {
        let mut out = Vec::new();
        let exit = claude_login_checked(&mut out, "https://platform.claude.com\u{200b}/a", |_| {
            panic!("the flow (and its listener) must not start")
        });
        assert_eq!(exit, 10);
        assert_eq!(
            lines(&String::from_utf8(out).unwrap()),
            vec![
                json!({"schema":1,"event":"login_failed","provider":"anthropic",
                        "code":"config_invalid","retryable":false})
            ]
        );
    }

    #[test]
    fn an_off_host_url_reaches_the_flow_and_only_the_emit_is_pinned() {
        // Browser opened: no URL is emitted, so the issuer is accepted as in text mode.
        let mut out = Vec::new();
        let exit = claude_login_checked(&mut out, "https://staging.issuer.test/authorize", |o| {
            assert!(o(LoginProgress::BrowserOpened).is_continue());
            Ok(())
        });
        assert_eq!(exit, 0);
        let text = String::from_utf8(out).unwrap();
        assert!(!text.contains("staging") && !text.contains("authorize_url"));
        // Manual fallback: the URL would be emitted, so the pin refuses it with no URL.
        let mut out = Vec::new();
        let exit = claude_login_checked(&mut out, "https://staging.issuer.test/authorize", |o| {
            assert!(o(manual(
                "https://staging.issuer.test/authorize?state=fake-state"
            ))
            .is_break());
            Err(LoginError::Aborted)
        });
        assert_eq!(exit, 10);
        let text = String::from_utf8(out).unwrap();
        assert!(!text.contains("staging") && !text.contains("fake-state"));
        assert_eq!(
            lines(&text),
            vec![
                json!({"schema":1,"event":"login_failed","provider":"anthropic",
                        "code":"config_invalid","retryable":false})
            ]
        );
    }

    #[test]
    fn the_authorize_url_is_pinned_https_normalised_and_capped() {
        let ok = |u: &str| authorize_event_url(u);
        assert_eq!(
            ok("https://platform.claude.com/oauth/authorize?a=b").as_deref(),
            Some("https://platform.claude.com/oauth/authorize?a=b")
        );
        // Hidden and control characters are dropped, not forwarded.
        assert_eq!(
            ok("https://platform.claude.com/oauth/authorize?a=\u{202e}b\u{1b}\n").as_deref(),
            Some("https://platform.claude.com/oauth/authorize?a=b")
        );
        // Host case and a trailing dot-free default port normalise to the pinned host.
        assert!(ok("https://PLATFORM.claude.com/oauth/authorize").is_some());
        for bad in [
            "http://platform.claude.com/oauth/authorize",
            "https://evil.example.test/oauth/authorize",
            "https://platform.claude.com.evil.test/oauth/authorize",
            "https://claude.com/oauth/authorize",
            "https://platform.claude.com:8443/oauth/authorize",
            "https://user@platform.claude.com/oauth/authorize",
            "https://@platform.claude.com/oauth/authorize",
            "https://platform.claude.com\\@evil.test/",
            "https://127.0.0.1/oauth/authorize",
            "javascript:alert(1)",
            "https://platform.claude.com/a b",
            "",
        ] {
            assert_eq!(ok(bad), None, "{bad:?}");
        }
        let long = format!(
            "https://platform.claude.com/a?x={}",
            "a".repeat(MAX_AUTHORIZE_URL)
        );
        assert_eq!(ok(&long), None);
        let at_cap = format!(
            "https://platform.claude.com/a?x={}",
            "a".repeat(MAX_AUTHORIZE_URL - "https://platform.claude.com/a?x=".len())
        );
        assert!(ok(&at_cap).is_some());
    }

    #[test]
    fn an_unpinned_url_stops_the_flow_with_config_invalid_and_is_never_printed() {
        for bad in [
            "http://platform.claude.com/oauth/authorize?state=fake-state",
            "https://evil.example.test/oauth/authorize?state=fake-state",
        ] {
            let (exit, text) = claude_drive(
                vec![listening(), manual(bad), LoginProgress::Authorized],
                Ok(()),
            );
            assert_eq!(exit, 10, "{bad}");
            assert_eq!(
                lines(&text),
                vec![
                    json!({"schema":1,"event":"login_failed","provider":"anthropic",
                            "code":"config_invalid","retryable":false})
                ]
            );
            assert!(!text.contains("evil") && !text.contains("fake-state"));
        }
    }

    #[test]
    fn every_login_error_variant_maps_to_one_fixed_code_and_never_prints_its_text() {
        let canary = "fake-error-canary";
        let io = || std::io::Error::other(canary);
        let cases: Vec<(LoginError, &str, i32, bool)> = vec![
            (
                LoginError::Denied {
                    error: canary.into(),
                    description: canary.into(),
                },
                "authorization_denied",
                3,
                true,
            ),
            (LoginError::StateMismatch, "authorization_denied", 3, true),
            (LoginError::Malformed("code"), "exchange_failed", 3, true),
            (
                LoginError::Exchange(canary.into()),
                "exchange_failed",
                3,
                true,
            ),
            (LoginError::TimedOut, "timed_out", 3, true),
            (
                LoginError::Config(canary.into()),
                "config_invalid",
                10,
                false,
            ),
            (LoginError::Bind(io()), "callback_unavailable", 10, true),
            (LoginError::Store(io()), "store_write_failed", 10, true),
            (LoginError::Aborted, "cancelled", 8, true),
            (LoginError::Io(io()), "internal_error", 10, false),
        ];
        for (error, code, exit_code, retryable) in cases {
            let shown = format!("{error:?}");
            assert_eq!(login_error_code(&error), code, "{shown}");
            let (exit, text) = claude_drive(vec![listening()], Err(error));
            assert_eq!(exit, exit_code, "{code}");
            assert_eq!(
                lines(&text),
                vec![
                    json!({"schema":1,"event":"login_failed","provider":"anthropic",
                            "code":code,"retryable":retryable})
                ],
                "{code}"
            );
            assert!(!text.contains(canary), "{code}");
        }
    }

    /// Tiny deterministic generator, so the property test is random-looking but reproducible.
    struct Lcg(u64);
    impl Lcg {
        fn next(&mut self) -> u64 {
            self.0 = self
                .0
                .wrapping_mul(6_364_136_223_846_793_005)
                .wrapping_add(1_442_695_040_888_963_407);
            self.0 >> 11
        }
        fn canary(&mut self, kind: &str) -> String {
            format!("fake-{kind}-{:013x}{:013x}", self.next(), self.next())
        }
    }

    /// Superset property: for random canary tokens, codes, callback fields, response bodies and
    /// store paths pushed through EVERY error variant (and through a failure at every progress
    /// step), none of them appears in the output, and neither does a path. Only the URL, once,
    /// on the `browser` line, may carry its own state.
    #[test]
    fn no_canary_token_code_body_or_path_reaches_the_output_on_any_failure_path() {
        let mut rng = Lcg(0x5eed_c0de);
        for round in 0..64 {
            let token = rng.canary("access");
            let refresh = rng.canary("refresh");
            let code = rng.canary("code");
            let body = rng.canary("body");
            let path = format!("/home/{}/.chela/credentials.json", rng.canary("user"));
            let state = rng.canary("state");
            let url = format!("https://platform.claude.com/oauth/authorize?state={state}");
            let secrets = [&token, &refresh, &code, &body, &path];
            let leaky = |kind: &str| format!("{kind} {token} {refresh} {code} {body} {path}");
            let errors = vec![
                LoginError::Io(std::io::Error::other(leaky("io"))),
                LoginError::Bind(std::io::Error::other(leaky("bind"))),
                LoginError::Store(std::io::Error::other(leaky("store"))),
                LoginError::Aborted,
                LoginError::Denied {
                    error: leaky("error"),
                    description: leaky("description"),
                },
                LoginError::Malformed("code"),
                LoginError::StateMismatch,
                LoginError::TimedOut,
                LoginError::Exchange(leaky("exchange")),
                LoginError::Config(leaky("config")),
            ];
            for error in errors {
                for before in 0..3 {
                    let mut steps = vec![listening(), LoginProgress::BrowserOpened];
                    steps.truncate(before);
                    let leaked_url: &'static str = Box::leak(url.clone().into_boxed_str());
                    if before == 2 {
                        steps.pop();
                        steps.push(manual(leaked_url));
                    }
                    let shown = format!("{error:?}");
                    let (exit, text) = claude_drive(steps, Err(error_clone(&error)));
                    assert_ne!(exit, 0, "round {round}: {shown}");
                    for line in text.lines() {
                        let is_browser = line.contains("\"browser\"");
                        for secret in secrets {
                            assert!(!line.contains(secret.as_str()), "round {round}: {line}");
                        }
                        if !is_browser {
                            assert!(!line.contains(&state), "round {round}: {line}");
                        }
                        assert!(
                            !line.contains("/home/") && !line.contains(".chela"),
                            "{line}"
                        );
                    }
                    let events = lines(&text);
                    let last = events.last().expect("a terminal event");
                    assert_eq!(last["event"], "login_failed", "{text}");
                    assert_eq!(
                        events
                            .iter()
                            .filter(|e| e["event"] == "login_failed")
                            .count(),
                        1
                    );
                    assert!(
                        !events.iter().any(|e| e["event"] == "login_complete"),
                        "{text}"
                    );
                }
            }
        }
    }

    fn error_clone(error: &LoginError) -> LoginError {
        let io = |e: &std::io::Error| std::io::Error::new(e.kind(), e.to_string());
        match error {
            LoginError::Io(e) => LoginError::Io(io(e)),
            LoginError::Bind(e) => LoginError::Bind(io(e)),
            LoginError::Store(e) => LoginError::Store(io(e)),
            LoginError::Aborted => LoginError::Aborted,
            LoginError::Denied { error, description } => LoginError::Denied {
                error: error.clone(),
                description: description.clone(),
            },
            LoginError::Malformed(f) => LoginError::Malformed(f),
            LoginError::StateMismatch => LoginError::StateMismatch,
            LoginError::TimedOut => LoginError::TimedOut,
            LoginError::Exchange(m) => LoginError::Exchange(m.clone()),
            LoginError::Config(m) => LoginError::Config(m.clone()),
        }
    }

    #[test]
    fn a_closed_stdout_stops_the_claude_flow_before_the_store_and_exits_1() {
        // Dies after 0 lines (browser), 1 line (authorized): the observer breaks, so the real
        // flow never stores; here that is the Aborted the fake raises.
        for ok_lines in [0, 1] {
            let stored = std::cell::Cell::new(false);
            let exit = claude_flow(
                &mut DiesAfter { ok_lines, lines: 0 },
                |observer: Observer<'_>| {
                    for step in [LoginProgress::BrowserOpened, LoginProgress::Authorized] {
                        if observer(step).is_break() {
                            return Err(LoginError::Aborted);
                        }
                    }
                    stored.set(true);
                    Ok(())
                },
            );
            assert_eq!(exit, 1, "{ok_lines}");
            assert!(
                !stored.get(),
                "stdout died after {ok_lines} lines: stored anyway"
            );
        }
    }

    #[test]
    fn a_failed_claude_login_complete_write_is_exit_1() {
        let exit = claude_flow(
            &mut DiesAfter {
                ok_lines: 2,
                lines: 0,
            },
            |observer: Observer<'_>| {
                let _ = observer(LoginProgress::BrowserOpened);
                let _ = observer(LoginProgress::Authorized);
                Ok(())
            },
        );
        assert_eq!(exit, 1);
    }

    #[test]
    fn claude_codes_have_their_fixed_exit_and_retry_flag() {
        use chela_transport::ExitCode::{Internal, ProviderAuth, Stopped};
        for (code, retry, exit) in [
            ("config_invalid", false, Internal),
            ("authorization_denied", true, ProviderAuth),
            ("callback_unavailable", true, Internal),
            ("cancelled", true, Stopped),
        ] {
            let (r, e) = code_info(code);
            assert_eq!((r, e.code()), (retry, exit.code()), "{code}");
        }
    }

    /// Runs `device_flow` with `save` called per attempt; returns the exit code, the stdout
    /// text and how many times `save` ran.
    fn drive_saves(results: Vec<Result<(), ClearError>>) -> (i32, String, usize) {
        let mut out = Vec::new();
        let calls = std::cell::Cell::new(0_usize);
        let code = tokio::runtime::Builder::new_current_thread()
            .enable_time()
            .build()
            .unwrap()
            .block_on(device_flow(
                "codex",
                "example.test",
                std::time::Duration::ZERO,
                &mut out,
                || async { start_with("ABCD", "https://auth.example.test/d", Ok(auth())) },
                |_: &CodexAuth| {
                    let at = calls.get();
                    calls.set(at + 1);
                    results[at.min(results.len() - 1)]
                },
            ));
        (code, String::from_utf8(out).unwrap(), calls.get())
    }

    #[test]
    fn a_verification_url_off_the_issuer_host_is_refused_before_any_event() {
        for uri in [
            "https://evil.test/d",
            "http://auth.example.test/d",
            "https://user@auth.example.test/d",
            "https://auth.example.test@evil.test/d",
            "https://auth.example.test.evil/d",
            "https://evilexample.test/d",
            "https://example.test.evil/d",
            "https://127.0.0.1/d",
            "https://evil.test/auth.example.test",
            "https://auth.example.test:8443/d",
            "https://\u{435}xample.test/d",
        ] {
            let (exit, text, saved) = drive(start_with("ABCD", uri, Ok(auth())), Ok(()));
            assert_eq!(
                lines(&text),
                vec![json!({"schema":1,"event":"login_failed","provider":"codex",
                            "code":"provider_response_invalid","retryable":false})],
                "{uri}"
            );
            assert_eq!(
                exit,
                chela_transport::ExitCode::ProviderAuth.code(),
                "{uri}"
            );
            assert!(saved.is_none() && !text.contains("evil"), "{uri}");
        }
        for uri in [
            "https://auth.example.test/d",
            "HTTPS://AUTH.Example.TEST/d?user_code=AB",
            "https://auth.example.test:443/d",
            "https://accounts.example.test/d",
            "https://example.test/d",
        ] {
            let (exit, text, _) = drive(start_with("ABCD", uri, Ok(auth())), Ok(()));
            assert_eq!(exit, 0, "{uri}");
            let shown = lines(&text)[0]["verification_uri"]
                .as_str()
                .unwrap()
                .to_string();
            assert!(shown.starts_with("https://"), "{shown}");
            assert!(shown.contains("example.test/"), "{shown}");
        }
    }

    #[test]
    fn the_shipped_domains_accept_their_subdomains_and_refuse_foreign_hosts() {
        use chela_providers::codex_auth::{CODEX_ISSUER, CODEX_VERIFY_DOMAIN};
        use chela_providers::grok_auth::{GROK_ISSUER, GROK_VERIFY_DOMAIN};
        for (domain, issuer) in [
            (GROK_VERIFY_DOMAIN, GROK_ISSUER),
            (CODEX_VERIFY_DOMAIN, CODEX_ISSUER),
        ] {
            // The issuer itself is on its own domain.
            assert!(
                pinned_uri(&format!("{issuer}/d"), domain).is_some(),
                "{issuer}"
            );
            for ok in [
                format!("https://accounts.{domain}/d?user_code=AB"),
                format!("https://{domain}/d"),
                format!("HTTPS://A.B.{}/d", domain.to_uppercase()),
            ] {
                assert!(pinned_uri(&ok, domain).is_some(), "{ok}");
            }
            for bad in [
                format!("https://{domain}.evil.com/d"),
                format!("https://evil{domain}/d"),
                format!("https://{domain}@evil.com/d"),
                format!("https://evil.com/{domain}"),
                format!("https://evil.com/d?h={domain}"),
                format!("http://accounts.{domain}/d"),
                format!("https://accounts.{domain}:8443/d"),
                "https://127.0.0.1/d".to_string(),
                "https://[::1]/d".to_string(),
            ] {
                assert!(pinned_uri(&bad, domain).is_none(), "{bad}");
            }
        }
        assert_eq!(
            (GROK_VERIFY_DOMAIN, CODEX_VERIFY_DOMAIN),
            ("x.ai", "openai.com")
        );
    }

    #[test]
    fn a_user_code_is_an_allowlist_and_one_odd_character_refuses_it() {
        let long = "A".repeat(MAX_USER_CODE + 1);
        let bad = [
            "AB\u{34f}CD",
            "AB\u{e0041}CD",
            "AB\u{600}CD",
            "AB\u{605}CD",
            "AB\u{200b}CD",
            "AB\u{202e}CD",
            "AB\u{2066}CD",
            "AB\u{feff}CD",
            "AB\u{1b}[31mCD",
            "AB CD",
            "AB\nCD",
            "ABCD\u{301}",
            "\u{0410}BCD",
            "AB_CD",
            "",
            long.as_str(),
        ];
        for code in bad {
            let (exit, text, saved) = drive(
                start_with(code, "https://auth.example.test/d", Ok(auth())),
                Ok(()),
            );
            assert_eq!(
                lines(&text),
                vec![json!({"schema":1,"event":"login_failed","provider":"codex",
                            "code":"provider_response_invalid","retryable":false})],
                "{code:?}"
            );
            assert_eq!(exit, chela_transport::ExitCode::ProviderAuth.code());
            assert!(saved.is_none());
        }
        let top = "A".repeat(MAX_USER_CODE);
        for code in ["A", "ab12-CD34", "0123456789", top.as_str()] {
            let (exit, text, _) = drive(
                start_with(code, "https://auth.example.test/d", Ok(auth())),
                Ok(()),
            );
            assert_eq!(exit, 0, "{code}");
            assert_eq!(lines(&text)[0]["user_code"], code);
        }
    }

    #[test]
    fn a_busy_store_lock_after_the_exchange_is_waited_out_and_then_saved() {
        let (exit, text, calls) = drive_saves(vec![
            Err(ClearError::Locked),
            Err(ClearError::Locked),
            Ok(()),
        ]);
        assert_eq!(exit, 0, "{text}");
        assert_eq!(calls, 3);
        let events = lines(&text);
        assert_eq!(events.len(), 4, "{text}");
        assert_eq!(events[3]["event"], "login_complete");
        // Only a busy lock is retried: another failure is final at once.
        let (exit, text, calls) = drive_saves(vec![Err(ClearError::Failed), Ok(())]);
        assert_eq!((exit, calls), (10, 1), "{text}");
        assert_eq!(lines(&text)[3]["code"], "store_write_failed");
    }

    #[test]
    fn a_lock_that_stays_busy_gives_up_after_a_fixed_number_of_tries() {
        let (exit, text, calls) = drive_saves(vec![Err(ClearError::Locked)]);
        assert_eq!(calls, 1 + SAVE_RETRIES as usize);
        assert_eq!(exit, 10);
        assert_eq!(
            lines(&text)[3],
            json!({"schema":1,"event":"login_failed","provider":"codex",
                   "code":"store_locked","retryable":true})
        );
    }

    #[test]
    fn a_transport_failure_during_the_exchange_is_network_error_not_exchange_failed() {
        let runtime = tokio::runtime::Runtime::new().unwrap();
        // Port 1 on loopback: nothing listens, so the request fails to connect. No network.
        let error = runtime
            .block_on(
                chela_rpc::tls::client_builder()
                    .build()
                    .unwrap()
                    .get("http://127.0.0.1:1/")
                    .send(),
            )
            .expect_err("refused");
        let (exit, text, saved) = drive(
            start_with(
                "ABCD",
                "https://auth.example.test/d",
                Err(ApiError::Http(error)),
            ),
            Ok(()),
        );
        let events = lines(&text);
        assert_eq!(
            events.last().unwrap(),
            &json!({"schema":1,"event":"login_failed","provider":"codex",
                    "code":"network_error","retryable":true})
        );
        assert_eq!(exit, chela_transport::ExitCode::ProviderAuth.code());
        assert!(saved.is_none() && !text.contains("127.0.0.1"), "{text}");
        assert_eq!(
            code_info("network_error"),
            (true, chela_transport::ExitCode::ProviderAuth)
        );
    }

    #[test]
    fn every_claude_event_carries_the_one_provider_label() {
        assert_eq!(CLAUDE_LABEL, LogoutTarget::Claude.label());
        let (_, text) = claude_drive(
            vec![LoginProgress::BrowserOpened, LoginProgress::Authorized],
            Ok(()),
        );
        let events = lines(&text);
        assert_eq!(events.len(), 3, "{text}");
        assert!(
            events.iter().all(|e| e["provider"] == CLAUDE_LABEL),
            "{events:?}"
        );
    }

    /// A real decode error: a reachable local server answers 200 with a body that is not JSON.
    fn decode_error() -> ApiError {
        use std::io::{Read, Write};
        let listener = std::net::TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let port = listener.local_addr().unwrap().port();
        std::thread::spawn(move || {
            if let Ok((mut stream, _)) = listener.accept() {
                let _ = stream.read(&mut [0_u8; 1024]);
                let body = "not json";
                let _ = write!(
                    stream,
                    "HTTP/1.1 200 OK\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}",
                    body.len()
                );
            }
        });
        let runtime = tokio::runtime::Runtime::new().unwrap();
        let error = runtime
            .block_on(async {
                let response = chela_rpc::tls::client_builder()
                    .build()
                    .unwrap()
                    .get(format!("http://127.0.0.1:{port}/"))
                    .send()
                    .await
                    .unwrap();
                response.json::<serde_json::Value>().await
            })
            .expect_err("not json");
        ApiError::Http(error)
    }

    #[test]
    fn a_body_that_does_not_decode_stays_exchange_failed() {
        let error = decode_error();
        assert!(matches!(&error, ApiError::Http(e) if e.is_decode()));
        assert_eq!(classify_poll_error(&error), "exchange_failed");
    }

    #[test]
    fn the_text_login_pins_the_grok_url_like_the_json_login() {
        for ok in [
            "https://accounts.x.ai/device?user_code=AB",
            "https://x.ai/d",
        ] {
            assert!(grok_verification_uri(ok).is_some(), "{ok}");
        }
        for bad in [
            "https://evil.example/device",
            "https://x.ai.evil.example/d",
            "http://accounts.x.ai/d",
            "https://accounts.x.ai:8443/d",
        ] {
            assert!(grok_verification_uri(bad).is_none(), "{bad}");
        }
    }

    #[test]
    fn empty_labels_and_hidden_characters_inside_the_url_are_refused_not_repaired() {
        for bad in [
            "https://.x.ai/d",
            "https://a..x.ai/d",
            "https://evil.com\t.x.ai/d",
            "https://accounts.x.ai/d\u{200b}",
            "https://acc\u{202e}ounts.x.ai/d",
            "https://accounts.x.ai/\u{ad}d",
        ] {
            assert!(pinned_uri(bad, "x.ai").is_none(), "{bad:?}");
        }
        assert!(pinned_uri(" https://accounts.x.ai/d\r\n", "x.ai").is_some());
    }
}
