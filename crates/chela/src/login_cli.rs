//! chela#50 part A: `chela logout <claude|codex|grok> [--json]`.
//!
//! Removes only chela's own stored login (codex and grok device-auth profile files, and the
//! `oauth` key of chela's credentials file). Never Claude Code's credential file and never an
//! environment variable, so the state reported afterwards can still be "signed in". Nothing
//! printed carries a token, a store path or an error text: a failure is a fixed code.

use std::future::Future;
use std::io::Write;
use std::pin::Pin;

use chela_providers::codex_auth::CodexAuth;
use chela_providers::codex_auth_store::ClearError;
use chela_providers::ApiError;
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
    fn label(self) -> &'static str {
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
        eprintln!(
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
        Some("signed_out") => println!("{label}: signed out"),
        Some("already_signed_out") => println!("{label}: already signed out"),
        _ => eprintln!(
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
        println!("{label}: still signed in (source: {})", state.1);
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
    use chela_transport::ExitCode::{Internal, PolicyBlock, ProviderAuth};
    match code {
        "unsupported_provider" => (false, PolicyBlock),
        "provider_response_invalid" => (false, ProviderAuth),
        "store_unsafe" => (false, Internal),
        "store_locked" | "store_write_failed" => (true, Internal),
        "internal_error" => (false, Internal),
        // device_code_request_failed, exchange_failed, timed_out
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

/// Hidden characters dropped, then non-empty and capped; `None` when it is not usable.
fn clean_field(value: &str) -> Option<String> {
    let cleaned: String = value.chars().filter(|c| !is_hidden(*c)).collect();
    let cleaned = cleaned.trim();
    (!cleaned.is_empty() && cleaned.len() <= MAX_FIELD).then(|| cleaned.to_string())
}

/// The normalised (parsed, punycode, ASCII) form of an `https` URL with a domain host, or
/// `None`. Rejects whitespace, `\`, userinfo in any form (even an empty `@`), and IP hosts, so
/// no other parser can read a different host from what is printed. The printed string is the
/// parsed copy, never the original.
fn clean_uri(value: &str) -> Option<String> {
    let cleaned = clean_field(value)?;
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
    (normal.is_ascii() && normal.len() <= MAX_FIELD).then(|| normal.to_string())
}

/// The poll's failure as a fixed code. A timeout is the only Auth text told apart; every
/// other poll error (rejected, 5xx cap, network, malformed token response) is `exchange_failed`.
fn classify_poll_error(error: &ApiError) -> &'static str {
    match error {
        ApiError::Auth(message)
            if message.contains(chela_providers::login_codex::LOGIN_TIMED_OUT) =>
        {
            "timed_out"
        }
        _ => "exchange_failed",
    }
}

/// One device-code login over injected `start` and `save`. Returns the exit code.
async fn device_flow<W, Fut>(
    label: &'static str,
    out: &mut W,
    start: impl FnOnce() -> Fut,
    save: impl FnOnce(&CodexAuth) -> Result<(), ClearError>,
) -> i32
where
    W: Write,
    Fut: Future<Output = Result<((String, String), Poll), ApiError>>,
{
    let Ok(((code, uri), poll)) = start().await else {
        return login_failed(out, Some(label), "device_code_request_failed");
    };
    let (Some(user_code), Some(verification_uri)) = (clean_field(&code), clean_uri(&uri)) else {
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
    if let Err(error) = save(&auth) {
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
    let mut out = std::io::stdout();
    let label = target.label();
    if !matches!(target, LoginTarget::Codex | LoginTarget::Grok) {
        // claude-sub login has no JSON mode yet; API-key providers have no stored login.
        let provider = (target == LoginTarget::Claude).then_some(label);
        return login_failed(&mut out, provider, "unsupported_provider");
    }
    let Ok(runtime) = tokio::runtime::Runtime::new() else {
        return login_failed(&mut out, Some(label), "internal_error");
    };
    let store = store_for(target);
    let save = |auth: &CodexAuth| {
        // Same queued warn-once lines (no secret) the text login prints, on stderr.
        chela_providers::codex_auth::flush_pending_warnings_to_stderr();
        save_login_checked(store, "default", auth)
    };
    if target == LoginTarget::Codex {
        let start = || async {
            let (info, poll) = chela_providers::login_codex::start_device_flow().await?;
            Ok(((info.user_code, info.verification_uri), poll as Poll))
        };
        runtime.block_on(device_flow(label, &mut out, start, save))
    } else {
        let start = || async {
            let (info, poll) = chela_providers::login_grok::start_device_flow().await?;
            Ok(((info.user_code, info.verification_uri), poll as Poll))
        };
        runtime.block_on(device_flow(label, &mut out, start, save))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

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
            .build()
            .unwrap()
            .block_on(device_flow(
                "codex",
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
        let long_url = format!("https://a.example.test/{}", "p".repeat(MAX_FIELD));
        for (code, uri) in [
            ("", "https://a.example.test/d"),
            ("   ", "https://a.example.test/d"),
            (long.as_str(), "https://a.example.test/d"),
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
        let idn = clean_uri("https://\u{430}pple.test/d").expect("idn");
        assert!(idn.is_ascii() && idn.starts_with("https://xn--"), "{idn}");
        let (exit, text, _) = drive(
            start_with(
                "AB\u{1b}[31mCD\n\u{200b}\u{202e}\u{feff}\u{2028}\u{2029}",
                "https://auth.example.test/d\r\n",
                Ok(auth()),
            ),
            Ok(()),
        );
        assert_eq!(exit, 0);
        let first = &lines(&text)[0];
        assert_eq!(first["user_code"], "AB[31mCD");
        assert_eq!(first["verification_uri"], "https://auth.example.test/d");
        assert!(text.chars().all(|c| !is_hidden(c) || c == '\n'), "{text:?}");
        let url = clean_uri("https://auth.example.test/\u{202e}txt\u{200b}").unwrap();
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
}
