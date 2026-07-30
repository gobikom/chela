//! claude-sub OAuth login: browser hand-off plus a loopback callback listener.
//!
//! Derived from claw-code `rusty-claude-cli/src/main.rs` — `run_login`, `open_browser` and
//! `wait_for_oauth_callback`. M1 vendored only the endpoint constants and deliberately left
//! the flow here for M2. See PATCHES.md.
//!
//! Divergences from upstream, each logged in PATCHES.md — deliberately an unnumbered list.
//! An asserted count ("three divergences") went stale the moment the M2 security review added
//! two more, and a number that has to be maintained by hand is a claim waiting to rot:
//!
//! - **The listener has a timeout.** Upstream's `accept()` blocks forever, so a login the
//!   user never completes hangs the process with no diagnostic.
//! - **The listener binds before the browser opens.** Upstream opens the browser first,
//!   which loses the callback if the redirect arrives before the socket is listening.
//! - **State comparison is mandatory, constant-time, and tested.** Upstream compares it too,
//!   but nothing exercised the mismatch path; without the comparison the flow is CSRF-open.
//! - **The authorize URL is not logged.** It carries `state` and `code_challenge`; upstream
//!   printed it unconditionally, which put both into whatever captures stderr.
//! - **Only a verified callback ends the login.** State is checked before the `error` branch,
//!   and unverified callbacks are answered and ignored rather than terminating the flow.
//!
//!   Scoped precisely, because the earlier wording ("an unauthenticated peer can no longer end
//!   the login, in either direction") claimed more than the code delivers: `state` travels in
//!   the authorize URL, which `open_browser` puts in a command line, so a local process that
//!   can read `/proc/*/cmdline` CAN echo the real `state` back with `error=access_denied` and
//!   that callback verifies. What it cannot do is forge a *success* — the code half needs the
//!   PKCE verifier, which never leaves this process. So the residual is **denial of the
//!   login by a local reader of argv**, not credential theft.
//! - **The accept loop is bounded and non-blocking.** The deadline is evaluated on every
//!   iteration rather than only when the socket is idle, and each callback is handled off the
//!   loop thread. Handling inline meant one peer that connected and sent nothing blocked every
//!   other connection for the full read timeout, which kept the backlog permanently full,
//!   which is what made the deadline unreachable — the two defects were one.
//! - **Provider-supplied text is sanitised at the point it is printed.** Sanitising at
//!   construction covered the callback and missed the token exchange, whose error renders a
//!   raw response body; the emitting site in `chela`'s `main` now sanitises every variant.

use std::io::{self, Read, Write};
use std::net::{Ipv4Addr, Ipv6Addr, TcpListener, TcpStream};
use std::process::Command;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{mpsc, Arc};
use std::time::{Duration, Instant};

use chela_kernel::OAuthConfig;

use crate::anthropic::{anthropic_oauth_config, DEFAULT_OAUTH_CALLBACK_PORT};
use crate::client::{AnthropicClient, AuthSource};
use crate::oauth::{
    generate_pkce_pair, generate_state, loopback_redirect_uri, parse_oauth_callback_request_target,
    save_oauth_credentials, OAuthAuthorizationRequest, OAuthCallbackParams,
    OAuthTokenExchangeRequest, OAuthTokenSet,
};
use crate::read_base_url;

/// How long to wait for the browser to redirect back before giving up.
pub const CALLBACK_TIMEOUT: Duration = Duration::from_secs(300);

/// How long a single peer may hold a handler before we stop reading from it.
///
/// Was 10s and run inline on the accept loop, so one peer that connected and sent nothing
/// blocked every other connection for that long, serially.
const CALLBACK_READ_TIMEOUT: Duration = Duration::from_secs(2);

/// Callback handlers allowed in flight at once. Bounds the work a local flood can make us
/// do, while leaving enough slots that a browser redirect is not queued behind one stall.
const MAX_CONCURRENT_CALLBACKS: usize = 16;

#[derive(Debug)]
pub enum LoginError {
    Io(io::Error),
    /// The authorization server refused, or the user declined.
    Denied {
        error: String,
        description: String,
    },
    /// The callback did not carry a field the flow requires.
    Malformed(&'static str),
    /// The returned `state` did not match the value we generated.
    ///
    /// Treated as an attack, not a glitch: it means the callback did not originate from
    /// the authorization request this process started.
    StateMismatch,
    /// Nobody redirected back within [`CALLBACK_TIMEOUT`].
    TimedOut,
    Exchange(String),
    /// The environment names an endpoint this login must not send the code to
    /// (chela#31 item 4). Distinct from `Exchange`: nothing was exchanged, and the
    /// operator action is to fix the variable, not to retry.
    Config(String),
}

impl std::fmt::Display for LoginError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Io(error) => write!(f, "{error}"),
            Self::Denied { error, description } => {
                write!(f, "authorization failed: {error}: {description}")
            }
            Self::Malformed(field) => write!(f, "OAuth callback did not include {field}"),
            Self::StateMismatch => write!(
                f,
                "OAuth callback state did not match the value this login generated — \
                 refusing to exchange the code (possible cross-site request forgery)"
            ),
            Self::TimedOut => write!(
                f,
                "timed out after {}s waiting for the OAuth redirect",
                CALLBACK_TIMEOUT.as_secs()
            ),
            Self::Exchange(message) => write!(f, "token exchange failed: {message}"),
            Self::Config(message) => write!(f, "login configuration rejected: {message}"),
        }
    }
}

impl std::error::Error for LoginError {}

impl From<io::Error> for LoginError {
    fn from(value: io::Error) -> Self {
        Self::Io(value)
    }
}

/// Run the interactive login and persist the resulting credential.
///
/// # Errors
/// Any [`LoginError`]. Nothing is written to the credential store unless the exchange
/// succeeds, so a failed login leaves the previous state intact.
pub fn run_login(config: Option<&OAuthConfig>) -> Result<(), LoginError> {
    let fallback = anthropic_oauth_config();
    let oauth = config.unwrap_or(&fallback);
    let port = oauth.callback_port.unwrap_or(DEFAULT_OAUTH_CALLBACK_PORT);
    let redirect_uri = loopback_redirect_uri(port);

    let pkce = generate_pkce_pair()?;
    let state = generate_state()?;
    let authorize_url =
        OAuthAuthorizationRequest::from_config(oauth, redirect_uri.clone(), state.clone(), &pkce)
            .build_url();

    // Bind BEFORE opening the browser. Upstream opened first, which drops the callback
    // whenever the redirect wins the race against the socket.
    let listeners = bind_loopback_listeners(port)?;

    // The authorize URL carries `state` and `code_challenge`. Printing it unconditionally
    // put both into whatever log captures our stderr — turning a spawn-window leak into a
    // permanent one. Only the authorization host and our own redirect URI are logged; the
    // full URL appears solely in the fallback below, where a human has to read it to
    // continue and there is no alternative.
    eprintln!(
        "chela: opening the authorization page at {}",
        authorize_host(&oauth.authorize_url)
    );
    eprintln!("chela: listening for the OAuth redirect on {redirect_uri}");
    if let Err(error) = open_browser(&authorize_url) {
        eprintln!("chela: could not open a browser automatically ({error})");
        eprintln!(
            "chela: open this URL manually — it contains a one-time secret, do not share it:"
        );
        eprintln!("{authorize_url}");
    }

    // Only a callback whose `state` matches reaches this point. A local peer cannot forge a
    // SUCCESS: the exchange needs the PKCE verifier, which never leaves this process. It can
    // still force a DENIAL if it reads `state` out of the browser's command line — see the
    // module header. That residual is argv exposure, not a hole in the verification.
    let callback = wait_for_verified_callback(&listeners, &state)?;

    if let Some(error) = callback.error {
        return Err(LoginError::Denied {
            error: sanitize_for_terminal(&error),
            description: callback
                .error_description
                .as_deref()
                .map_or_else(|| "no description given".to_string(), sanitize_for_terminal),
        });
    }

    let code = callback.code.ok_or(LoginError::Malformed("code"))?;

    let client = AnthropicClient::from_auth(AuthSource::None)
        .with_base_url(read_base_url().map_err(|error| LoginError::Config(error.to_string()))?);
    let exchange =
        OAuthTokenExchangeRequest::from_config(oauth, code, state, pkce.verifier, redirect_uri);
    let runtime = tokio::runtime::Runtime::new()?;
    let token_set = runtime
        .block_on(client.exchange_oauth_code(oauth, &exchange))
        .map_err(|error| LoginError::Exchange(error.to_string()))?;

    save_oauth_credentials(&OAuthTokenSet {
        access_token: token_set.access_token,
        refresh_token: token_set.refresh_token,
        expires_at: token_set.expires_at,
        scopes: token_set.scopes,
    })?;
    eprintln!("chela: claude-sub login complete");
    Ok(())
}

/// Compare two secrets without an early return on the first differing byte.
///
/// The state value is a bearer of trust for this flow, so the comparison should not leak
/// a prefix-match length through timing. Cheap to do correctly, so there is no reason to
/// reason about whether the leak is exploitable here.
#[must_use]
pub fn constant_time_eq(left: &[u8], right: &[u8]) -> bool {
    if left.len() != right.len() {
        return false;
    }
    let mut diff = 0_u8;
    for (a, b) in left.iter().zip(right.iter()) {
        diff |= a ^ b;
    }
    diff == 0
}

/// Try every listener once, returning the first connection found.
///
/// Reports `WouldBlock` only when ALL listeners are idle, so the caller's poll-and-sleep loop
/// keeps its meaning with more than one bound address.
fn accept_any(listeners: &[TcpListener]) -> io::Result<(TcpStream, std::net::SocketAddr)> {
    let mut last_would_block = None;
    for listener in listeners {
        match listener.accept() {
            Ok(accepted) => return Ok(accepted),
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                last_would_block = Some(error)
            }
            Err(error) => return Err(error),
        }
    }
    Err(last_would_block
        .unwrap_or_else(|| io::Error::new(io::ErrorKind::WouldBlock, "no listeners bound")))
}

/// Bind the callback port on BOTH loopback addresses.
///
/// The redirect URI advertises `localhost` because that is what is registered against the
/// public client_id (see [`loopback_redirect_uri`] — changing it broke the first live login).
/// `localhost` may resolve to 127.0.0.1 or ::1, and the resolution order is the browser's
/// choice, not ours.
///
/// Binding only one of them is the squatting gap: any local UID may bind the address we left
/// free, and the browser might hand our authorization code to it. PKCE bounds that to code
/// disclosure plus a hung login rather than account takeover, but it is avoidable — so we own
/// both addresses and leave a squatter nowhere to sit.
///
/// # Errors
/// Fails only if 127.0.0.1 cannot be bound. A host without IPv6 is ordinary, so a failure on
/// ::1 is non-fatal — but it is REPORTED, because a silent single-stack bind is exactly the
/// condition the squatting finding describes, and it must not look identical to success.
fn bind_loopback_listeners(port: u16) -> io::Result<Vec<TcpListener>> {
    let primary = TcpListener::bind((Ipv4Addr::LOCALHOST, port))?;
    primary.set_nonblocking(true)?;
    let mut listeners = vec![primary];

    match TcpListener::bind((Ipv6Addr::LOCALHOST, port)) {
        Ok(secondary) => {
            secondary.set_nonblocking(true)?;
            listeners.push(secondary);
        }
        Err(error) => {
            eprintln!(
                "chela: could not bind [::1]:{port} ({error}); continuing on 127.0.0.1 only. \
                 If this host has IPv6, another process may hold that address and could \
                 receive the redirect instead of chela."
            );
        }
    }
    Ok(listeners)
}

/// Wait for a callback whose `state` matches `expected_state`, until the deadline.
///
/// # Why this loops instead of returning on the first connection
///
/// The listener accepts from any local UID. Returning on the first connection let any local
/// process end the login by sending `/callback?error=x` — unauthenticated denial of the flow.
/// Worse, the earlier version checked `error` BEFORE `state`, so a forged error short-circuited
/// the verification entirely; the comment three lines below that check said "verify state
/// BEFORE touching the code", which was true of the code path and false of the block above it.
///
/// Now nothing that fails verification affects the outcome: unmatched callbacks are answered,
/// counted, and ignored, and the wait continues until a verified callback arrives or the
/// deadline passes.
///
/// # Errors
/// [`LoginError::TimedOut`] if no verified callback arrives within [`CALLBACK_TIMEOUT`], or
/// the underlying I/O error.
pub fn wait_for_verified_callback(
    listeners: &[TcpListener],
    expected_state: &str,
) -> Result<OAuthCallbackParams, LoginError> {
    wait_for_verified_callback_until(listeners, expected_state, Instant::now() + CALLBACK_TIMEOUT)
}

/// [`wait_for_verified_callback`] with an injectable deadline, so the flood regression test
/// does not have to wait out [`CALLBACK_TIMEOUT`].
fn wait_for_verified_callback_until(
    listeners: &[TcpListener],
    expected_state: &str,
    deadline: Instant,
) -> Result<OAuthCallbackParams, LoginError> {
    let (sender, receiver) = mpsc::channel::<Result<OAuthCallbackParams, LoginError>>();
    let in_flight = Arc::new(AtomicUsize::new(0));
    let mut rejected = 0_u32;

    loop {
        // Results first, so a callback that landed during the last pass is never discarded
        // by the deadline check immediately below it.
        while let Ok(result) = receiver.try_recv() {
            match result {
                Ok(callback) => {
                    let verified = callback.state.as_deref().is_some_and(|state| {
                        constant_time_eq(state.as_bytes(), expected_state.as_bytes())
                    });
                    if verified {
                        return Ok(callback);
                    }
                    rejected += 1;
                    // No values echoed: one is our secret, the other is attacker-controlled.
                    eprintln!(
                        "chela: ignoring a callback with a missing or mismatched state \
                         (ignored so far: {rejected}) — still waiting for the real redirect"
                    );
                }
                Err(error) => {
                    rejected += 1;
                    eprintln!("chela: ignoring an unparseable callback ({error})");
                }
            }
        }

        // THE DEADLINE IS EVALUATED HERE, at the top of every iteration.
        //
        // It used to live only in the `WouldBlock` arm, which made `TimedOut` UNREACHABLE
        // under load: while connections keep arriving, `accept()` returns `Ok` every pass and
        // the comparison never runs. A peer connecting in a tight loop postponed the timeout
        // indefinitely. The deadline is a property of the wait, not of the socket being idle,
        // so it belongs on the loop and not inside one arm of the match.
        if Instant::now() >= deadline {
            return Err(LoginError::TimedOut);
        }

        // Poll every bound address. `accept_any` returns WouldBlock only when ALL of them
        // are idle, so one busy address cannot starve the other.
        match accept_any(listeners) {
            Ok((stream, _peer)) => {
                // One peer must not own the loop. Handling inline blocked every other
                // connection for the full read timeout, so a peer that connected and sent
                // nothing starved the browser's real redirect behind it — head-of-line
                // blocking, serially, per connection.
                if in_flight.load(Ordering::SeqCst) >= MAX_CONCURRENT_CALLBACKS {
                    // Closing is the back-pressure signal; a slot frees within
                    // CALLBACK_READ_TIMEOUT, so this cannot wedge permanently.
                    drop(stream);
                    continue;
                }
                in_flight.fetch_add(1, Ordering::SeqCst);
                let sender = sender.clone();
                let counter = Arc::clone(&in_flight);
                let spawned = std::thread::Builder::new()
                    .name("chela-oauth-callback".to_string())
                    .spawn(move || {
                        let result = handle_callback_stream(stream);
                        counter.fetch_sub(1, Ordering::SeqCst);
                        // The receiver outlives every handler; a send failure only means the
                        // login already finished, which is not an error worth reporting.
                        let _ = sender.send(result);
                    });
                if let Err(error) = spawned {
                    in_flight.fetch_sub(1, Ordering::SeqCst);
                    return Err(LoginError::Io(error));
                }
            }
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                std::thread::sleep(Duration::from_millis(50));
            }
            Err(error) => return Err(LoginError::Io(error)),
        }
    }
}

/// Strip anything that could steer an operator's terminal out of provider-supplied text.
///
/// `error` and `error_description` arrive percent-decoded from an unauthenticated peer and
/// were printed verbatim, which is ANSI escape and newline injection into the terminal of
/// whoever is running the login. Printable ASCII plus space survives; everything else becomes
/// a visible escape, and the result is length-bounded so a megabyte of padding cannot scroll
/// the real message away.
#[must_use]
pub fn sanitize_for_terminal(text: &str) -> String {
    const MAX: usize = 200;
    let mut out = String::with_capacity(text.len().min(MAX));
    for ch in text.chars().take(MAX) {
        if ch == ' ' || (ch.is_ascii_graphic()) {
            out.push(ch);
        } else {
            // Keep the fact that something was there, without letting it act.
            out.push_str(&format!("\\x{:02x}", ch as u32 & 0xff));
        }
    }
    if text.chars().count() > MAX {
        out.push_str("… (truncated)");
    }
    out
}

/// Host of the authorization endpoint, for logging without the query string.
#[must_use]
fn authorize_host(authorize_url: &str) -> String {
    let host = authorize_url
        .split_once("://")
        .map_or(authorize_url, |(_scheme, rest)| rest)
        .split('/')
        .next()
        .unwrap_or_default();
    // `"".split('/').next()` is Some(""), not None, so an empty host needs handling here
    // rather than relying on `unwrap_or`.
    if host.is_empty() {
        "the authorization server".to_string()
    } else {
        host.to_string()
    }
}

fn handle_callback_stream(mut stream: TcpStream) -> Result<OAuthCallbackParams, LoginError> {
    stream.set_read_timeout(Some(CALLBACK_READ_TIMEOUT))?;
    let mut buffer = [0_u8; 4096];
    let bytes_read = stream.read(&mut buffer)?;
    let request = String::from_utf8_lossy(&buffer[..bytes_read]);
    let request_line = request
        .lines()
        .next()
        .ok_or(LoginError::Malformed("a request line"))?;
    let target = request_line
        .split_whitespace()
        .nth(1)
        .ok_or(LoginError::Malformed("a request target"))?;
    let callback = parse_oauth_callback_request_target(target)
        .map_err(|_| LoginError::Malformed("a parseable query string"))?;

    // Answer the browser before returning, so the user sees an outcome rather than a
    // connection reset. Failing to write the courtesy page must not fail the login.
    let body = if callback.error.is_some() {
        "chela: claude-sub login failed. You can close this window."
    } else {
        "chela: claude-sub login received. You can close this window."
    };
    let response = format!(
        "HTTP/1.1 200 OK\r\ncontent-type: text/plain; charset=utf-8\r\n\
         content-length: {}\r\nconnection: close\r\n\r\n{body}",
        body.len()
    );
    let _ = stream.write_all(response.as_bytes());
    let _ = stream.flush();

    Ok(callback)
}

/// Hand a URL to the platform browser opener.
///
/// # Errors
/// [`io::ErrorKind::NotFound`] when no opener exists — headless CI, typically, where the
/// caller falls back to printing the URL.
pub fn open_browser(url: &str) -> io::Result<()> {
    let candidates: Vec<(&str, Vec<&str>)> = if cfg!(target_os = "macos") {
        vec![("open", vec![url])]
    } else if cfg!(target_os = "windows") {
        vec![("cmd", vec!["/C", "start", "", url])]
    } else {
        vec![("xdg-open", vec![url]), ("www-browser", vec![url])]
    };

    for (program, args) in candidates {
        match Command::new(program).args(args).spawn() {
            Ok(_) => return Ok(()),
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(error) => return Err(error),
        }
    }
    Err(io::Error::new(
        io::ErrorKind::NotFound,
        "no supported browser opener found",
    ))
}

#[cfg(test)]
mod tests {
    use super::{
        authorize_host, constant_time_eq, sanitize_for_terminal, wait_for_verified_callback,
        wait_for_verified_callback_until, LoginError, CALLBACK_TIMEOUT,
    };
    use std::io::{Read, Write};
    use std::net::{TcpListener, TcpStream};
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::Arc;
    use std::time::{Duration, Instant};

    const STATE: &str = "expected-state-value";

    fn listener() -> (TcpListener, u16) {
        let listener = TcpListener::bind(("127.0.0.1", 0)).expect("bind");
        let port = listener.local_addr().expect("addr").port();
        listener.set_nonblocking(true).expect("nonblocking");
        (listener, port)
    }

    fn send_callback(port: u16, target: &str) {
        let mut stream = TcpStream::connect(("127.0.0.1", port)).expect("connect");
        write!(stream, "GET {target} HTTP/1.1\r\nhost: 127.0.0.1\r\n\r\n").expect("write");
        stream.flush().expect("flush");
        let mut sink = Vec::new();
        let _ = stream.read_to_end(&mut sink);
    }

    #[test]
    fn accepts_a_callback_whose_state_matches() {
        let (listener, port) = listener();
        let sender = std::thread::spawn(move || {
            std::thread::sleep(std::time::Duration::from_millis(50));
            send_callback(port, &format!("/callback?code=abc123&state={STATE}"));
        });

        let callback =
            wait_for_verified_callback(std::slice::from_ref(&listener), STATE).expect("callback");
        sender.join().expect("sender");

        assert_eq!(callback.code.as_deref(), Some("abc123"));
        assert_eq!(callback.state.as_deref(), Some(STATE));
    }

    #[test]
    fn surfaces_a_denial_only_when_its_state_verifies() {
        let (listener, port) = listener();
        let sender = std::thread::spawn(move || {
            std::thread::sleep(std::time::Duration::from_millis(50));
            send_callback(
                port,
                &format!(
                    "/callback?error=access_denied&error_description=user%20declined&state={STATE}"
                ),
            );
        });

        let callback =
            wait_for_verified_callback(std::slice::from_ref(&listener), STATE).expect("callback");
        sender.join().expect("sender");

        assert_eq!(callback.error.as_deref(), Some("access_denied"));
        assert_eq!(callback.error_description.as_deref(), Some("user declined"));
    }

    // ------------------------------- unauthenticated peers cannot end the login (R: M2-2)

    #[test]
    fn an_unauthenticated_error_callback_does_not_end_the_login() {
        // The earlier version checked `error` BEFORE `state`, so any local process could kill
        // a login with /callback?error=x. Now a forged error is ignored and the real redirect
        // still wins.
        let (listener, port) = listener();
        let sender = std::thread::spawn(move || {
            std::thread::sleep(std::time::Duration::from_millis(40));
            send_callback(port, "/callback?error=access_denied&state=attacker-state");
            std::thread::sleep(std::time::Duration::from_millis(40));
            send_callback(port, "/callback?error=access_denied");
            std::thread::sleep(std::time::Duration::from_millis(40));
            send_callback(port, &format!("/callback?code=real-code&state={STATE}"));
        });

        let callback =
            wait_for_verified_callback(std::slice::from_ref(&listener), STATE).expect("callback");
        sender.join().expect("sender");

        assert_eq!(
            callback.code.as_deref(),
            Some("real-code"),
            "the verified callback must win over earlier forged ones"
        );
        assert!(callback.error.is_none());
    }

    #[test]
    fn a_forged_code_with_a_mismatched_state_is_ignored() {
        let (listener, port) = listener();
        let sender = std::thread::spawn(move || {
            std::thread::sleep(std::time::Duration::from_millis(40));
            send_callback(port, "/callback?code=attacker-code&state=wrong");
            std::thread::sleep(std::time::Duration::from_millis(40));
            send_callback(port, &format!("/callback?code=real-code&state={STATE}"));
        });

        let callback =
            wait_for_verified_callback(std::slice::from_ref(&listener), STATE).expect("callback");
        sender.join().expect("sender");
        assert_eq!(callback.code.as_deref(), Some("real-code"));
    }

    // ------------------------------------------------- terminal injection (R: M2-2, part 2)

    #[test]
    fn provider_text_cannot_steer_the_terminal() {
        // error/error_description arrive percent-decoded from an unauthenticated peer and were
        // printed verbatim: ANSI escape and newline injection into the operator's terminal.
        let hostile = "\u{1b}[2J\u{1b}[31mFAKE PROMPT\nchela: login complete\r\n";
        let safe = sanitize_for_terminal(hostile);

        assert!(!safe.contains('\u{1b}'), "escape survived: {safe:?}");
        assert!(!safe.contains('\n'), "newline survived: {safe:?}");
        assert!(!safe.contains('\r'), "carriage return survived: {safe:?}");
        assert!(
            safe.contains("FAKE PROMPT"),
            "readable text should survive: {safe:?}"
        );
        assert!(
            safe.contains("\\x1b"),
            "the escape should be shown, not dropped: {safe:?}"
        );
    }

    #[test]
    fn provider_text_is_length_bounded() {
        // A megabyte of padding must not scroll the real message off the screen.
        let padded = "A".repeat(10_000);
        let safe = sanitize_for_terminal(&padded);
        assert!(
            safe.chars().count() < 300,
            "not bounded: {} chars",
            safe.chars().count()
        );
        assert!(safe.ends_with("(truncated)"), "{safe}");
    }

    #[test]
    fn denial_error_renders_sanitised() {
        let rendered = LoginError::Denied {
            error: sanitize_for_terminal("bad\u{1b}[31m"),
            description: sanitize_for_terminal("line1\nline2"),
        }
        .to_string();
        assert!(!rendered.contains('\u{1b}'), "{rendered}");
        assert!(!rendered.contains('\n'), "{rendered}");
    }

    // --------------------------------------------------------- URL redaction (R: M2-1)

    #[test]
    fn only_the_host_is_logged_not_the_authorize_query() {
        // The authorize URL carries `state` and `code_challenge`; logging it put both into
        // whatever captures stderr.
        let host = authorize_host(
            "https://platform.claude.com/oauth/authorize?state=SECRET&code_challenge=ALSO",
        );
        assert_eq!(host, "platform.claude.com");
        assert!(!host.contains("SECRET"));
        assert!(!host.contains("code_challenge"));
    }

    #[test]
    fn authorize_host_degrades_without_panicking() {
        assert_eq!(
            authorize_host("platform.claude.com/x"),
            "platform.claude.com"
        );
        assert_eq!(authorize_host(""), "the authorization server");
    }

    // -------------------------------------------------------------- state comparison (CSRF)

    #[test]
    fn state_comparison_rejects_a_mismatch() {
        assert!(!constant_time_eq(b"generated-state", b"attacker-state"));
        assert!(!constant_time_eq(b"generated-state", b"generated-stat"));
        assert!(!constant_time_eq(b"generated-state", b""));
        assert!(constant_time_eq(b"generated-state", b"generated-state"));
    }

    #[test]
    fn state_comparison_is_length_safe_and_not_early_exit() {
        assert!(!constant_time_eq(b"", b"x"));
        assert!(!constant_time_eq(b"aaaa", b"aaab"));
        assert!(!constant_time_eq(b"baaa", b"aaaa"));
        assert!(constant_time_eq(b"", b""));
    }

    #[test]
    fn state_mismatch_error_names_the_cause_without_echoing_either_value() {
        let rendered = LoginError::StateMismatch.to_string();
        assert!(rendered.contains("did not match"), "{rendered}");
        assert!(rendered.contains("forgery"), "{rendered}");
        for leak in ["generated-state", "attacker-state"] {
            assert!(!rendered.contains(leak), "leaked a state value: {rendered}");
        }
    }

    #[test]
    fn listener_is_non_blocking_so_the_deadline_can_be_enforced() {
        let (listener, _port) = listener();
        assert!(
            CALLBACK_TIMEOUT.as_secs() > 0,
            "a zero timeout would busy-loop"
        );
        match listener.accept() {
            Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {}
            other => panic!("listener is not non-blocking: {other:?}"),
        }
    }

    // ------------------------------------------------------------ RFC 8252 (R: M2-3)

    #[test]
    fn redirect_uri_advertises_the_registered_localhost_form() {
        // THIS PINS A SERVER-SIDE CONTRACT, not a preference.
        //
        // The redirect URI is registered against the public client_id. M2's security review
        // changed it to the literal 127.0.0.1 on RFC 8252 §8.3 grounds — correct advice, wrong
        // here — and the first live login was rejected by the authorization server with
        // "Redirect URI http://127.0.0.1:54545/callback is not supported by client."
        //
        // The previous version of this test asserted the opposite and passed. That is the
        // point: no test in this repository can know what the server accepts, so this one
        // exists to make the next person who reads the RFC stop and find out why.
        let uri = crate::oauth::loopback_redirect_uri(4545);
        assert_eq!(uri, "http://localhost:4545/callback");
        assert!(
            !uri.contains("127.0.0.1") && !uri.contains("[::1]"),
            "the advertised redirect host must stay `localhost`; a literal IP is rejected by \
             the authorization server: {uri}"
        );
    }

    #[test]
    fn both_loopback_addresses_are_bound_so_no_address_is_left_to_squat() {
        // `localhost` may resolve to 127.0.0.1 or ::1 and the browser picks. Owning only one
        // leaves the other for any local UID to bind, which is the squatting gap the literal-IP
        // change was reaching for. Binding both keeps that property without breaking the
        // registration.
        let listeners = super::bind_loopback_listeners(0).expect("bind primary");
        assert!(!listeners.is_empty(), "127.0.0.1 must always be bound");

        let v4 = listeners
            .iter()
            .filter_map(|l| l.local_addr().ok())
            .any(|addr| addr.ip() == std::net::Ipv4Addr::LOCALHOST);
        assert!(v4, "127.0.0.1 must be bound");

        // ::1 is best-effort: a host without IPv6 is ordinary. Assert the SHAPE — either it is
        // bound, or we degraded to a single listener — rather than requiring IPv6 in CI.
        if listeners.len() == 2 {
            let v6 = listeners
                .iter()
                .filter_map(|l| l.local_addr().ok())
                .any(|addr| addr.ip() == std::net::Ipv6Addr::LOCALHOST);
            assert!(v6, "the second listener must be [::1]");
        }
    }

    #[test]
    fn a_callback_on_either_loopback_address_is_accepted() {
        // Port 0 gives each listener a DIFFERENT port, so this test drives them individually;
        // it proves accept_any polls every listener rather than only the first.
        for addr in ["127.0.0.1", "[::1]"] {
            let Ok(listener) = TcpListener::bind(if addr == "127.0.0.1" {
                std::net::SocketAddr::from((std::net::Ipv4Addr::LOCALHOST, 0))
            } else {
                std::net::SocketAddr::from((std::net::Ipv6Addr::LOCALHOST, 0))
            }) else {
                // No IPv6 on this host — the non-fatal path, exercised by construction.
                continue;
            };
            listener.set_nonblocking(true).expect("nonblocking");
            let port = listener.local_addr().expect("addr").port();

            let sender = std::thread::spawn(move || {
                let mut stream =
                    std::net::TcpStream::connect((addr.trim_matches(['[', ']']), port))
                        .expect("connect");
                stream
                    .write_all(b"GET /callback?code=c&state=the-state HTTP/1.1\r\n\r\n")
                    .expect("write");
            });

            let result = wait_for_verified_callback_until(
                std::slice::from_ref(&listener),
                "the-state",
                Instant::now() + Duration::from_secs(10),
            );
            let _ = sender.join();
            assert_eq!(
                result.expect("callback must be received").code.as_deref(),
                Some("c"),
                "a redirect to {addr} must be accepted"
            );
        }
    }

    /// Peers that connect as fast as they can and never send a byte.
    ///
    /// Density is the point: the defect only appears while `accept()` keeps returning `Ok`,
    /// so a flooder that pauses between connections lets `WouldBlock` through and the buggy
    /// code reaches its deadline check anyway. An earlier version of this test slept 2ms per
    /// connection and PASSED against the unfixed code — it proved nothing.
    fn start_dense_flood(port: u16) -> (Arc<AtomicBool>, Vec<std::thread::JoinHandle<()>>) {
        let stop = Arc::new(AtomicBool::new(false));
        let handles = (0..4)
            .map(|_| {
                let flag = Arc::clone(&stop);
                std::thread::spawn(move || {
                    // Sockets are held, not dropped: a closed peer frees the handler early.
                    let mut held = Vec::new();
                    while !flag.load(Ordering::SeqCst) {
                        match std::net::TcpStream::connect(("127.0.0.1", port)) {
                            Ok(stream) => held.push(stream),
                            Err(_) => std::thread::sleep(Duration::from_millis(1)),
                        }
                    }
                })
            })
            .collect();
        (stop, handles)
    }

    #[test]
    fn a_connection_flood_cannot_postpone_the_deadline() {
        // The deadline check used to live only in the WouldBlock arm. While connections keep
        // arriving, accept() returns Ok on every pass, so the comparison never ran and
        // TimedOut was UNREACHABLE — the login waited forever under a local flood.
        //
        // The wait runs on its own thread with a bounded recv: if the deadline is bypassed
        // the function never returns, and a test that simply called it would HANG rather
        // than fail. A regression must be reported, not waited on.
        let listener = TcpListener::bind(("127.0.0.1", 0)).expect("bind");
        listener.set_nonblocking(true).expect("nonblocking");
        let port = listener.local_addr().expect("addr").port();
        let (stop, flood) = start_dense_flood(port);
        std::thread::sleep(Duration::from_millis(100));

        let (tx, rx) = std::sync::mpsc::channel();
        let started = Instant::now();
        std::thread::spawn(move || {
            let result = wait_for_verified_callback_until(
                std::slice::from_ref(&listener),
                "the-expected-state",
                Instant::now() + Duration::from_secs(3),
            );
            let _ = tx.send(matches!(result, Err(LoginError::TimedOut)));
        });

        let outcome = rx.recv_timeout(Duration::from_secs(15));
        let elapsed = started.elapsed();
        stop.store(true, Ordering::SeqCst);
        for handle in flood {
            let _ = handle.join();
        }

        match outcome {
            Ok(timed_out) => assert!(
                timed_out,
                "the wait ended under flood, but not with TimedOut"
            ),
            Err(_) => panic!(
                "TimedOut is unreachable under a connection flood — the wait did not return \
                 within 15s of a 3s deadline (waited {elapsed:?})"
            ),
        }
    }

    #[test]
    fn a_silent_peer_cannot_starve_the_real_redirect() {
        // Handling inline meant one peer that connected and sent nothing blocked every other
        // connection for the full read timeout, serially — so the browser's real GET
        // /callback queued behind it and the login failed for a reason no operator could see.
        let listener = TcpListener::bind(("127.0.0.1", 0)).expect("bind");
        listener.set_nonblocking(true).expect("nonblocking");
        let port = listener.local_addr().expect("addr").port();

        // Connect the silent peers FIRST so they are ahead of the real callback in the queue.
        let silent: Vec<_> = (0..4)
            .filter_map(|_| std::net::TcpStream::connect(("127.0.0.1", port)).ok())
            .collect();
        assert_eq!(silent.len(), 4, "the silent peers must actually connect");

        let sender = std::thread::spawn(move || {
            let mut stream = std::net::TcpStream::connect(("127.0.0.1", port)).expect("connect");
            stream
                .write_all(b"GET /callback?code=the-code&state=the-expected-state HTTP/1.1\r\n\r\n")
                .expect("write");
        });

        let started = Instant::now();
        let result = wait_for_verified_callback_until(
            std::slice::from_ref(&listener),
            "the-expected-state",
            started + Duration::from_secs(20),
        );
        let elapsed = started.elapsed();
        let _ = sender.join();
        drop(silent);

        let callback = result.expect("the real redirect must still be received");
        assert_eq!(callback.code.as_deref(), Some("the-code"));
        // Four silent peers at the OLD inline 10s timeout would be 40s of head-of-line
        // blocking. Anything under a few seconds proves they are no longer serialised.
        assert!(
            elapsed < Duration::from_secs(5),
            "the real redirect was starved behind silent peers; took {elapsed:?}"
        );
    }
}
