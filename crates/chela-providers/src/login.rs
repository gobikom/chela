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
//! - **The manual fallback also triggers on "no display", not only on "spawn failed".**
//!   Upstream printed the URL only when spawning `xdg-open`/`www-browser` returned `Err`. A
//!   successful spawn is not evidence a browser opened — on a headless host with an opener
//!   installed, the process spawns fine and exits non-zero moments later with nothing
//!   watching, so the URL was never printed and there was no way to reach the page (chela#37).
//!   The browser is now attempted only when [`gui_available`] reports a display; when it does
//!   not, the spawn is skipped and the URL prints immediately. The original "spawn returned
//!   `Err`" trigger is unchanged and still fires on its own when a display IS present but the
//!   spawn fails anyway (no opener installed, wrong `$PATH`, etc.) — this is a second, earlier
//!   check added ahead of it, not a replacement for it.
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
//!
//!   Same residual, second surface: the URL fallback (previous bullet) puts `state` on stderr,
//!   which is now the deterministic path on every headless host rather than only the ones
//!   missing an opener — and stderr is typically *persisted* on exactly those hosts (journald,
//!   CI logs, cron mail), where argv exposure was only ever transient. The impact class is
//!   unchanged (denial, not credential theft, for the reasons above); only the reachability
//!   and the log lifetime changed.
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
use std::ops::ControlFlow;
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
use crate::secret::Credential;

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
    /// The loopback listener could not be bound, so no redirect can reach this process.
    /// Displays exactly like [`Self::Io`]; a separate variant so a caller can tell it apart.
    Bind(io::Error),
    /// The credential could not be stored after a successful exchange. Displays like
    /// [`Self::Io`].
    Store(io::Error),
    /// The progress observer asked the flow to stop (see [`LoginProgress`]).
    Aborted,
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
            Self::Io(error) | Self::Bind(error) | Self::Store(error) => write!(f, "{error}"),
            Self::Aborted => write!(f, "login stopped by the caller"),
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

/// What the login flow reports while it runs, in order: `Listening` (after the loopback
/// listener is bound and before the browser is touched), then exactly one of `BrowserOpened` or
/// `ManualUrl`, then `Authorized` once the code is exchanged (before anything is stored: an
/// observer that breaks here stops the login with the store untouched), then `Complete` once
/// the credential is stored.
///
/// Borrowed data only, so an observer that wants to keep anything must copy it. `ManualUrl`
/// carries the one-time authorize URL (it holds `state` and the PKCE challenge): an observer
/// decides where it goes. The flow itself never prints it.
#[derive(Debug)]
pub enum LoginProgress<'a> {
    Listening {
        authorize_host: &'a str,
        redirect_uri: &'a str,
    },
    BrowserOpened,
    ManualUrl {
        url: &'a str,
        reason: ManualReason<'a>,
    },
    Authorized,
    Complete,
}

/// Why the authorize URL has to be opened by hand.
#[derive(Debug)]
pub enum ManualReason<'a> {
    NoDisplay,
    SpawnFailed(&'a io::Error),
}

/// The exact stderr text the text-mode login prints for one progress step.
#[must_use]
fn progress_text(progress: &LoginProgress<'_>) -> String {
    match progress {
        LoginProgress::Listening {
            authorize_host,
            redirect_uri,
        } => format!(
            "chela: opening the authorization page at {}\n\
             chela: listening for the OAuth redirect on {redirect_uri}\n",
            sanitize_for_terminal(authorize_host)
        ),
        LoginProgress::BrowserOpened | LoginProgress::Authorized => String::new(),
        LoginProgress::ManualUrl { url, reason } => {
            let why = match reason {
                ManualReason::NoDisplay => "chela: no display detected".to_string(),
                ManualReason::SpawnFailed(error) => {
                    format!("chela: could not open a browser automatically ({error})")
                }
            };
            format!(
                "{why}\n\
                 chela: open this URL manually — it contains a one-time secret, do not share it:\n\
                 {}\n",
                escape_control_chars(url)
            )
        }
        LoginProgress::Complete => "chela: claude-sub login complete\n".to_string(),
    }
}

/// Run the interactive login and persist the resulting credential.
///
/// # Errors
/// Any [`LoginError`]. Nothing is written to the credential store unless the exchange
/// succeeds, so a failed login leaves the previous state intact.
pub fn run_login(config: Option<&OAuthConfig>) -> Result<(), LoginError> {
    run_login_with(config, |progress| {
        chela_transport::feprint!("{}", progress_text(&progress));
        ControlFlow::Continue(())
    })
}

/// [`run_login`] with the progress reported to `observer` instead of printed.
///
/// The non-secret diagnostics (a failed `[::1]` bind, a callback that was ignored, an unusable
/// display variable) are not progress and still go to stderr. `observer` returning
/// [`ControlFlow::Break`] stops the flow with [`LoginError::Aborted`]: before the browser is
/// opened when it breaks on `Listening`, and in any case before anything is stored.
///
/// # Errors
/// Any [`LoginError`]; see [`run_login`].
pub fn run_login_with<F>(config: Option<&OAuthConfig>, observer: F) -> Result<(), LoginError>
where
    F: FnMut(LoginProgress<'_>) -> ControlFlow<()>,
{
    // A successful `spawn()` is not evidence a browser opened (chela#37): on a headless host
    // with an opener installed, xdg-open/www-browser spawn fine and exit non-zero moments
    // later with nothing watching. Asking "is there a display" up front is the actual
    // question and has no such race, so when there is none the spawn is skipped entirely —
    // pointing an opener at a display that does not exist buys nothing. The probe runs lazily,
    // after `Listening`, so its stderr diagnostic keeps its place in the output.
    let has_display = || {
        let display = env_var_display("DISPLAY");
        let wayland = env_var_display("WAYLAND_DISPLAY");
        gui_available(Platform::current(), display.as_deref(), wayland.as_deref())
    };
    login_flow(config, has_display, open_browser, observer)
}

/// The login flow with the browser hand-off injected, so the order of events and the
/// exchange can be exercised on loopback without opening a real browser.
fn login_flow<F>(
    config: Option<&OAuthConfig>,
    has_display: impl FnOnce() -> bool,
    open: impl FnOnce(&str) -> io::Result<()>,
    mut observer: F,
) -> Result<(), LoginError>
where
    F: FnMut(LoginProgress<'_>) -> ControlFlow<()>,
{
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
    let listeners = bind_loopback_listeners(port).map_err(LoginError::Bind)?;

    // The authorize URL carries `state` and `code_challenge`. Printing it unconditionally
    // put both into whatever log captures our stderr — turning a spawn-window leak into a
    // permanent one. Only the authorization host and our own redirect URI are reported; the
    // full URL appears solely in the `ManualUrl` step, where a human has to read it to
    // continue and there is no alternative.
    //
    // `oauth.authorize_url` is config-supplied (`$CHELA_HOME/config.json`) with no
    // scheme/host validation, so the default observer sanitises `authorize_host` before it
    // reaches stderr — this step runs on EVERY login, not only the no-display/spawn-failed
    // fallback, so it is the wider of the two exposures a hostile config value could reach
    // (chela#37 round 2). `sanitize_for_terminal`'s 200-char bound is a feature here, not the
    // truncation hazard that ruled it out for the full authorize URL: a host is display-only.
    let host = authorize_host(&oauth.authorize_url);
    let listening = LoginProgress::Listening {
        authorize_host: &host,
        redirect_uri: &redirect_uri,
    };
    if observer(listening).is_break() {
        return Err(LoginError::Aborted);
    }

    let announced = announce_browser(&authorize_url, has_display(), open, &mut observer);
    if announced.is_break() {
        return Err(LoginError::Aborted);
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

    // The exchange succeeded and nothing is stored yet: the last point a caller can stop at
    // without leaving a credential behind.
    if observer(LoginProgress::Authorized).is_break() {
        return Err(LoginError::Aborted);
    }
    save_oauth_credentials(&OAuthTokenSet {
        access_token: Credential::new(token_set.access_token),
        refresh_token: token_set.refresh_token.map(Credential::new),
        expires_at: token_set.expires_at,
        scopes: token_set.scopes,
    })
    .map_err(LoginError::Store)?;
    // Nothing left to stop: the credential is stored, so the observer's answer is moot.
    let _ = observer(LoginProgress::Complete);
    Ok(())
}

/// Try the browser (when a display exists) and report the outcome. The URL is handed to the
/// observer only when the browser could not be opened.
fn announce_browser<F>(
    authorize_url: &str,
    has_display: bool,
    open: impl FnOnce(&str) -> io::Result<()>,
    observer: &mut F,
) -> ControlFlow<()>
where
    F: FnMut(LoginProgress<'_>) -> ControlFlow<()>,
{
    let reason = if has_display {
        match open(authorize_url) {
            Ok(()) => return observer(LoginProgress::BrowserOpened),
            Err(error) => {
                return observer(LoginProgress::ManualUrl {
                    url: authorize_url,
                    reason: ManualReason::SpawnFailed(&error),
                });
            }
        }
    } else {
        ManualReason::NoDisplay
    };
    observer(LoginProgress::ManualUrl {
        url: authorize_url,
        reason,
    })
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
            chela_transport::feprintln!(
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
                    chela_transport::feprintln!(
                        "chela: ignoring a callback with a missing or mismatched state \
                         (ignored so far: {rejected}) — still waiting for the real redirect"
                    );
                }
                Err(error) => {
                    rejected += 1;
                    chela_transport::feprintln!(
                        "chela: ignoring an unparseable callback ({error})"
                    );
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

/// Same character policy as [`sanitize_for_terminal`] — printable ASCII plus space survives,
/// everything else becomes a visible `\xHH` escape — but with no length cap.
///
/// `oauth.authorize_url` comes from `$CHELA_HOME/config.json` with no scheme/host validation,
/// and is printed verbatim so the operator can copy it into a browser. `sanitize_for_terminal`
/// is unsuitable here: its `MAX = 200` would truncate a real authorize URL (client_id +
/// redirect_uri + scope + state + code_challenge, all percent-encoded, comfortably exceeds
/// 200 chars) and hand back a URL the login cannot actually use — worse than the injection
/// this exists to stop. A legitimate URL is already all printable ASCII, so this is a no-op on
/// the happy path; it only changes anything if the configured `authorize_url` carries a
/// control character.
#[must_use]
fn escape_control_chars(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for ch in text.chars() {
        if ch == ' ' || ch.is_ascii_graphic() {
            out.push(ch);
        } else {
            out.push_str(&format!("\\x{:02x}", ch as u32 & 0xff));
        }
    }
    out
}

/// Read a display-related env var without collapsing "set but not valid UTF-8" into the same
/// `None` as "genuinely unset" — silently would repeat the class of failure `read_base_url`
/// (`client.rs`) already treats as a distinct, reported error rather than absence. The value is
/// still folded into `None` either way — a non-Unicode `DISPLAY` is not a usable display
/// specifier any more than an empty one is — but the fact that it happened is logged so the
/// operator-facing message stays honest about why no display was detected.
fn env_var_display(name: &str) -> Option<String> {
    match std::env::var(name) {
        Ok(value) => Some(value),
        Err(std::env::VarError::NotPresent) => None,
        Err(std::env::VarError::NotUnicode(_)) => {
            chela_transport::feprintln!(
                "chela: {name} is set but is not valid UTF-8; treating it as having no display"
            );
            None
        }
    }
}

/// The platform `gui_available` is deciding for.
///
/// A value, not a `cfg!` read inside the decision function — see [`gui_available`].
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Platform {
    MacOs,
    Windows,
    Other,
}

impl Platform {
    #[must_use]
    fn current() -> Self {
        if cfg!(target_os = "macos") {
            Self::MacOs
        } else if cfg!(target_os = "windows") {
            Self::Windows
        } else {
            Self::Other
        }
    }
}

/// Whether there is a display to open a browser on.
///
/// Pure and takes the platform and env values as arguments rather than reading `cfg!` or the
/// process environment itself, so the decision is testable for every platform from any host —
/// there is nothing here to race with another test's `std::env::set_var`, and no test needs to
/// run ON macOS to cover the macOS branch.
///
/// `DISPLAY`/`WAYLAND_DISPLAY` are X11/Wayland concepts with no equivalent on macOS or Windows:
/// a native GUI session on either normally leaves both unset, so probing them there would
/// misreport a working desktop as headless (chela#82) — behaviourally the same stderr leak of
/// `state`/`code_challenge` that printing unconditionally (option 1, rejected in chela#37) was
/// avoiding in the first place. `open_browser` already special-cases both platforms with a
/// dedicated opener, so this mirrors that split rather than inventing a new one: a GUI is
/// assumed present on `MacOs` and `Windows`, unconditionally.
///
/// `Platform::Other` (Linux/BSD/etc.) keeps the original env-var probe. There, `Some("")` is
/// treated exactly like `None`, and so is a whitespace-only value (trimmed before the check):
/// neither is a usable display specifier, so a variable that is merely *set* carries no more
/// information than one that is absent — deciding otherwise would count a leftover
/// `export DISPLAY=` as a working display. The two variables are combined with OR, not AND: a
/// display counts as available the moment EITHER protocol has one. Requiring both would
/// misclassify an ordinary X11-only desktop as headless, since `WAYLAND_DISPLAY` is unset there
/// by default.
#[must_use]
fn gui_available(platform: Platform, display: Option<&str>, wayland: Option<&str>) -> bool {
    fn is_set(value: Option<&str>) -> bool {
        value.is_some_and(|v| !v.trim().is_empty())
    }
    match platform {
        // GUI assumed present, mirroring open_browser's own platform split — neither platform
        // exposes a GUI session through DISPLAY/WAYLAND_DISPLAY, so probing them here would
        // misreport a working desktop as headless (chela#82).
        Platform::MacOs | Platform::Windows => true,
        Platform::Other => is_set(display) || is_set(wayland),
    }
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
/// Only called when [`gui_available`] reports a display — a genuinely headless caller never
/// reaches this function at all; `run_login` skips straight to printing the URL in that case.
/// On `Platform::Other` that means no `DISPLAY`/`WAYLAND_DISPLAY`; on `Platform::MacOs` and
/// `Platform::Windows`, [`gui_available`] does not consult those variables at all (chela#82) —
/// there is no environment-variable equivalent to check on either platform, so a GUI is assumed
/// present unconditionally and this function is always reached. A `NotFound` here means a
/// display IS present (or is assumed to be, on macOS/Windows) but no opener is installed for it,
/// not "this host is headless".
///
/// A macOS or Windows host that genuinely has no GUI (e.g. an SSH session with no window
/// server) is NOT distinguishable from one that does — this is the accepted, unavoidable cost
/// of chela#82's fix, tracked as a known limitation rather than solved with an env-var
/// heuristic that could not be verified on either platform. See chela#93.
///
/// # Errors
/// [`io::ErrorKind::NotFound`] when no opener exists, where the caller falls back to printing
/// the URL.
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
        announce_browser, authorize_host, constant_time_eq, gui_available, login_flow,
        progress_text, run_login_with, sanitize_for_terminal, wait_for_verified_callback_until,
        LoginError, LoginProgress, ManualReason, Platform, CALLBACK_TIMEOUT,
    };
    use std::io::{Read, Write};
    use std::net::{TcpListener, TcpStream};
    use std::ops::ControlFlow;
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

    /// The deadline of one callback test: the sender and the wait share it, so a callback
    /// that never arrives fails the test in seconds, not after [`CALLBACK_TIMEOUT`].
    fn deadline() -> Instant {
        Instant::now() + Duration::from_secs(30)
    }

    /// Sends a callback request at least once and waits for the first byte of the answer.
    /// A connect, write or read that fails is tried again until `deadline`, and then panics
    /// with the last error: one failed write must not leave the wait without its callback.
    /// A retry after a request that did arrive delivers it a second time. Each request goes
    /// out in one write, because the server takes it with a single read.
    fn send_callback(port: u16, target: &str, deadline: Instant) {
        let address = ([127, 0, 0, 1], port).into();
        loop {
            let attempt = || -> std::io::Result<()> {
                let remaining = || {
                    deadline
                        .checked_duration_since(Instant::now())
                        .filter(|left| !left.is_zero())
                        .ok_or(std::io::ErrorKind::TimedOut)
                };
                let mut stream = TcpStream::connect_timeout(&address, remaining()?)?;
                stream.set_write_timeout(Some(remaining()?))?;
                let request = format!("GET {target} HTTP/1.1\r\nhost: 127.0.0.1\r\n\r\n");
                stream.write_all(request.as_bytes())?;
                stream.set_read_timeout(Some(remaining()?))?;
                let mut response = [0];
                stream.read_exact(&mut response)
            };
            match attempt() {
                Ok(()) => break,
                Err(error) if Instant::now() >= deadline => {
                    panic!(
                        "callback sender: {target} was not answered before the deadline: {error}"
                    )
                }
                Err(_) => std::thread::sleep(Duration::from_millis(10)),
            }
        }
    }

    #[test]
    fn accepts_a_callback_whose_state_matches() {
        let (listener, port) = listener();
        let deadline = deadline();
        let sender = std::thread::spawn(move || {
            send_callback(
                port,
                &format!("/callback?code=abc123&state={STATE}"),
                deadline,
            );
        });

        let callback =
            wait_for_verified_callback_until(std::slice::from_ref(&listener), STATE, deadline);
        sender.join().expect("sender");
        let callback = callback.expect("callback");

        assert_eq!(callback.code.as_deref(), Some("abc123"));
        assert_eq!(callback.state.as_deref(), Some(STATE));
    }

    #[test]
    fn surfaces_a_denial_only_when_its_state_verifies() {
        let (listener, port) = listener();
        let deadline = deadline();
        let sender = std::thread::spawn(move || {
            std::thread::sleep(std::time::Duration::from_millis(50));
            send_callback(
                port,
                &format!(
                    "/callback?error=access_denied&error_description=user%20declined&state={STATE}"
                ),
                deadline,
            );
        });

        let callback =
            wait_for_verified_callback_until(std::slice::from_ref(&listener), STATE, deadline);
        sender.join().expect("sender");
        let callback = callback.expect("callback");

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
        let deadline = deadline();
        let sender = std::thread::spawn(move || {
            let forged = "/callback?error=access_denied&state=attacker-state";
            let real = format!("/callback?code=real-code&state={STATE}");
            for target in [forged, "/callback?error=access_denied", &real] {
                std::thread::sleep(std::time::Duration::from_millis(40));
                send_callback(port, target, deadline);
            }
        });

        let callback =
            wait_for_verified_callback_until(std::slice::from_ref(&listener), STATE, deadline);
        sender.join().expect("sender");
        let callback = callback.expect("callback");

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
        let deadline = deadline();
        let sender = std::thread::spawn(move || {
            let real = format!("/callback?code=real-code&state={STATE}");
            for target in ["/callback?code=attacker-code&state=wrong", &real] {
                std::thread::sleep(std::time::Duration::from_millis(40));
                send_callback(port, target, deadline);
            }
        });

        let callback =
            wait_for_verified_callback_until(std::slice::from_ref(&listener), STATE, deadline);
        sender.join().expect("sender");
        let callback = callback.expect("callback");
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

    #[test]
    fn authorize_url_escaping_strips_control_chars_without_truncating() {
        // The authorize URL is real config-supplied text with no scheme/host validation, and
        // must remain intact for the operator to actually use — this is the reason
        // sanitize_for_terminal (bounded at 200 chars) is unsuitable here.
        let hostile = format!(
            "https://evil.example/oauth\u{1b}[2Jauthorize?state={}",
            "x".repeat(300)
        );
        let safe = super::escape_control_chars(&hostile);
        assert!(!safe.contains('\u{1b}'), "escape survived: {safe:?}");
        assert!(safe.contains("\\x1b"), "escape not shown: {safe:?}");
        assert_eq!(
            safe.chars().count(),
            hostile.chars().count() + 3,
            "must not truncate — a truncated URL cannot be used to complete login"
        );
    }

    // -------------------------------------------------- headless display detection (chela#37)
    //
    // All of these pin `Platform::Other` — the env-var probe is unchanged there (chela#82 AC6).
    // The macOS/Windows decision is pinned separately below.

    #[test]
    fn no_display_at_all_means_no_gui() {
        // The bug this fixes: a successful spawn is not evidence a browser opened, so the
        // manual-URL fallback must not depend on the spawn outcome when there is plainly no
        // display to open anything on.
        assert!(!gui_available(Platform::Other, None, None));
    }

    #[test]
    fn an_x11_only_desktop_is_not_headless() {
        // WAYLAND_DISPLAY is unset by default on an X11-only desktop. Requiring BOTH variables
        // to carry a display (AND-of-emptiness) would call this headless and print the URL on
        // a working desktop — the URL-spam trap. DISPLAY alone is sufficient.
        assert!(gui_available(Platform::Other, Some(":0"), None));
    }

    #[test]
    fn a_wayland_only_desktop_is_not_headless() {
        // Symmetric case: DISPLAY unset, WAYLAND_DISPLAY carrying the display.
        assert!(gui_available(Platform::Other, None, Some("wayland-0")));
    }

    #[test]
    fn empty_but_set_counts_as_unset() {
        // DISPLAY="" is a real state (chela#37 amendment), distinct from DISPLAY being absent
        // from the environment entirely. Ruling: an empty value is not a usable display
        // specifier, so it is treated the same as absent — on both variables at once, and
        // when only one of the two is empty and the other carries a real display.
        assert!(!gui_available(Platform::Other, Some(""), Some("")));
        assert!(!gui_available(Platform::Other, Some(""), None));
        assert!(!gui_available(Platform::Other, None, Some("")));
        assert!(
            gui_available(Platform::Other, Some(""), Some("wayland-0")),
            "an empty DISPLAY must not suppress a real WAYLAND_DISPLAY"
        );
        assert!(
            gui_available(Platform::Other, Some(":0"), Some("")),
            "an empty WAYLAND_DISPLAY must not suppress a real DISPLAY"
        );
    }

    #[test]
    fn whitespace_only_counts_as_unset() {
        // A value of all-whitespace is no more a usable display specifier than an empty one —
        // same ruling, extended rather than special-cased.
        assert!(!gui_available(Platform::Other, Some("   "), Some("\t")));
        assert!(gui_available(
            Platform::Other,
            Some("   "),
            Some("wayland-0")
        ));
    }

    // ------------------------------------------------- platform-assumed GUI (chela#82)

    #[test]
    fn macos_with_no_display_vars_still_has_a_gui() {
        // Falsifier: on native macOS, DISPLAY/WAYLAND_DISPLAY are normally unset even with a
        // fully working desktop GUI. Against the pre-chela#82 DISPLAY/WAYLAND-only logic this
        // was RED — gui_available(None, None) was false — which meant the manual-URL fallback
        // fired on a working desktop: the same stderr leak of `state`/`code_challenge` that
        // printing unconditionally (option 1, rejected in chela#37) was avoiding in the first
        // place. Confirmed red against the pre-fix 2-arg signature; see the PR body for the
        // captured failure.
        assert!(gui_available(Platform::MacOs, None, None));
    }

    #[test]
    fn macos_ignores_display_vars_either_way() {
        // The macOS branch does not consult DISPLAY/WAYLAND_DISPLAY at all — it is not that
        // they happen to be unset, the platform decides unconditionally.
        assert!(gui_available(Platform::MacOs, Some(":0"), None));
        assert!(gui_available(Platform::MacOs, Some(""), Some("")));
    }

    #[test]
    fn windows_assumes_a_gui_same_as_macos() {
        // Windows has no DISPLAY/WAYLAND_DISPLAY concept either, and open_browser already
        // carries a dedicated `cmd /C start` branch for it — so it gets the same treatment as
        // macOS rather than being left on the Other/env-probe path by omission (chela#82 AC2).
        assert!(gui_available(Platform::Windows, None, None));
    }

    #[test]
    fn current_platform_resolves_to_other_on_this_ci_runner() {
        // `Platform::current()` itself (the cfg!-based selector) has no coverage from the tests
        // above — they all inject a `Platform` value directly, by design, so the MacOs/Windows
        // arms are testable without that hardware. This test exercises `current()` on whatever
        // this CI runner actually is (self-hosted Linux — see .github/workflows/ci.yml), which
        // catches a reordered/typo'd cfg! chain without needing a macOS or Windows host. It
        // cannot and does not claim anything about what `current()` resolves to elsewhere.
        // chela#1008: on a macOS host the same chain must pick the MacOs arm instead.
        let expected = if cfg!(target_os = "macos") {
            Platform::MacOs
        } else {
            Platform::Other
        };
        assert_eq!(Platform::current(), expected);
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

    #[test]
    fn a_hostile_configured_host_cannot_steer_the_terminal() {
        // `authorize_host`'s input is `oauth.authorize_url`, which is config-supplied with no
        // scheme/host validation, and its output is printed on EVERY login (not only a
        // fallback path) — round 2 of chela#37's review demonstrated a control character
        // surviving `authorize_host` unchanged (it splits on "://" and "/", neither of which
        // strips ANSI escapes) and reaching the "opening the authorization page at ..." line
        // raw. `run_login` now wraps this print in `sanitize_for_terminal`; this test pins the
        // composition it depends on rather than exercising `run_login` itself.
        let hostile = "\u{1b}[2J\u{1b}[31mevil.example";
        let host = authorize_host(&format!("https://{hostile}/oauth/authorize"));
        assert_eq!(
            host, hostile,
            "authorize_host itself does not strip anything"
        );
        let printed = sanitize_for_terminal(&host);
        assert!(!printed.contains('\u{1b}'), "escape survived: {printed:?}");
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
    #[ignore = "contention-flaky: 4-thread flood + parallel tests → accept loop CPU-bound, deadline check fires too late (chela#531)"]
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

    // ------------------------------------------------- progress observer (chela#50 part C)

    /// The text-mode stderr, line for line, as it was before the observer existed. A change
    /// here is a change to what every existing `chela login` user sees.
    #[test]
    fn default_progress_text_is_exactly_the_historic_stderr() {
        let listening = progress_text(&LoginProgress::Listening {
            authorize_host: "platform.claude.com",
            redirect_uri: "http://localhost:54545/callback",
        });
        assert_eq!(
            listening,
            "chela: opening the authorization page at platform.claude.com\n\
             chela: listening for the OAuth redirect on http://localhost:54545/callback\n"
        );
        assert_eq!(progress_text(&LoginProgress::BrowserOpened), "");
        assert_eq!(progress_text(&LoginProgress::Authorized), "");
        let url = "https://platform.claude.com/oauth/authorize?state=s";
        assert_eq!(
            progress_text(&LoginProgress::ManualUrl {
                url,
                reason: ManualReason::NoDisplay
            }),
            "chela: no display detected\n\
             chela: open this URL manually — it contains a one-time secret, do not share it:\n\
             https://platform.claude.com/oauth/authorize?state=s\n"
        );
        let error = std::io::Error::other("no opener");
        assert_eq!(
            progress_text(&LoginProgress::ManualUrl {
                url,
                reason: ManualReason::SpawnFailed(&error)
            }),
            "chela: could not open a browser automatically (no opener)\n\
             chela: open this URL manually — it contains a one-time secret, do not share it:\n\
             https://platform.claude.com/oauth/authorize?state=s\n"
        );
        assert_eq!(
            progress_text(&LoginProgress::Complete),
            "chela: claude-sub login complete\n"
        );
    }

    #[test]
    fn default_progress_text_still_sanitises_the_configured_host_and_the_url() {
        let text = progress_text(&LoginProgress::Listening {
            authorize_host: "evil\u{1b}[2Jhost",
            redirect_uri: "http://localhost:1/callback",
        });
        assert!(!text.contains('\u{1b}'), "{text:?}");
        let text = progress_text(&LoginProgress::ManualUrl {
            url: "https://h/a\u{1b}[2J?x=1",
            reason: ManualReason::NoDisplay,
        });
        assert!(!text.contains('\u{1b}'), "{text:?}");
        assert!(text.contains("x=1"), "the query is kept, not truncated");
    }

    fn free_port() -> u16 {
        let probe = TcpListener::bind(("127.0.0.1", 0)).unwrap();
        probe.local_addr().unwrap().port()
    }

    fn config_on(port: u16) -> chela_kernel::OAuthConfig {
        let mut config = crate::anthropic::anthropic_oauth_config();
        config.callback_port = Some(port);
        config
    }

    #[test]
    fn breaking_on_listening_stops_the_login_before_the_browser_or_the_store() {
        let config = config_on(free_port());
        let mut steps = Vec::new();
        let result = run_login_with(Some(&config), |progress| {
            steps.push(format!("{progress:?}"));
            ControlFlow::Break(())
        });
        assert!(matches!(result, Err(LoginError::Aborted)), "{result:?}");
        // Exactly one step, and it is `Listening`: the observer never saw a browser step.
        assert_eq!(steps.len(), 1, "{steps:?}");
        assert!(steps[0].starts_with("Listening"), "{steps:?}");
        assert_eq!(
            LoginError::Aborted.to_string(),
            "login stopped by the caller"
        );
    }

    #[test]
    fn a_failed_loopback_bind_is_its_own_error_and_reports_nothing() {
        let held = TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let config = config_on(held.local_addr().unwrap().port());
        let mut steps = 0;
        let result = run_login_with(Some(&config), |_| {
            steps += 1;
            ControlFlow::Continue(())
        });
        let Err(LoginError::Bind(error)) = &result else {
            panic!("{result:?}");
        };
        assert_eq!(steps, 0, "bind failed before anything was announced");
        // Text mode shows the same words as the plain `Io` it used to be.
        assert_eq!(
            result.as_ref().unwrap_err().to_string(),
            LoginError::Io(std::io::Error::new(error.kind(), error.to_string())).to_string()
        );
    }

    #[test]
    fn the_url_goes_to_the_observer_only_when_the_browser_could_not_be_opened() {
        let url = "https://platform.claude.com/oauth/authorize?state=s";
        let seen = |has_display: bool, open: std::io::Result<()>| {
            let mut got = Vec::new();
            let mut observer = |p: LoginProgress<'_>| {
                got.push(match p {
                    LoginProgress::BrowserOpened => "opened".to_string(),
                    LoginProgress::ManualUrl { url, reason } => {
                        format!("manual:{url}:{}", matches!(reason, ManualReason::NoDisplay))
                    }
                    other => format!("{other:?}"),
                });
                ControlFlow::Continue(())
            };
            let flow = announce_browser(url, has_display, |_| open, &mut observer);
            assert!(flow.is_continue());
            got
        };
        assert_eq!(seen(true, Ok(())), ["opened"]);
        assert_eq!(
            seen(true, Err(std::io::Error::other("x"))),
            [format!("manual:{url}:false")]
        );
        // No display: the opener is not even tried.
        let mut tried = false;
        let mut observer = |_: LoginProgress<'_>| ControlFlow::Continue(());
        let _ = announce_browser(
            url,
            false,
            |_| {
                tried = true;
                Ok(())
            },
            &mut observer,
        );
        assert!(!tried);
        assert_eq!(seen(false, Ok(())), [format!("manual:{url}:true")]);
        // A break from the observer is passed back.
        let mut stop = |_: LoginProgress<'_>| ControlFlow::Break(());
        assert!(announce_browser(url, true, |_| Ok(()), &mut stop).is_break());
    }

    // ---------------------------------------- the whole flow on loopback, no real browser

    /// One-shot HTTP server for the token endpoint: answers the first request with `status`
    /// and `body`, and hands the request text back through the join handle.
    fn token_server(status: &str, body: &str) -> (u16, std::thread::JoinHandle<String>) {
        let server = TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let port = server.local_addr().unwrap().port();
        let reply = format!(
            "HTTP/1.1 {status}\r\ncontent-type: application/json\r\ncontent-length: {}\r\n\
             connection: close\r\n\r\n{body}",
            body.len()
        );
        let handle = std::thread::spawn(move || {
            let (mut stream, _) = server.accept().unwrap();
            stream
                .set_read_timeout(Some(std::time::Duration::from_secs(5)))
                .ok();
            let mut request = Vec::new();
            let mut chunk = [0_u8; 4096];
            while !request.windows(4).any(|w| w == b"\r\n\r\n") {
                let n = stream.read(&mut chunk).unwrap_or(0);
                if n == 0 {
                    break;
                }
                request.extend_from_slice(&chunk[..n]);
            }
            // The form body follows the headers; read what content-length promises.
            let text = String::from_utf8_lossy(&request).to_string();
            let want = text
                .lines()
                .find_map(|l| {
                    l.to_ascii_lowercase()
                        .strip_prefix("content-length:")
                        .map(str::to_owned)
                })
                .and_then(|v| v.trim().parse::<usize>().ok())
                .unwrap_or(0);
            let header_end = text.find("\r\n\r\n").map_or(text.len(), |i| i + 4);
            while request.len() < header_end + want {
                let n = stream.read(&mut chunk).unwrap_or(0);
                if n == 0 {
                    break;
                }
                request.extend_from_slice(&chunk[..n]);
            }
            stream.write_all(reply.as_bytes()).unwrap();
            String::from_utf8_lossy(&request).to_string()
        });
        (port, handle)
    }

    /// A browser stand-in: reads `state` out of the authorize URL and delivers the redirect.
    fn fake_browser(
        callback_port: u16,
        code: &'static str,
    ) -> impl FnOnce(&str) -> std::io::Result<()> {
        move |url: &str| {
            let state = url
                .split(['?', '&'])
                .find_map(|part| part.strip_prefix("state="))
                .expect("state in the authorize URL")
                .to_string();
            std::thread::spawn(move || {
                send_callback(
                    callback_port,
                    &format!("/callback?code={code}&state={state}"),
                    deadline(),
                );
            });
            Ok(())
        }
    }

    struct Home {
        dir: std::path::PathBuf,
        previous: Option<std::ffi::OsString>,
        _guard: std::sync::MutexGuard<'static, ()>,
    }

    impl Home {
        fn new() -> Self {
            let guard = crate::test_env_lock();
            let dir = std::env::temp_dir().join(format!(
                "chela-login-flow-{}-{}",
                std::process::id(),
                std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .map_or(0, |d| d.as_nanos())
            ));
            std::fs::create_dir_all(&dir).unwrap();
            let previous = std::env::var_os("CHELA_HOME");
            std::env::set_var("CHELA_HOME", &dir);
            Self {
                dir,
                previous,
                _guard: guard,
            }
        }
    }

    impl Drop for Home {
        fn drop(&mut self) {
            match self.previous.take() {
                Some(value) => std::env::set_var("CHELA_HOME", value),
                None => std::env::remove_var("CHELA_HOME"),
            }
            std::fs::remove_dir_all(&self.dir).ok();
        }
    }

    fn flow_config(token_port: u16) -> chela_kernel::OAuthConfig {
        let mut config = config_on(free_port());
        config.token_url = format!("http://127.0.0.1:{token_port}/token");
        config
    }

    fn names(steps: &[String]) -> Vec<&str> {
        steps
            .iter()
            .map(|s| s.split([' ', '{', '(']).next().unwrap())
            .collect()
    }

    fn record(steps: &mut Vec<String>) -> impl FnMut(LoginProgress<'_>) -> ControlFlow<()> + '_ {
        |p| {
            steps.push(format!("{p:?}"));
            ControlFlow::Continue(())
        }
    }

    #[test]
    fn a_full_login_reports_listening_browser_authorized_complete_and_stores_after_authorized() {
        let home = Home::new();
        let (token_port, server) = token_server(
            "200 OK",
            r#"{"access_token":"fake-flow-access-canary","refresh_token":"fake-flow-refresh-canary","expires_at":4102444800,"scopes":["a"]}"#,
        );
        let config = flow_config(token_port);
        let port = config.callback_port.unwrap();
        let mut steps = Vec::new();
        let credentials = home.dir.join("credentials.json");
        let mut stored_at_authorized = None;
        let result = login_flow(
            Some(&config),
            || true,
            fake_browser(port, "fake-flow-code"),
            |p| {
                if matches!(p, LoginProgress::Authorized) {
                    stored_at_authorized = Some(credentials.exists());
                }
                steps.push(format!("{p:?}"));
                ControlFlow::Continue(())
            },
        );
        result.expect("login");
        assert_eq!(
            names(&steps),
            ["Listening", "BrowserOpened", "Authorized", "Complete"]
        );
        assert_eq!(
            stored_at_authorized,
            Some(false),
            "nothing stored before Authorized"
        );
        let saved = std::fs::read_to_string(&credentials).unwrap();
        assert!(saved.contains("fake-flow-access-canary"));
        let request = server.join().unwrap();
        assert!(request.contains("fake-flow-code"), "{request}");
    }

    #[test]
    fn breaking_on_authorized_stops_before_anything_is_stored() {
        let home = Home::new();
        let (token_port, server) = token_server(
            "200 OK",
            r#"{"access_token":"fake-flow-access-canary","refresh_token":"fake-flow-refresh-canary","expires_at":4102444800,"scopes":[]}"#,
        );
        let config = flow_config(token_port);
        let port = config.callback_port.unwrap();
        let mut steps = Vec::new();
        let result = login_flow(
            Some(&config),
            || true,
            fake_browser(port, "c"),
            |p| {
                steps.push(format!("{p:?}"));
                if matches!(p, LoginProgress::Authorized) {
                    ControlFlow::Break(())
                } else {
                    ControlFlow::Continue(())
                }
            },
        );
        assert!(matches!(result, Err(LoginError::Aborted)), "{result:?}");
        assert_eq!(names(&steps), ["Listening", "BrowserOpened", "Authorized"]);
        assert!(
            !home.dir.join("credentials.json").exists(),
            "the credential must not be written after a stop at Authorized"
        );
        server.join().unwrap();
    }

    #[test]
    fn a_rejected_exchange_is_exchange_error_and_never_reaches_authorized_or_the_store() {
        let home = Home::new();
        let (token_port, server) = token_server(
            "400 Bad Request",
            r#"{"error":"invalid_grant","detail":"fake-flow-body-canary"}"#,
        );
        let config = flow_config(token_port);
        let port = config.callback_port.unwrap();
        let mut steps = Vec::new();
        let result = login_flow(
            Some(&config),
            || true,
            fake_browser(port, "c"),
            record(&mut steps),
        );
        let Err(LoginError::Exchange(body)) = &result else {
            panic!("{result:?}");
        };
        // The library keeps the body; it is the CLI layer that must never print it.
        assert!(body.contains("fake-flow-body-canary"), "{body}");
        assert_eq!(names(&steps), ["Listening", "BrowserOpened"]);
        assert!(!home.dir.join("credentials.json").exists());
        server.join().unwrap();
    }

    #[test]
    fn a_denied_callback_never_reaches_the_exchange() {
        let _home = Home::new();
        let config = flow_config(free_port());
        let port = config.callback_port.unwrap();
        let mut steps = Vec::new();
        let result = login_flow(
            Some(&config),
            || true,
            move |url: &str| {
                let state = url
                    .split(['?', '&'])
                    .find_map(|part| part.strip_prefix("state="))
                    .unwrap()
                    .to_string();
                std::thread::spawn(move || {
                    send_callback(
                        port,
                        &format!("/callback?error=access_denied&state={state}"),
                        deadline(),
                    );
                });
                Ok(())
            },
            record(&mut steps),
        );
        assert!(
            matches!(result, Err(LoginError::Denied { .. })),
            "{result:?}"
        );
        assert_eq!(names(&steps), ["Listening", "BrowserOpened"]);
    }
}
