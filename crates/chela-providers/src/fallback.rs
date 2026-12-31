//! chela#313/#627 — model candidates for manual `/model` switching.
//!
//! `FallbackApiClient` wraps pre-built [`ApiClient`]s behind the same trait.
//! Candidates live in **provider groups** ([`ProviderGroup`]) of models
//! ([`ModelEntry`]). chela#627: there is NO automatic failover — only the
//! active model is ever called, and only `/model` (`set_active`) moves it.
//!
//! Retries stay on the active model, per `stream()` call (F4): model-level
//! errors (429, overloaded) get 3 attempts with 200/400 ms backoff (F15,
//! injectable [`Sleeper`]); provider-down and non-retryable errors surface at
//! once, flags intact (the kernel retries transient ones); auth failures get
//! [`AUTH_BACKOFF_SECS`] waits with a credential reload before each retry.
//! chela#882 PR-A/PR-B: a `RuntimeError::rate_limited()` 429/1302 is the one
//! exception to the "429 is model-level" rule above. `try_active` checks
//! [`RuntimeError::is_rate_limited`] BEFORE the generic retryable-error gate
//! below (which still routes it to `Class::Provider` in `classify()` — dead
//! for this path, but correct if ever reached another way) and runs its own
//! bounded, `retry_after`-aware retry loop against the SAME model, up to
//! `rate_limit_max_retries` times — the Invariant: exactly one layer retries
//! a rate-limited response, never switching model. A per-provider-key
//! in-process concurrency cap ([`ConcurrencyRegistry`]) bounds how many
//! requests sharing one [`ApiClient::concurrency_key`] are in flight at once.
//! agent-devops#1476 F3: every sleep above (model-level, rate-limit, auth) is gated by one
//! per-`stream()` wait budget ([`DEFAULT_PROVIDER_CALL_BUDGET_SECS`]); a wait that does not
//! fit fails at once with the non-transient `provider_budget_exhausted`.
//!
//! ## Error strings
//!
//! Classification matches the strings chela's own providers render —
//! `{provider} returned 502 …` (`ApiError::Api`, where `{provider}` is
//! `"anthropic"`, `"zai"`, `"codex"`, `"grok"`, `"openai"`, `"deepseek"`, `"opencode"`, or `"api"` for unlabeled
//! errors — chela#486), `http error: error sending request …` (reqwest
//! transport, the 2026-08-16 ZAI incident) — plus explicit `status:`/`http`
//! contexts. Bare numbers never match (R4: a body containing "502" is not a
//! status). `STATUS_CONTEXTS` lists one `"<label> returned "` context per known
//! provider label (a label-agnostic `" returned "` matched body text — chela#486).

use std::collections::HashMap;
use std::io::Write;
use std::sync::{Arc, Condvar, Mutex};
use std::time::Duration;

use chela_kernel::conversation::AgentLiveEvent;
use chela_kernel::{
    ApiClient, ApiRequest, FailedCall, LiveSink, NoLiveSink, PingContext, RuntimeError,
    StreamOutcome, TaskBudgetReset, TaskState,
};

/// Forwards live events and tracks whether the attempt needs a discard before retry.
struct Tracking<'a> {
    inner: &'a mut dyn LiveSink,
    handed_out: &'a mut bool,
}

impl LiveSink for Tracking<'_> {
    fn agent_live(&self) -> bool {
        self.inner.agent_live()
    }
    fn agent_event(&mut self, event: AgentLiveEvent<'_>) {
        // Even a silent intent leaves replay marks for this attempt only.
        *self.handed_out = true;
        self.inner.agent_event(event);
    }
    fn delta(&mut self, text: &str) {
        *self.handed_out = true;
        self.inner.delta(text);
    }
    fn discard(&mut self) {
        // The client retracted its own attempt: the call has nothing handed out any more, so a
        // retry that follows must not send a second discard.
        *self.handed_out = false;
        self.inner.discard();
    }
    fn boundary(&mut self) {
        self.inner.boundary();
    }
    fn warn(&mut self, message: &str) {
        self.inner.warn(message);
    }
}

use crate::provider::ProviderKind;

/// chela#1378 fix r1 (F4): the registered-secret display redactor, injected as a plain
/// closure so this crate gains no `chela-context` dependency. Aliased to keep the
/// `Option<...>` field and helper signatures within clippy's type-complexity bound.
pub type DisplayRedactor = Arc<dyn Fn(&str) -> String + Send + Sync>;

/// chela#1014: provider/credential error text is off-process — fold it onto one
/// control- and bidi-free line before it reaches stderr.
fn push_note(notes: &Option<Arc<Mutex<Vec<String>>>>, line: String) {
    if let Some(notes) = notes {
        notes.lock().expect("notes").push(line.clone());
    }
    let _ = writeln!(stderr(), "{line}");
}

/// chela#512: stderr is a final write; Square/Docker shapes are masked there.
fn stderr() -> chela_transport::scrub::FinalMaskWriter<std::io::Stderr> {
    chela_transport::scrub::FinalMaskWriter::new(std::io::stderr())
}

/// chela#1378 fix r1 (F4): apply the optional registered-secret display redactor to a
/// retry diagnostic before it reaches stderr (and the test capture).
fn apply_redact(redact: &Option<DisplayRedactor>, line: String) -> String {
    match redact {
        Some(redact) => redact(&line),
        None => line,
    }
}

fn one_line(text: &impl std::fmt::Display) -> String {
    let line = chela_transport::scrub::scrub_one_line(&text.to_string());
    // Review item 2: an all-control text must not print as an empty `()` diagnostic.
    match line.trim() {
        "" => "<unprintable error text>".to_string(),
        _ => line,
    }
}

/// One provider error as one masked line, without terminal sequences. Taking a sequence out can
/// join or cut a secret. So when the text with the sequences left in hides something, the result
/// must be that text with characters left out and no fewer masks, else no text is shown.
fn error_detail(redact: &Option<DisplayRedactor>, error: &impl std::fmt::Display) -> String {
    let raw = error.to_string();
    let plain = apply_redact(redact, one_line(&raw));
    let once = apply_redact(redact, raw);
    let bare = chela_context::redactor::strip_terminal_sequences(&once);
    let shown = apply_redact(redact, one_line(&bare));
    let mut rest = plain.chars();
    let mut visible = shown.chars().filter(|c| !c.is_whitespace());
    let masks = |text: &str| text.matches("[REDACTED").count();
    if masks(&shown) < masks(&plain) || masks(&plain) > 0 && !visible.all(|c| rest.any(|p| p == c))
    {
        return "error text hidden: a secret in it cannot be masked safely".to_string();
    }
    shown
}

/// A final error with its display cleaned; classification keeps the original text.
fn clean_error(redact: &Option<DisplayRedactor>, error: RuntimeError) -> RuntimeError {
    let text = error.classification_text();
    let shown = error_detail(redact, &text);
    if shown == text {
        error
    } else {
        error.with_shown_detail(shown)
    }
}

/// Replace the last error's shown text while keeping the classified original.
fn shown_last_error(err: RuntimeError, old: &str, clean: &str) -> RuntimeError {
    let text = err.classification_text();
    let base = text.strip_suffix(old).unwrap_or(text);
    let shown = format!("{base}{clean}");
    if shown == text {
        err
    } else {
        err.with_shown_detail(shown)
    }
}

/// Total attempts per model per `stream()` call: 3 attempts = 2 sleeps.
const DEFAULT_MAX_ATTEMPTS: usize = 3;
/// First backoff between attempts of one model; doubles per attempt.
const BASE_BACKOFF_MILLIS: u64 = 200;
/// chela#627: auth retries on the SAME model; credentials reloaded before each.
pub const AUTH_BACKOFF_SECS: [u64; 3] = [30, 60, 120];

/// chela#882 Design item 5 — defaults for the rate-limit retry policy. PR-B
/// hardcodes these; PR-C promotes them to config keys of the same name via
/// [`FallbackApiClient::with_rate_limit_config`].
pub const DEFAULT_RATE_LIMIT_MAX_RETRIES: u32 = 6;
pub const DEFAULT_RATE_LIMIT_BACKOFF_MIN_SECS: u64 = 15;
pub const DEFAULT_RATE_LIMIT_BACKOFF_MAX_SECS: u64 = 60;
pub const DEFAULT_RETRY_AFTER_MAX_SECS: u64 = 120;
/// agent-devops#1476 F3 / chela#1239: budget of ONE `stream()` from the first attempt. It
/// covers backoff, `Retry-After`, permit waits, reloads, and failed attempts. Headers must
/// arrive by the deadline, so a hung connect cannot extend the call. A stream that returns
/// headers is never cut, and its time is not counted.
pub const DEFAULT_PROVIDER_CALL_BUDGET_SECS: u64 = 100;
/// chela#882 Design item 4 — default in-process cap on requests in flight at
/// once per [`ApiClient::concurrency_key`]. PR-C promotes this to the
/// `provider_concurrency` config key via
/// [`FallbackApiClient::with_provider_concurrency`]. A HOST-WIDE cap (across
/// processes) is explicitly out of scope — see the plan's follow-up issue.
pub const DEFAULT_PROVIDER_CONCURRENCY: u32 = 3;
/// chela#907: floor for every rate-limit wait, Retry-After included. A
/// `Retry-After: 0` or a past HTTP-date parses to `Duration::ZERO`
/// ([`chela_providers::error::parse_retry_after`]), which would otherwise
/// retry in a tight loop. 1s, not `rate_limit_backoff_min_secs` — AC2 of
/// chela#882 requires `Retry-After: 7` to still wait about 7s, and a 15s
/// floor would break that. The backoff path never needs this: its computed
/// delay is already >= `rate_limit_backoff_min_secs` >= 1s.
const RATE_LIMIT_MIN_WAIT: Duration = Duration::from_secs(1);
/// The last-error text of a permit wait that ran out (chela#1262).
const PERMIT_HELD: &str = "concurrency permit was still held at the attempt deadline";

/// One key's counting-semaphore state: how many permits are currently held,
/// and the condvar waiters block on until one frees up.
type ConcurrencySlot = Arc<(Mutex<u32>, Condvar)>;

/// chela#882 Design item 4: in-process, per-provider-key concurrency cap.
/// NOT a host-wide limiter — it bounds how many requests sharing one
/// [`ApiClient::concurrency_key`] are in flight at once WITHIN this process.
/// Shared across [`FallbackApiClient`] instances via
/// [`FallbackApiClient::with_concurrency_registry`] so the cap holds even if
/// more than one wrapper is ever built against the same credential in one
/// process; each `FallbackApiClient::new()` otherwise gets its own, unshared
/// registry, which is equivalent in today's one-wrapper-per-process
/// architecture (chela#882 Step 0 trace: a subagent is a separate process).
#[derive(Default)]
pub struct ConcurrencyRegistry {
    slots: Mutex<HashMap<String, ConcurrencySlot>>,
}

impl ConcurrencyRegistry {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Block until fewer than `max` permits for `key` are held, then hold
    /// one until the returned guard drops. `max == 0` is treated as 1 — a
    /// cap of zero would deadlock every caller forever, which a concurrency
    /// LIMIT should never do.
    ///
    /// `deadline` bounds the wait. `None` waits without a bound, as before.
    /// [`std::sync::Condvar::wait_timeout`] takes a real [`std::time::Duration`],
    /// so the caller converts the injected clock's remaining budget into that
    /// instant. A timeout holds no permit.
    fn acquire(
        &self,
        key: &str,
        max: u32,
        deadline: Option<std::time::Instant>,
    ) -> Result<ConcurrencyPermit, PermitWaitExpired> {
        let max = max.max(1);
        let pair = {
            let mut slots = self.slots.lock().expect("concurrency registry lock");
            Arc::clone(
                slots
                    .entry(key.to_string())
                    .or_insert_with(|| Arc::new((Mutex::new(0u32), Condvar::new()))),
            )
        };
        {
            let (lock, cvar) = &*pair;
            let mut count = lock.lock().expect("concurrency slot lock");
            while *count >= max {
                match deadline {
                    None => count = cvar.wait(count).expect("concurrency slot wait"),
                    Some(deadline) => {
                        let left = deadline.saturating_duration_since(std::time::Instant::now());
                        if left.is_zero() {
                            return Err(PermitWaitExpired);
                        }
                        let (guard, status) = cvar
                            .wait_timeout(count, left)
                            .expect("concurrency slot wait");
                        count = guard;
                        // A spurious wakeup, or a timeout that raced a release, loops.
                        // The next pass recomputes what is left of `deadline`.
                        if status.timed_out() && *count >= max {
                            return Err(PermitWaitExpired);
                        }
                    }
                }
            }
            *count += 1;
        }
        Ok(ConcurrencyPermit { pair })
    }

    /// Permits currently held for `key` (0 if never acquired). Lets a test
    /// (B10) probe that a permit was released before a later wait begins.
    #[must_use]
    pub fn in_flight(&self, key: &str) -> u32 {
        let slots = self.slots.lock().expect("concurrency registry lock");
        slots
            .get(key)
            .map_or(0, |pair| *pair.0.lock().expect("concurrency slot lock"))
    }
}

/// The permit wait reached its deadline with the permit still held.
#[derive(Debug)]
struct PermitWaitExpired;

/// RAII permit: dropping it frees the slot and wakes one waiter. Acquired
/// immediately before a client's `stream()` call and dropped immediately
/// after it returns — released before any backoff sleep (B10), so a waiting
/// caller is never blocked behind a sleeping one.
struct ConcurrencyPermit {
    pair: ConcurrencySlot,
}

impl Drop for ConcurrencyPermit {
    fn drop(&mut self) {
        let (lock, cvar) = &*self.pair;
        let mut count = lock.lock().expect("concurrency slot lock");
        *count = count.saturating_sub(1);
        drop(count);
        cvar.notify_one();
    }
}

/// chela#639 review: parse a `CHELA_AUTH_BACKOFF_SECS` override — 1 to 5
/// comma-separated whole seconds, each ≤ 600 (empty or blank segments are
/// rejected, so a stray empty variable can never silently disable retries).
/// Lets binary-level tests drive the auth path without real 210 s waits.
pub fn parse_auth_backoff(raw: &str) -> Result<Vec<u64>, String> {
    let secs = raw
        .split(',')
        .map(|s| s.trim().parse::<u64>().ok().filter(|n| *n <= 600))
        .collect::<Option<Vec<u64>>>()
        .ok_or_else(|| format!("expected comma-separated seconds 0-600, got {raw:?}"))?;
    if secs.len() > 5 {
        return Err(format!("at most 5 waits, got {}", secs.len()));
    }
    Ok(secs)
}

/// Injectable sleep so tests observe backoff without waiting (F15).
pub trait Sleeper: Send {
    fn sleep(&self, millis: u64);
}

/// The production [`Sleeper`] — really sleeps the calling thread.
pub struct RealSleeper;

impl Sleeper for RealSleeper {
    fn sleep(&self, millis: u64) {
        // chela#651 P1a-int: a session interrupt cuts an auth backoff short.
        chela_kernel::interrupt::sleep_unless_cancelled(
            chela_kernel::interrupt::session_token(),
            std::time::Duration::from_millis(millis),
        );
    }
}

/// agent-devops#1476 F3: injectable wall clock, next to [`Sleeper`], so the time of a failed
/// attempt (which counts toward the call's wait budget) can be driven by a test without waiting.
pub trait Clock: Send {
    fn now(&self) -> std::time::Instant;
}

/// The production [`Clock`].
pub struct RealClock;

impl Clock for RealClock {
    fn now(&self) -> std::time::Instant {
        std::time::Instant::now()
    }
}

/// chela#882 Design item 3: injectable jitter source for rate-limit backoff
/// spacing (`delay = base * factor()`, factor in `[0.8, 1.2]`). Tests inject a
/// fixed value; production spreads concurrent retries using the system clock.
pub trait Jitter: Send {
    /// A factor in `[0.8, 1.2]`.
    fn factor(&self) -> f64;
}

/// The production [`Jitter`] — no new dependency: seeds a one-shot xorshift32
/// from the system clock's subsecond nanoseconds. Good enough to spread
/// retries apart; never used for anything security-sensitive.
pub struct SystemJitter;

impl Jitter for SystemJitter {
    fn factor(&self) -> f64 {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.subsec_nanos())
            .unwrap_or(1);
        let mut x = nanos.wrapping_add(0x9E37_79B9);
        if x == 0 {
            x = 0x9E37_79B9;
        }
        x ^= x << 13;
        x ^= x >> 17;
        x ^= x << 5;
        0.8 + (f64::from(x) / f64::from(u32::MAX)) * 0.4
    }
}

/// chela#882 Design item 3: `delay = min(max, min * 2^(attempt-1)) * jitter`,
/// clamped to `[min, max]`. `attempt` is 1-based (the first retry is `1`).
fn rate_limit_backoff_delay(attempt: u32, min_secs: u64, max_secs: u64, jitter: f64) -> Duration {
    let min_secs = min_secs.max(1);
    let max_secs = max_secs.max(min_secs);
    let shift = attempt.saturating_sub(1).min(63);
    let scaled = min_secs.saturating_mul(1u64 << shift);
    let base = scaled.min(max_secs);
    let delayed = (base as f64 * jitter).round() as u64;
    Duration::from_secs(delayed.clamp(min_secs, max_secs))
}

/// One provider: a name plus the models reachable through its endpoint/auth.
struct ProviderGroup {
    _provider_name: String,
    models: Vec<ModelEntry>,
}

/// One candidate: a pre-built client bound to a model name (for callbacks).
struct ModelEntry {
    client: Box<dyn ApiClient>,
    model_name: String,
}

/// Candidate set behind [`ApiClient`] (F1): provider groups × model lists.
/// Built via [`Self::new`] + [`Self::add_model`] / [`Self::add_provider`] so
/// the CLI can merge the primary into its group before appending others.
pub struct FallbackApiClient {
    groups: Vec<ProviderGroup>,
    /// The active model — moved ONLY by `set_active` (`/model`, chela#627).
    active_group: usize,
    active_model: usize,
    max_attempts: usize,
    auth_backoff_secs: Vec<u64>,
    sleeper: Box<dyn Sleeper>,
    /// Stored in the wrapper and applied to the active client inside
    /// `try_model`, so a `/model` switch still receives the turn's ping
    /// routing (F12).
    current_ping: Option<PingContext>,
    /// Same pattern for task state: without it an agent/ primary's bridge
    /// task tools "work" but every mutation dies in the wrapper (chela#285
    /// review H1).
    current_task_state: Option<TaskState>,
    /// chela#553: the runtime's announced per-turn system sections, pushed to the active client
    /// before each stream so an `agent/` primary behind the wrapper keeps them out of its spawn prompt.
    current_turn_sections: Vec<String>,
    /// chela#627 review F1: same pattern for delegation, so a bridge-mode
    /// `ping_reply` still credits the callback AC (chela#346).
    current_delegation: Option<chela_context::DelegationInfo>,
    paid_budget: Option<Arc<chela_context::paid_budget::TaskGuard>>,
    /// chela#397: mirrors the kernel's budget snapshot so BudgetPolicy fires
    /// in bridge mode even when wrapped by FallbackApiClient.
    current_budget_spent: u64,
    /// chela#882: bounded same-model retry policy for rate-limited errors —
    /// owned ONLY here (Invariant: exactly one retry layer touches a
    /// rate-limited error).
    rate_limit_max_retries: u32,
    rate_limit_backoff_min_secs: u64,
    rate_limit_backoff_max_secs: u64,
    retry_after_max_secs: u64,
    jitter: Box<dyn Jitter>,
    /// chela#882 Design item 4: in-process per-provider-key concurrency cap.
    concurrency: Arc<ConcurrencyRegistry>,
    provider_concurrency: u32,
    provider_call_budget_secs: u64,
    clock: Box<dyn Clock>,
    /// Test capture of the stderr notes this call prints. `None` in production.
    notes: Option<Arc<Mutex<Vec<String>>>>,
    /// chela#1378 fix r1 (F4): the registered-secret display redactor, injected by the
    /// caller as a plain closure (no new crate dependency). Applied to the retry
    /// diagnostics that echo a provider error body before they reach stderr.
    redact: Option<DisplayRedactor>,
}

impl FallbackApiClient {
    /// chela#149 A2 (D1): the task budget reset is immediate and cannot fail. Children not
    /// yet started or still running keep their carves reserved against the next task until
    /// each is confirmed reaped. A reserve that leaked (its child was not confirmed reaped) is
    /// never freed; it is reported once, at the first reset after it leaked (the guard's leak
    /// total is lifetime and monotonic). One stderr line says how much of each stays held, and
    /// the returned [`TaskBudgetReset::KeptLiveReserve`] (or `KeptLeakedReserve` when a reserve
    /// newly leaked) lets the runtime tell the observer (chela#47.1).
    fn reset_task_budget_now(&self) -> TaskBudgetReset {
        let Some(guard) = &self.paid_budget else {
            return TaskBudgetReset::NoBudget;
        };
        let outcome = guard.reset();
        let live = outcome.held_by_live_children;
        let newly_leaked = outcome.newly_leaked;
        if live == 0 && newly_leaked == 0 {
            return TaskBudgetReset::Applied;
        }
        let usd = chela_context::paid_budget::micros_to_usd;
        let mut parts = Vec::new();
        if live > 0 {
            parts.push(format!(
                "{} USD stays reserved by subagents still starting or running, freed only when \
                 each is confirmed reaped",
                usd(live)
            ));
        }
        if newly_leaked > 0 {
            parts.push(format!(
                "{} USD leaked (a subagent was not confirmed reaped) and stays held until the \
                 process exits",
                usd(newly_leaked)
            ));
        }
        push_note(
            &self.notes,
            format!("[chela] WARNING: task budget reset: {}", parts.join("; ")),
        );
        if newly_leaked > 0 {
            TaskBudgetReset::KeptLeakedReserve
        } else {
            TaskBudgetReset::KeptLiveReserve
        }
    }

    pub fn with_paid_budget(
        mut self,
        guard: Option<Arc<chela_context::paid_budget::TaskGuard>>,
    ) -> Self {
        self.paid_budget = guard;
        self
    }

    /// The paid-API task guard wired by [`Self::with_paid_budget`] (chela#43 P3-a2b-2), for
    /// the wiring parity check that the subagent ceiling carves from the same `Arc`.
    #[must_use]
    pub fn paid_budget_guard(&self) -> Option<&Arc<chela_context::paid_budget::TaskGuard>> {
        self.paid_budget.as_ref()
    }

    /// Start with the primary model as a single-model group.
    pub fn new(provider_name: String, client: Box<dyn ApiClient>, model_name: String) -> Self {
        Self {
            groups: vec![ProviderGroup {
                _provider_name: provider_name,
                models: vec![ModelEntry { client, model_name }],
            }],
            active_group: 0,
            active_model: 0,
            max_attempts: DEFAULT_MAX_ATTEMPTS,
            auth_backoff_secs: AUTH_BACKOFF_SECS.to_vec(),
            sleeper: Box::new(RealSleeper),
            current_ping: None,
            current_task_state: None,
            current_turn_sections: Vec::new(),
            current_delegation: None,
            current_budget_spent: 0,
            paid_budget: None,
            rate_limit_max_retries: DEFAULT_RATE_LIMIT_MAX_RETRIES,
            rate_limit_backoff_min_secs: DEFAULT_RATE_LIMIT_BACKOFF_MIN_SECS,
            rate_limit_backoff_max_secs: DEFAULT_RATE_LIMIT_BACKOFF_MAX_SECS,
            retry_after_max_secs: DEFAULT_RETRY_AFTER_MAX_SECS,
            jitter: Box::new(SystemJitter),
            concurrency: Arc::new(ConcurrencyRegistry::new()),
            provider_concurrency: DEFAULT_PROVIDER_CONCURRENCY,
            provider_call_budget_secs: DEFAULT_PROVIDER_CALL_BUDGET_SECS,
            clock: Box::new(RealClock),
            notes: None,
            redact: None,
        }
    }

    /// Append a model to the LAST provider group (same provider, next model).
    pub fn add_model(mut self, client: Box<dyn ApiClient>, model_name: String) -> Self {
        self.groups
            .last_mut()
            .expect("constructor guarantees one group")
            .models
            .push(ModelEntry { client, model_name });
        self
    }

    /// Append a NEW provider group (different endpoint/auth).
    pub fn add_provider(mut self, name: String, client: Box<dyn ApiClient>, model: String) -> Self {
        self.groups.push(ProviderGroup {
            _provider_name: name,
            models: vec![ModelEntry {
                client,
                model_name: model,
            }],
        });
        self
    }

    /// Replace the sleeper (tests inject a recorder).
    #[must_use]
    pub fn with_sleeper(mut self, sleeper: Box<dyn Sleeper>) -> Self {
        self.sleeper = sleeper;
        self
    }

    /// Replace the clock that times each attempt (tests inject a fake).
    #[must_use]
    pub fn with_clock(mut self, clock: Box<dyn Clock>) -> Self {
        self.clock = clock;
        self
    }

    /// chela#1378 fix r1 (F4): install the registered-secret display redactor for the
    /// retry diagnostics. A plain closure, so this crate gains no new dependency.
    #[must_use]
    pub fn with_display_redactor(mut self, redact: DisplayRedactor) -> Self {
        self.redact = Some(redact);
        self
    }

    /// Replace the auth backoff schedule (default [`AUTH_BACKOFF_SECS`]).
    #[must_use]
    pub fn with_auth_backoff(mut self, secs: Vec<u64>) -> Self {
        self.auth_backoff_secs = secs;
        self
    }

    /// Apply a `CHELA_AUTH_BACKOFF_SECS` value (`None` = unset). Binary-level
    /// tests use `0,0,0`. An invalid value is reported and ignored — the
    /// default schedule stays, never a silent zero.
    #[must_use]
    pub fn with_auth_backoff_override(self, raw: Option<String>) -> Self {
        let Some(raw) = raw else { return self };
        match parse_auth_backoff(&raw) {
            Ok(secs) => {
                let _ = writeln!(
                    stderr(),
                    "[chela] NOTE: CHELA_AUTH_BACKOFF_SECS override active: {secs:?}s"
                );
                self.with_auth_backoff(secs)
            }
            Err(error) => {
                let _ = writeln!(
                    stderr(),
                    "[chela] WARNING: ignoring CHELA_AUTH_BACKOFF_SECS: {}",
                    one_line(&error)
                );
                self
            }
        }
    }

    /// chela#544: reload every file-based subscription candidate once at startup, so an
    /// expired token is refreshed (or warned about) at launch, not on the first
    /// mid-session hop. Never fatal — warnings only.
    ///
    /// Codex and Grok are warmed, each on its own profile. Env-resolved and OAuth
    /// clients were resolved at build time, and an Anthropic reload is env-only:
    /// under `--auth subscription` it would swap the stored OAuth token for an env
    /// key (or warn on every launch). Does not call the aggregate `reload_credentials`.
    pub fn warm_up_credentials(&mut self) {
        self.warm_file_auth(ProviderKind::ChatGptCodex, "ChatGPT/Codex");
        self.warm_file_auth(ProviderKind::Grok, "Grok");
    }

    /// Every candidate of `kind` resolves the same profile, so after the first
    /// failure the rest would repeat the same (possibly slow) refresh: skip them
    /// and say so once. A failure of one kind does not skip the other.
    fn warm_file_auth(&mut self, kind: ProviderKind, label: &str) {
        let mut skipped = 0_usize;
        let mut failed = false;
        for group in &mut self.groups {
            for model in &mut group.models {
                if ProviderKind::detect(&model.model_name) != kind {
                    continue;
                }
                if failed {
                    skipped += 1;
                    continue;
                }
                if let Err(error) = model.client.reload_credentials() {
                    failed = true;
                    let _ = writeln!(
                        stderr(),
                        "[chela] WARNING: fallback credential warmup failed for {}: {}",
                        model.model_name,
                        error_detail(&self.redact, &error)
                    );
                }
            }
        }
        if skipped > 0 {
            let _ = writeln!(
                stderr(),
                "[chela] WARNING: skipping credential warmup for {skipped} more {label} candidate(s) after the first failure"
            );
        }
    }

    /// Replace the jitter source (tests inject a fixed factor).
    #[must_use]
    pub fn with_jitter(mut self, jitter: Box<dyn Jitter>) -> Self {
        self.jitter = jitter;
        self
    }

    /// chela#882 Design item 5: override the rate-limit retry policy. PR-B
    /// uses this only from tests; PR-C wires it from the
    /// `rate_limit_max_retries`/`rate_limit_backoff_min_secs`/
    /// `rate_limit_backoff_max_secs`/`retry_after_max_secs` config keys.
    #[must_use]
    pub fn with_rate_limit_config(
        mut self,
        max_retries: u32,
        backoff_min_secs: u64,
        backoff_max_secs: u64,
        retry_after_max_secs: u64,
    ) -> Self {
        self.rate_limit_max_retries = max_retries;
        self.rate_limit_backoff_min_secs = backoff_min_secs;
        self.rate_limit_backoff_max_secs = backoff_max_secs;
        self.retry_after_max_secs = retry_after_max_secs;
        self
    }

    /// agent-devops#1476 F3: override the per-call wait budget (config
    /// `provider_call_budget_secs`, 1..=100).
    #[must_use]
    pub fn with_provider_call_budget(mut self, secs: u64) -> Self {
        self.provider_call_budget_secs = secs;
        self
    }

    /// chela#882 Design item 4: override the in-process per-provider-key
    /// concurrency cap (default [`DEFAULT_PROVIDER_CONCURRENCY`]). PR-B uses
    /// this only from tests; PR-C wires it from the `provider_concurrency`
    /// config key.
    #[must_use]
    pub fn with_provider_concurrency(mut self, max: u32) -> Self {
        self.provider_concurrency = max;
        self
    }

    /// chela#882 PR-C C5: the currently configured cap, so a caller in
    /// another crate (`chela-tools`'s `build_fallback_client`) can assert
    /// that `provider_concurrency` from config actually reached the built
    /// client, without needing to drive real concurrent `stream()` calls —
    /// `Box<dyn ApiClient>` is not `Send`, so a `FallbackApiClient` can
    /// never cross a thread boundary to begin with.
    #[must_use]
    pub fn provider_concurrency(&self) -> u32 {
        self.provider_concurrency
    }

    /// chela#882 Design item 4: share a [`ConcurrencyRegistry`] across
    /// multiple `FallbackApiClient` instances, so a key's cap holds across
    /// them rather than per-instance. Tests use this to prove the cap is
    /// enforced across instances, not just within one.
    #[must_use]
    pub fn with_concurrency_registry(mut self, registry: Arc<ConcurrencyRegistry>) -> Self {
        self.concurrency = registry;
        self
    }

    // ── chela#518: runtime model switching (`/model`) ──

    /// Locate a switchable candidate by name across all provider groups, as
    /// `(group_index, model_index)`. Case-insensitive so `/model Sonnet`
    /// finds the canonical `claude-sonnet-5` entry instead of duplicating it.
    #[must_use]
    pub fn find_model(&self, name: &str) -> Option<(usize, usize)> {
        self.groups.iter().enumerate().find_map(|(gi, group)| {
            group
                .models
                .iter()
                .position(|entry| entry.model_name.eq_ignore_ascii_case(name))
                .map(|mi| (gi, mi))
        })
    }

    /// Move the active position to a known candidate — the ONLY way it moves
    /// (chela#627). It persists across turns and `reset_conversation`.
    pub fn set_active(&mut self, group: usize, model: usize) -> Result<(), String> {
        let count = self.groups.get(group).map_or(0, |g| g.models.len());
        if count == 0 || model >= count {
            return Err(format!("no candidate {model} in provider group {group}"));
        }
        self.active_group = group;
        self.active_model = model;
        Ok(())
    }

    /// Append a model as a switchable candidate — the `&mut self` twin of
    /// [`Self::add_model`], which consumes `self` and only runs at startup.
    /// Routes by provider exactly like startup `plan_provider_groups`: a model
    /// joins the group of its own provider when one exists, and only a
    /// genuinely new provider opens a new group.
    pub fn add_model_runtime(&mut self, client: Box<dyn ApiClient>, model_name: String) {
        let provider = provider_name_for_model(&model_name);
        match self
            .groups
            .iter_mut()
            .find(|group| group._provider_name == provider)
        {
            Some(group) => group.models.push(ModelEntry { client, model_name }),
            None => self.groups.push(ProviderGroup {
                _provider_name: provider.to_string(),
                models: vec![ModelEntry { client, model_name }],
            }),
        }
    }

    /// Every candidate as `(provider, model, is_active)` for `/model` display.
    #[must_use]
    pub fn available_models(&self) -> Vec<(String, String, bool)> {
        let mut out = Vec::new();
        for (gi, group) in self.groups.iter().enumerate() {
            for (mi, entry) in group.models.iter().enumerate() {
                out.push((
                    group._provider_name.clone(),
                    entry.model_name.clone(),
                    gi == self.active_group && mi == self.active_model,
                ));
            }
        }
        out
    }

    /// The active model, with retries that never leave it (chela#627).
    /// Model-level errors (429): `max_attempts` tries, 200/400 ms backoff.
    /// Provider-down and non-retryable errors: returned at once with their
    /// flags intact — the kernel retries transient ones itself. Auth
    /// failures: one retry after each auth-backoff wait (default
    /// [`AUTH_BACKOFF_SECS`]), reloading credentials first (a rotated key or
    /// refreshed OAuth token is picked up); the final auth error keeps
    /// `is_auth_failure()` for exit code 3. chela#927: a `token_expired`
    /// rejection fails fast after a wait whose reload succeeded but left the
    /// credential fingerprint unchanged — retrying the same rejected token
    /// can never succeed. Every retry first rolls the client
    /// back (chela#639 review): a stateful agent/ client that streamed part
    /// of the failed attempt must not be reused dirty.
    fn try_active(
        &mut self,
        request: &ApiRequest,
        sink: &mut dyn LiveSink,
    ) -> Result<StreamOutcome, RuntimeError> {
        let outcome = self.try_active_inner(request, sink);
        let client = &mut self.groups[self.active_group].models[self.active_model].client;
        client.set_attempt_deadline(None);
        client.set_send_guard(None);
        outcome
    }

    fn try_active_inner(
        &mut self,
        request: &ApiRequest,
        sink: &mut dyn LiveSink,
    ) -> Result<StreamOutcome, RuntimeError> {
        let name = self.active_model_name();
        let notes = self.notes.clone();
        let redact = self.redact.clone();
        let (ping, state) = (self.current_ping.clone(), self.current_task_state.clone());
        let sections = self.current_turn_sections.clone();
        let (delegation, spent) = (self.current_delegation.clone(), self.current_budget_spent);
        let client = &mut self.groups[self.active_group].models[self.active_model].client;
        if let Some(ping) = ping {
            client.set_ping_context(ping);
        }
        client.set_task_state_context(state);
        client.set_turn_sections(sections);
        client.set_delegation_context(delegation);
        client.set_budget_spent(spent);
        let (mut attempt, mut auth_retry, mut rate_limit_retries) = (0, 0, 0u32);
        // agent-devops#1476 F3: what this call has spent waiting. `spent` grows by every sleep
        // and by the time of every attempt that failed; a successful stream returns first.
        let budget = Duration::from_secs(self.provider_call_budget_secs);
        let (mut spent, mut calls) = (Duration::ZERO, 0u32);
        // chela#1263 item 2: the last failed attempt, named if a permit wait then runs out.
        let mut last_error: Option<String> = None;
        let mut last_clean: Option<String> = None;
        // chela#1192 K1: whether an attempt of THIS call handed text to the sink. Local to the
        // call, so no other call can see or change it.
        let mut live_handed_out = false;
        // An attempt that handed text out is abandoned once its error is known to be retried:
        // tell the sink NOW, so the consumer drops that preview before the wait, not after it
        // (chela#1192, #1201 item 3).
        // Sleep `$wait` only if it fits in what is left of the budget; otherwise end the call
        // now with the visible, non-transient `provider_budget_exhausted` (never the kernel's retry).
        macro_rules! wait_within_budget {
            ($wait:expr, $error:expr) => {{
                let wait: Duration = $wait;
                if spent + wait > budget {
                    let old = one_line($error);
                    let clean = error_detail(&redact, $error);
                    let err = RuntimeError::provider_budget_exhausted(
                        provider_name_for_model(&name),
                        &name,
                        calls,
                        spent.as_secs(),
                        budget.as_secs(),
                        &old,
                    );
                    return Err(shown_last_error(err, &old, &clean));
                }
                self.sleeper.sleep(wait.as_millis() as u64);
                spent += wait;
            }};
        }
        macro_rules! retract_live {
            ($attempt:expr, $max:expr, $reason:expr, $wait:expr) => {
                if live_handed_out {
                    if spent + $wait <= budget {
                        sink.discard_retry($attempt, $max, $reason, $wait.as_secs_f64());
                    } else {
                        sink.discard();
                    }
                    live_handed_out = false;
                }
            };
        }
        loop {
            // chela#882 Design item 4: hold a permit only for the HTTP call
            // itself — acquired here, dropped right after `stream()`
            // returns, BEFORE any of this loop's backoff sleeps below (B10).
            // chela#1239: the permit wait counts in `spent` and ends when the budget
            // left now is gone. The condvar needs a real instant, so `remaining`
            // (measured on the injected clock) is converted here.
            let key = client.concurrency_key();
            let attempt_started = self.clock.now();
            let remaining = budget.saturating_sub(spent);
            client.set_attempt_deadline(Some(attempt_started + remaining));
            let permit_deadline = Some(std::time::Instant::now() + remaining);
            let permit = match key.as_deref() {
                Some(k) => {
                    match self
                        .concurrency
                        .acquire(k, self.provider_concurrency, permit_deadline)
                    {
                        Ok(permit) => Some(permit),
                        Err(PermitWaitExpired) => {
                            // Not an attempt: `stream_live` is not called. `calls` is how
                            // many attempts ran. The condvar waited `remaining` of wall
                            // time; a clock that did not move that far still consumed it.
                            let waited =
                                self.clock.now().saturating_duration_since(attempt_started);
                            spent += waited.max(remaining);
                            let old = match &last_error {
                                Some(last) => format!("{last}; then {PERMIT_HELD}"),
                                None => PERMIT_HELD.to_string(),
                            };
                            let clean = match &last_clean {
                                Some(clean) => format!("{clean}; then {PERMIT_HELD}"),
                                None => old.clone(),
                            };
                            let err = RuntimeError::provider_budget_exhausted(
                                provider_name_for_model(&name),
                                &name,
                                calls,
                                spent.as_secs(),
                                budget.as_secs(),
                                &old,
                            );
                            return Err(shown_last_error(err, &old, &clean));
                        }
                    }
                }
                None => None,
            };
            calls += 1;
            client.set_send_guard(
                self.paid_budget
                    .clone()
                    .map(|guard| guard as Arc<dyn chela_context::paid_budget::SendGuard>),
            );
            let result = client.stream_live(
                request.clone(),
                &mut Tracking {
                    inner: &mut *sink,
                    handed_out: &mut live_handed_out,
                },
            );
            drop(permit);
            let error = match result {
                Ok(outcome) => return Ok(outcome),
                Err(error) => error,
            };
            spent += self.clock.now().saturating_duration_since(attempt_started);
            last_error = Some(one_line(&error));
            last_clean = Some(error_detail(&redact, &error));
            if matches!(
                error.kind(),
                "paid_budget_exhausted"
                    | "task_budget_exhausted"
                    | "paid_budget_unavailable"
                    | "credits_exhausted"
            ) {
                return Err(error);
            }
            if error.is_auth_failure() {
                let Some(&secs) = self.auth_backoff_secs.get(auth_retry) else {
                    return Err(clean_error(&redact, error));
                };
                // Invariant: an auth failure keeps its error class. The budget only shortens the
                // auth ladder: a wait that does not fit ends the call with the ORIGINAL error.
                if spent + Duration::from_secs(secs) > budget {
                    push_note(
                        &notes,
                        apply_redact(
                            &redact,
                            format!(
                                "[chela] auth retry skipped on {name}: wait {secs}s exceeds remaining budget"
                            ),
                        ),
                    );
                    return Err(clean_error(&redact, error));
                }
                auth_retry += 1;
                push_note(
                    &notes,
                    apply_redact(
                        &redact,
                        format!(
                            "[chela] auth failed on {name} ({}) — retrying same model in {secs}s \
                             ({auth_retry}/{})",
                            error_detail(&redact, &error),
                            self.auth_backoff_secs.len()
                        ),
                    ),
                );
                // chela#927: taken BEFORE the wait, so a refresh by another
                // process during the wait shows up as a changed credential.
                let rejected = error
                    .is_auth_token_expired()
                    .then(|| client.credential_fingerprint())
                    .flatten();
                let wait = Duration::from_secs(secs);
                retract_live!(
                    auth_retry as u32,
                    self.auth_backoff_secs.len() as u32,
                    error.kind(),
                    wait
                );
                client.rollback_failed_turn();
                wait_within_budget!(wait, &error);
                let reload_started = self.clock.now();
                let reloaded = client.reload_credentials();
                spent += self.clock.now().saturating_duration_since(reload_started);
                match reloaded {
                    // A failed reload keeps the full backoff, even on token_expired (B3).
                    Err(reload) => {
                        let _ = writeln!(
                            stderr(),
                            "[chela] WARNING: credential reload failed for {name}: {}",
                            error_detail(&redact, &reload)
                        );
                    }
                    Ok(()) if rejected.is_some() && client.credential_fingerprint() == rejected => {
                        let login = match provider_name_for_model(&name) {
                            "codex" => "run `chela login codex`",
                            "grok" => "run `chela login grok`",
                            "anthropic" => "run `chela login` (or set a fresh ANTHROPIC_API_KEY)",
                            _ => "refresh the provider credential",
                        };
                        return Err(clean_error(
                            &redact,
                            RuntimeError::auth_token_expired(format!(
                                "{error} — the reloaded credential is unchanged, so retrying \
                                 cannot help; {login}"
                            )),
                        ));
                    }
                    Ok(()) => {}
                }
                continue;
            }
            // chela#882: the ONE layer that owns rate-limit waits (Invariant).
            // Checked before the generic retryable-error gate below so a
            // 429/z.ai-1302 error never consumes the 3-attempt model budget
            // AND never falls through to `is_provider_error` (which would
            // surface it at once instead of retrying the SAME model).
            if error.is_rate_limited() {
                if rate_limit_retries >= self.rate_limit_max_retries {
                    let provider = provider_name_for_model(&name);
                    let attempts = rate_limit_retries + 1;
                    let message = format!(
                        "rate-limit retries exhausted after {attempts} attempt(s) on {provider}/{name}: {}",
                        error_detail(&redact, &error)
                    );
                    let message = one_line(&apply_redact(&redact, message));
                    // Leave room for the plain renderer's error label.
                    let (message, _) = chela_context::truncate_at_char_boundary(&message, 280);
                    return Err(RuntimeError::rate_limit_retries_exhausted(message));
                }
                rate_limit_retries += 1;
                let (wait, source) = match error.retry_after() {
                    Some(retry_after) => (
                        retry_after
                            .min(Duration::from_secs(self.retry_after_max_secs))
                            .max(RATE_LIMIT_MIN_WAIT),
                        "Retry-After",
                    ),
                    None => (
                        rate_limit_backoff_delay(
                            rate_limit_retries,
                            self.rate_limit_backoff_min_secs,
                            self.rate_limit_backoff_max_secs,
                            self.jitter.factor(),
                        ),
                        "backoff",
                    ),
                };
                retract_live!(
                    rate_limit_retries,
                    self.rate_limit_max_retries,
                    error.kind(),
                    wait
                );
                client.rollback_failed_turn();
                if spent + wait <= budget {
                    let line = format!(
                        "[chela] rate limited on {provider}/{name} ({}) — retry \
                         {rate_limit_retries}/{max} in {secs}s ({source})",
                        error_detail(&redact, &error),
                        provider = provider_name_for_model(&name),
                        max = self.rate_limit_max_retries,
                        secs = wait.as_secs(),
                    );
                    push_note(&notes, one_line(&apply_redact(&redact, line)));
                }
                wait_within_budget!(wait, &error);
                continue;
            }
            attempt += 1;
            if !is_retryable_error(&error)
                || is_provider_error(&error)
                || attempt >= self.max_attempts
            {
                return Err(clean_error(&redact, error));
            }
            let wait = Duration::from_millis(BASE_BACKOFF_MILLIS * (1 << (attempt - 1)));
            retract_live!(
                attempt as u32,
                (self.max_attempts - 1) as u32,
                error.kind(),
                wait
            );
            client.rollback_failed_turn();
            wait_within_budget!(wait, &error);
        }
    }

    fn active_model_name(&self) -> String {
        self.groups[self.active_group].models[self.active_model]
            .model_name
            .clone()
    }
}

impl ApiClient for FallbackApiClient {
    fn stream(&mut self, request: ApiRequest) -> Result<StreamOutcome, RuntimeError> {
        self.try_active(&request, &mut NoLiveSink)
    }

    /// chela#1192 K1: the live sink reaches the active candidate. A retry re-streams from the
    /// start: before it, an attempt that handed text out is abandoned with `sink.discard()`.
    /// The final `message` is built from the successful attempt only.
    fn stream_live(
        &mut self,
        request: ApiRequest,
        sink: &mut dyn LiveSink,
    ) -> Result<StreamOutcome, RuntimeError> {
        self.try_active(&request, sink)
    }

    /// chela#869 R1: every candidate's failed attempts (the retries above included), each
    /// named with the model it was sent to.
    fn take_failed_calls(&mut self) -> Vec<FailedCall> {
        let mut calls = Vec::new();
        for model in self.groups.iter_mut().flat_map(|group| &mut group.models) {
            for mut call in model.client.take_failed_calls() {
                call.model.get_or_insert_with(|| model.model_name.clone());
                calls.push(call);
            }
        }
        calls
    }

    fn reset_task_budget(&mut self) -> TaskBudgetReset {
        self.reset_task_budget_now()
    }

    fn reset_conversation(&mut self) -> Result<(), RuntimeError> {
        // chela#47.2 (chela#149 A2): the only fallible steps, the per-client resets, run first;
        // the budget reset after them cannot fail, so an error leaves the task budget and this
        // wrapper's state as they were, and a success resets both.
        for group in &mut self.groups {
            for model in &mut group.models {
                model.client.reset_conversation()?;
            }
        }
        let _ = self.reset_task_budget_now();
        // chela#627: the active position is the operator's choice — kept.
        self.current_ping = None;
        self.current_task_state = None;
        self.current_turn_sections.clear();
        self.current_delegation = None;
        Ok(())
    }

    /// chela#378: roll back EVERY candidate. Only the active one is ever
    /// streamed (chela#627), but rolling back all is safe by construction —
    /// stateless clients no-op, and a candidate that streamed part of a turn
    /// before a `/model` switch is dirty and MUST be dropped. Like
    /// [`Self::reset_conversation`], this never moves the active position.
    fn rollback_failed_turn(&mut self) {
        for group in &mut self.groups {
            for model in &mut group.models {
                model.client.rollback_failed_turn();
            }
        }
    }

    fn reload_credentials(&mut self) -> Result<(), RuntimeError> {
        let mut last_error = None;
        let mut any_ok = false;
        let mut active_failed = false;
        for (gi, group) in self.groups.iter_mut().enumerate() {
            for (mi, model) in group.models.iter_mut().enumerate() {
                match model.client.reload_credentials() {
                    Ok(()) => any_ok = true,
                    Err(error) => {
                        if gi == self.active_group && mi == self.active_model {
                            active_failed = true;
                            let _ = writeln!(
                                stderr(),
                                "[chela] WARNING: credential reload failed for ACTIVE model {}: {}",
                                model.model_name,
                                error_detail(&self.redact, &error)
                            );
                        } else {
                            let _ = writeln!(
                                stderr(),
                                "[chela] WARNING: credential reload failed for {}: {}",
                                model.model_name,
                                error_detail(&self.redact, &error)
                            );
                        }
                        last_error = Some(error);
                    }
                }
            }
        }
        if active_failed {
            Err(last_error.unwrap_or_else(|| RuntimeError::new("active model reload failed")))
        } else if any_ok {
            Ok(())
        } else {
            Err(last_error.unwrap_or_else(|| RuntimeError::new("no providers to reload")))
        }
    }

    fn set_task_state_context(&mut self, task_state: Option<TaskState>) {
        self.current_task_state = task_state;
    }

    fn set_turn_sections(&mut self, sections: Vec<String>) {
        self.current_turn_sections = sections;
    }

    /// Pull a bridge-mode mutation from the ACTIVE candidate — the only one
    /// that received this turn's state push. `take` is destructive, so
    /// polling other candidates could only steal or invent updates.
    fn take_task_state_update(&mut self) -> Option<TaskState> {
        self.groups[self.active_group].models[self.active_model]
            .client
            .take_task_state_update()
    }

    fn take_awaited_replies(&mut self) -> Vec<String> {
        self.groups
            .iter_mut()
            .flat_map(|group| &mut group.models)
            .flat_map(|model| model.client.take_awaited_replies())
            .collect()
    }

    fn bridge_replaced_task(&self) -> bool {
        self.groups[self.active_group].models[self.active_model]
            .client
            .bridge_replaced_task()
    }

    fn set_budget_spent(&mut self, spent: u64) {
        self.current_budget_spent = spent;
    }

    fn set_ping_context(&mut self, ping: PingContext) {
        self.current_ping = Some(ping);
    }

    fn set_delegation_context(&mut self, delegation: Option<chela_context::DelegationInfo>) {
        self.current_delegation = delegation;
    }

    fn clear_ping_context(&mut self) {
        self.current_ping = None;
        for group in &mut self.groups {
            for model in &mut group.models {
                model.client.clear_ping_context();
            }
        }
    }

    fn active_model(&self) -> Option<&str> {
        Some(&self.groups[self.active_group].models[self.active_model].model_name)
    }

    fn echoes_reasoning(&self) -> bool {
        self.groups[self.active_group].models[self.active_model]
            .client
            .echoes_reasoning()
    }

    fn image_estimate(&self) -> chela_context::compaction::ImageEstimate {
        self.groups[self.active_group].models[self.active_model]
            .client
            .image_estimate()
    }

    fn flat_rate(&self) -> bool {
        self.groups[self.active_group].models[self.active_model]
            .client
            .flat_rate()
    }

    // chela#748: delegate to the active candidate so a `/model` switch (which
    // builds the new candidate via build_bare_client with these same tools —
    // see fallback_client.rs) is reflected here too.
    fn extra_tools(&self) -> &[chela_rpc::McpToolDef] {
        self.groups[self.active_group].models[self.active_model]
            .client
            .extra_tools()
    }

    // chela#825: delegate to the active candidate — the wrapper's answer must
    // track whichever model is live, not the primary's original build.
    fn has_redactor(&self) -> bool {
        self.groups[self.active_group].models[self.active_model]
            .client
            .has_redactor()
    }

    // chela#518: trait-object forwarding — the REPL reaches these through
    // `Box<dyn ApiClient>`, so the defaults in the kernel trait must be
    // overridden here.
    fn find_model(&self, name: &str) -> Option<(usize, usize)> {
        FallbackApiClient::find_model(self, name)
    }

    fn switch_model(&mut self, group: usize, model: usize) -> Result<String, String> {
        FallbackApiClient::set_active(self, group, model)?;
        let name = self.active_model_name();
        // chela#511 intent under chela#627: a candidate built hours ago may
        // hold a stale token — refresh at switch time, best-effort.
        if let Err(error) = self.groups[group].models[model].client.reload_credentials() {
            let _ = writeln!(
                stderr(),
                "[chela] WARNING: credential refresh on switch to {name} failed: {}",
                error_detail(&self.redact, &error)
            );
        }
        Ok(name)
    }

    fn add_model_runtime(
        &mut self,
        client: Box<dyn ApiClient>,
        model: String,
    ) -> Result<(), String> {
        FallbackApiClient::add_model_runtime(self, client, model);
        Ok(())
    }

    fn available_models(&self) -> Vec<(String, String, bool)> {
        FallbackApiClient::available_models(self)
    }
}

/// Provider statuses: the endpoint itself is failing.
const PROVIDER_STATUSES: &[&str] = &["500", "502", "503", "504", "520", "522", "524", "529"];
/// Model statuses: this model is throttled, the endpoint is fine.
const MODEL_STATUSES: &[&str] = &["429", "408"];
/// Transport failures — a connection that never became a response. Includes
/// reqwest's `error sending request` wrapper (the 2026-08-16 ZAI incident).
const TRANSPORT_PATTERNS: &[&str] = &[
    "error sending request",
    "connection refused",
    "connection reset",
    "connection closed",
    "broken pipe",
    "dns error",
    "dns resolution",
    "timed out",
    "timeout",
];
/// Status-code contexts we accept. A bare "502" never matches — R4's lesson:
/// body text like "token 502 in body" is not an HTTP status.
/// chela#486: the provider label in `ApiError::Display` is now variable
/// (`"zai returned 502"`, `"anthropic returned 429"`, `"api returned 502"`
/// for unlabeled). Each known label has its own context entry so body text
/// containing "returned 502" does not false-positive. A label-agnostic
/// `" returned "` was tried first but matched response body content.
const STATUS_CONTEXTS: &[&str] = &[
    "status: ",
    "status:",
    "status_code=",
    "http ",
    "http status ",
    "api returned ",
    "anthropic returned ",
    "zai returned ",
    "codex returned ",
    "grok returned ",
    "openai returned ",
    "deepseek returned ",
    "opencode returned ",
];
const PROVIDER_PHRASES: &[&str] = &[
    "bad gateway",
    "service unavailable",
    "internal server error",
];
const MODEL_PHRASES: &[&str] = &[
    "rate limit",
    "too many requests",
    "overloaded",
    "at capacity",
];
/// chela#472: request-level errors that no retry or model switch can fix — the conversation
/// itself is the problem. Checked BEFORE provider/model phrases so a wrapper
/// status (e.g. 502 "bad gateway" from the Responses API) does not mask them.
/// Uses the shared constant from chela-context to stay in sync with
/// `RuntimeError::is_context_overflow()` in chela-kernel.
use chela_context::CONTEXT_OVERFLOW_PHRASES as REQUEST_ERROR_PHRASES;

fn has_status_context(lower: &str, code: &str) -> bool {
    STATUS_CONTEXTS
        .iter()
        .any(|ctx| lower.contains(&format!("{ctx}{code}")))
}

/// Whether the error is worth retrying at all (model OR provider level).
/// Conservative: anything unclassified is `false` (R2 decision, F13).
#[must_use]
pub fn is_retryable_error(error: &RuntimeError) -> bool {
    !matches!(classify(error), Class::NonRetryable)
}

/// Whether the error is provider-WIDE (F16): the endpoint is down, so more
/// attempts on the active model cannot help — surface it at once.
#[must_use]
pub fn is_provider_error(error: &RuntimeError) -> bool {
    matches!(classify(error), Class::Provider)
}

enum Class {
    Provider,
    Model,
    NonRetryable,
}

/// The R6 classification table, one pass. Statuses are checked before
/// transport phrases so "408 request timeout" lands on the MODEL row, not the
/// transport row.
fn classify(error: &RuntimeError) -> Class {
    if error.policy_id().is_some() {
        return Class::NonRetryable;
    }
    // Auth gets its own backoff in `try_active`, before classify is consulted.
    if error.is_auth_failure()
        || error.is_credits_exhausted()
        || error.is_rate_limit_retries_exhausted()
    {
        return Class::NonRetryable;
    }
    // chela#472: context_length_exceeded is a REQUEST error (conversation too
    // large), not a provider outage. Checked before BOTH is_transient() and
    // PROVIDER_PHRASES: the Responses API wraps it in a 502 "bad gateway"
    // that triggers the transient flag via is_server_error(), and "bad gateway"
    // matches PROVIDER_PHRASES. Both would mask a permanent request condition.
    let lower = error.classification_text().to_lowercase();
    if REQUEST_ERROR_PHRASES.iter().any(|p| lower.contains(p)) {
        return Class::NonRetryable;
    }
    // chela#378: the structured transient flag outranks string sniffing.
    // Errors marked transient at the ApiError→RuntimeError mapping site are
    // always transport-class (the endpoint failed mid-stream), and
    // "error decoding response body" matches NO transport phrase below —
    // without this check the wrapper would treat a retryable body-decode fault
    // as terminal because the words are unrecognised.
    if error.is_transient() {
        return Class::Provider;
    }
    // chela#882 PR-A fix (silent-failure-hunter round 1): `rate_limited()`
    // deliberately sets `transient: false` (its own doc comment), so without
    // this check a 429/1302 falls through to the MODEL_STATUSES "429" string
    // match below and gets a model-level retry here — exactly the retry this
    // PR's invariant says must not happen yet (no layer retries a rate-limited
    // response until PR-B adds one, deliberately, with `retry_after` and a
    // concurrency cap). `Class::Provider` matches the pre-PR-A behavior (was
    // `transient: true` → this same branch) so `try_active` returns at once,
    // flags intact — must be checked before PROVIDER_STATUSES/MODEL_STATUSES
    // so the "429"/"408" string match never sees it.
    if error.is_rate_limited() {
        return Class::Provider;
    }
    if PROVIDER_STATUSES
        .iter()
        .any(|s| has_status_context(&lower, s))
    {
        return Class::Provider;
    }
    if MODEL_STATUSES.iter().any(|s| has_status_context(&lower, s)) {
        return Class::Model;
    }
    if TRANSPORT_PATTERNS.iter().any(|p| lower.contains(p)) {
        return Class::Provider;
    }
    if PROVIDER_PHRASES.iter().any(|p| lower.contains(p)) {
        return Class::Provider;
    }
    if MODEL_PHRASES.iter().any(|p| lower.contains(p)) {
        return Class::Model;
    }
    // 400/401/403/404, content policy, refusals, parse errors, auth failures,
    // and everything else the table does not list.
    Class::NonRetryable
}

/// Canonical provider name for a model string — `ProviderKind::detect` with
/// chela's CLI naming (`zai` for the GLM endpoint, `codex` for the ChatGPT
/// subscription). Used to merge `--model` into its `--provider` group.
#[must_use]
pub fn provider_name_for_model(model: &str) -> &'static str {
    ProviderKind::detect(model).label()
}

/// Short Claude model aliases → current full ids (the one table to bump per model
/// generation; subagent `resolve_model` reads it). Unknown strings pass through.
#[must_use]
pub fn normalize_model_name(short: &str) -> String {
    match short.trim() {
        "opus" => "claude-opus-5".to_string(),
        "sonnet" => "claude-sonnet-5".to_string(),
        "haiku" => "claude-haiku-4-5".to_string(),
        other => other.to_string(),
    }
}

/// Merge the primary model with parsed `--provider` specs into ordered
/// groups: the primary's group first (primary model first), then every other
/// provider in flag order. Same-provider specs merge; duplicate models are
/// dropped (R6 #29).
#[must_use]
pub fn plan_provider_groups(
    primary_model: &str,
    specs: &[(String, Vec<String>)],
) -> Vec<(String, Vec<String>)> {
    let primary_provider = provider_name_for_model(primary_model);
    let mut groups: Vec<(String, Vec<String>)> = vec![(
        primary_provider.to_string(),
        vec![primary_model.to_string()],
    )];
    for (name, models) in specs {
        let normalized: Vec<String> = models.iter().map(|m| normalize_model_name(m)).collect();
        if let Some(existing) = groups.iter_mut().find(|(n, _)| n == name) {
            for model in normalized {
                if !existing.1.contains(&model) {
                    existing.1.push(model);
                }
            }
        } else {
            groups.push((name.clone(), normalized));
        }
    }
    groups
}

// ───────────────────────────── tests ─────────────────────────────
#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::VecDeque;
    use std::sync::atomic::{AtomicU32, Ordering};

    /// T25 (chela#1014 review item 2): an all-control/bidi error text prints a fixed
    /// phrase, never an empty `()`; ordinary text is kept, folded onto one line.
    #[test]
    fn one_line_names_unprintable_error_text() {
        assert_eq!(
            one_line(&"\u{1b}\u{7}\u{202E}\r\n \u{200B}"),
            "<unprintable error text>"
        );
        assert_eq!(one_line(&""), "<unprintable error text>");
        assert_eq!(one_line(&"429 slow\ndown"), "429 slow down");
        // Addendum D: a provider error body's credential is scrubbed too.
        let tok = format!("ghp_{}", "F".repeat(36));
        assert_eq!(
            one_line(&format!("401 {tok}\u{2028}x")),
            "401 [REDACTED:github-token] x"
        );
    }
    use std::sync::{Arc, Mutex};
    use std::thread;

    fn ok_outcome() -> StreamOutcome {
        StreamOutcome {
            events: Vec::new(),
            provider_finished: true,
        }
    }

    fn err(message: &str) -> RuntimeError {
        RuntimeError::new(message)
    }

    /// chela#882: a single rate-limited response, optionally with a
    /// `Retry-After` hint.
    fn rate_limited_err(message: &str, retry_after: Option<Duration>) -> RuntimeError {
        RuntimeError::rate_limited(message, retry_after)
    }

    /// chela#904 review B10: `(registry, key, probe-output)` for
    /// `ScriptedClient::stream_probe` — named to satisfy
    /// `clippy::type_complexity` on the tuple.
    type StreamProbe = (Arc<ConcurrencyRegistry>, String, Arc<Mutex<Vec<u32>>>);

    /// Scripted stand-in: pops one outcome per attempt, repeating the last
    /// when the script runs dry. Records attempts, ping contexts, resets.
    #[derive(Clone)]
    struct ScriptedClient {
        name: String,
        outcomes: Arc<Mutex<VecDeque<Result<StreamOutcome, RuntimeError>>>>,
        attempts: Arc<Mutex<usize>>,
        send_guards: Arc<Mutex<Vec<bool>>>,
        pings: Arc<Mutex<Vec<String>>>,
        resets: Arc<Mutex<usize>>,
        reloads: Arc<Mutex<usize>>,
        reload_error: Arc<Mutex<Option<String>>>,
        /// chela#378: how many times rollback_failed_turn reached this client.
        rollbacks: Arc<Mutex<usize>>,
        /// Recorded goals from `set_task_state_context` pushes (None → "<none>").
        task_goals: Arc<Mutex<Vec<String>>>,
        /// chela#553: recorded `set_turn_sections` pushes.
        turn_sections: Arc<Mutex<Vec<Vec<String>>>>,
        /// A pending update `take_task_state_update` hands out once.
        pending_update: Arc<Mutex<Option<TaskState>>>,
        /// chela#627 F1: recorded `set_delegation_context` callers (None → "<none>").
        delegations: Arc<Mutex<Vec<String>>>,
        /// Recorded `set_budget_spent` values.
        budgets: Arc<Mutex<Vec<u64>>>,
        /// Shared event log (stream/reload/rollback); share with a
        /// `RecordingSleeper::log` to assert cross-object ordering.
        log: Arc<Mutex<Vec<String>>>,
        /// chela#882: this client's `concurrency_key()` answer. `None` by
        /// default (matches the kernel trait default) so most tests are
        /// unaffected; B9/B10 set it to exercise the cap.
        concurrency_key: Option<String>,
        /// chela#904 review B10: when set, `stream()` records the
        /// registry's `in_flight` count for this key at the moment it is
        /// called — proof that a permit is actually held during the HTTP
        /// call, not just that none is held during the later sleep (which
        /// is trivially true if `concurrency_key()` never resolves to a
        /// real key at all).
        stream_probe: Option<StreamProbe>,
        /// chela#927: `credential_fingerprint()` answer, and what a
        /// successful reload changes it to (`None` = reload keeps it).
        credential: Option<String>,
        reload_to: Option<String>,
        /// agent-devops#1476: advances a fake clock by this much on every `stream()`.
        tick: Option<(Arc<Mutex<Duration>>, Duration)>,
        /// chela#1239: advances the clock inside `reload_credentials`, not `stream()`.
        reload_tick: Option<(Arc<Mutex<Duration>>, Duration)>,
    }

    impl ScriptedClient {
        fn new(name: &str, outcomes: Vec<Result<StreamOutcome, RuntimeError>>) -> Self {
            Self {
                name: name.to_string(),
                outcomes: Arc::new(Mutex::new(outcomes.into_iter().collect())),
                attempts: Arc::new(Mutex::new(0)),
                send_guards: Arc::default(),
                pings: Arc::new(Mutex::new(Vec::new())),
                resets: Arc::new(Mutex::new(0)),
                reloads: Arc::new(Mutex::new(0)),
                reload_error: Arc::new(Mutex::new(None)),
                rollbacks: Arc::new(Mutex::new(0)),
                task_goals: Arc::new(Mutex::new(Vec::new())),
                turn_sections: Arc::new(Mutex::new(Vec::new())),
                pending_update: Arc::new(Mutex::new(None)),
                delegations: Arc::new(Mutex::new(Vec::new())),
                budgets: Arc::new(Mutex::new(Vec::new())),
                log: Arc::new(Mutex::new(Vec::new())),
                concurrency_key: None,
                stream_probe: None,
                credential: None,
                reload_to: None,
                tick: None,
                reload_tick: None,
            }
        }

        #[must_use]
        fn with_reload_tick(mut self, clock: &FakeClock, each: Duration) -> Self {
            self.reload_tick = Some((clock.offset.clone(), each));
            self
        }

        /// agent-devops#1476 T10: every attempt of this client "takes" `each` on `clock`.
        #[must_use]
        fn with_tick(mut self, clock: &FakeClock, each: Duration) -> Self {
            self.tick = Some((clock.offset.clone(), each));
            self
        }

        /// chela#927: give this client a credential fingerprint, and
        /// optionally the one a successful reload swaps in.
        #[must_use]
        fn with_credential(mut self, fingerprint: &str, reload_to: Option<&str>) -> Self {
            self.credential = Some(fingerprint.to_string());
            self.reload_to = reload_to.map(str::to_string);
            self
        }

        fn exhausted_429() -> Vec<Result<StreamOutcome, RuntimeError>> {
            vec![Err(err("status: 429 too many requests"))]
        }

        fn provider_down_502() -> Vec<Result<StreamOutcome, RuntimeError>> {
            vec![Err(err("anthropic api returned 502 Bad Gateway: upstream"))]
        }

        /// chela#882 B9/B10: make this client share a concurrency-cap key.
        #[must_use]
        fn with_concurrency_key(mut self, key: &str) -> Self {
            self.concurrency_key = Some(key.to_string());
            self
        }

        /// chela#904 review B10: record `registry.in_flight(key)` at the
        /// start of every `stream()` call into `out`.
        #[must_use]
        fn with_stream_probe(
            mut self,
            registry: Arc<ConcurrencyRegistry>,
            key: &str,
            out: Arc<Mutex<Vec<u32>>>,
        ) -> Self {
            self.stream_probe = Some((registry, key.to_string(), out));
            self
        }

        fn attempts(&self) -> usize {
            *self.attempts.lock().unwrap()
        }

        fn ping_callers(&self) -> Vec<String> {
            self.pings.lock().unwrap().clone()
        }

        fn recorded_task_goals(&self) -> Vec<String> {
            self.task_goals.lock().unwrap().clone()
        }

        fn stage_update(&self, goal: &str) {
            *self.pending_update.lock().unwrap() = Some(TaskState::new(goal));
        }

        fn fail_reload(&self, message: &str) {
            *self.reload_error.lock().unwrap() = Some(message.to_string());
        }

        fn reloads(&self) -> usize {
            *self.reloads.lock().unwrap()
        }
    }

    impl ApiClient for ScriptedClient {
        fn set_send_guard(
            &mut self,
            guard: Option<Arc<dyn chela_context::paid_budget::SendGuard>>,
        ) {
            self.send_guards.lock().unwrap().push(guard.is_some());
        }

        fn stream(&mut self, _request: ApiRequest) -> Result<StreamOutcome, RuntimeError> {
            *self.attempts.lock().unwrap() += 1;
            self.log.lock().unwrap().push("stream".to_string());
            if let Some((offset, each)) = &self.tick {
                *offset.lock().unwrap() += *each;
            }
            if let Some((registry, key, out)) = &self.stream_probe {
                out.lock().unwrap().push(registry.in_flight(key));
            }
            let mut script = self.outcomes.lock().unwrap();
            if script.len() > 1 {
                script.pop_front().unwrap()
            } else {
                script
                    .front()
                    .cloned()
                    .expect("script must not be empty — construct with at least one outcome")
            }
        }

        fn reset_conversation(&mut self) -> Result<(), RuntimeError> {
            *self.resets.lock().unwrap() += 1;
            Ok(())
        }

        fn rollback_failed_turn(&mut self) {
            *self.rollbacks.lock().unwrap() += 1;
            self.log.lock().unwrap().push("rollback".to_string());
        }

        fn reload_credentials(&mut self) -> Result<(), RuntimeError> {
            *self.reloads.lock().unwrap() += 1;
            self.log.lock().unwrap().push("reload".to_string());
            if let Some((offset, each)) = &self.reload_tick {
                *offset.lock().unwrap() += *each;
            }
            match self.reload_error.lock().unwrap().clone() {
                Some(error) => Err(RuntimeError::auth(error)),
                None => {
                    if let Some(next) = self.reload_to.clone() {
                        self.credential = Some(next);
                    }
                    Ok(())
                }
            }
        }

        fn credential_fingerprint(&self) -> Option<String> {
            self.credential.clone()
        }

        fn set_ping_context(&mut self, ping: PingContext) {
            self.pings.lock().unwrap().push(ping.caller.clone());
        }

        fn set_task_state_context(&mut self, task_state: Option<TaskState>) {
            let goal = task_state
                .as_ref()
                .map(|s| s.goal.clone())
                .unwrap_or_else(|| "<none>".to_string());
            self.task_goals.lock().unwrap().push(goal);
        }

        fn set_turn_sections(&mut self, sections: Vec<String>) {
            self.turn_sections.lock().unwrap().push(sections);
        }

        fn take_task_state_update(&mut self) -> Option<TaskState> {
            self.pending_update.lock().unwrap().take()
        }

        fn set_delegation_context(&mut self, delegation: Option<chela_context::DelegationInfo>) {
            let caller = delegation.map_or_else(|| "<none>".to_string(), |d| d.caller);
            self.delegations.lock().unwrap().push(caller);
        }

        fn set_budget_spent(&mut self, spent: u64) {
            self.budgets.lock().unwrap().push(spent);
        }

        fn concurrency_key(&self) -> Option<String> {
            self.concurrency_key.clone()
        }
    }

    /// chela#882 B10: a fixed jitter factor — deterministic backoff durations.
    struct FixedJitter(f64);

    impl Jitter for FixedJitter {
        fn factor(&self) -> f64 {
            self.0
        }
    }

    /// agent-devops#1476 T10: a clock that only moves when a scripted attempt moves it.
    #[derive(Clone)]
    struct FakeClock {
        base: std::time::Instant,
        offset: Arc<Mutex<Duration>>,
    }

    impl FakeClock {
        fn new() -> Self {
            Self {
                base: std::time::Instant::now(),
                offset: Arc::new(Mutex::new(Duration::ZERO)),
            }
        }
    }

    impl Clock for FakeClock {
        fn now(&self) -> std::time::Instant {
            self.base + *self.offset.lock().unwrap()
        }
    }

    #[derive(Clone, Default)]
    struct RecordingSleeper {
        slept: Arc<Mutex<Vec<u64>>>,
        log: Arc<Mutex<Vec<String>>>,
    }

    impl Sleeper for RecordingSleeper {
        fn sleep(&self, millis: u64) {
            self.slept.lock().unwrap().push(millis);
            self.log.lock().unwrap().push(format!("sleep {millis}"));
        }
    }

    fn wrapper(
        clients: Vec<ScriptedClient>,
        group_layout: Vec<usize>,
        sleeper: RecordingSleeper,
    ) -> FallbackApiClient {
        // group_layout: how many models per group, in order.
        assert_eq!(group_layout.iter().sum::<usize>(), clients.len());
        let mut idx = 0;
        let mut it = group_layout.into_iter();
        let first_n = it.next().expect("at least one group");
        let primary = &clients[idx];
        let mut fb = FallbackApiClient::new(
            format!("provider-{idx}"),
            Box::new(primary.clone()),
            primary.name.clone(),
        );
        idx += 1;
        for _ in 1..first_n {
            let c = &clients[idx];
            fb = fb.add_model(Box::new(c.clone()), c.name.clone());
            idx += 1;
        }
        for n in it {
            let c = &clients[idx];
            fb = fb.add_provider(
                format!("provider-{idx}"),
                Box::new(c.clone()),
                c.name.clone(),
            );
            idx += 1;
            for _ in 1..n {
                let c = &clients[idx];
                fb = fb.add_model(Box::new(c.clone()), c.name.clone());
                idx += 1;
            }
        }
        // agent-devops#1476: pre-existing tests exercise the unchanged backoff values; the budget
        // tests set their own via `with_provider_call_budget`.
        fb.with_sleeper(Box::new(sleeper))
            .with_provider_call_budget(100_000)
    }

    fn request() -> ApiRequest {
        ApiRequest {
            system_prompt: Vec::new(),
            task_state: None,
            ledger_block: None,
            turn_skill: None,
            messages: Vec::new(),
        }
    }

    /// `echoes_reasoning` must follow the ACTIVE candidate (a `/model` switch into or out of
    /// DeepSeek), not fall back to the trait default `false`.
    #[test]
    fn echoes_reasoning_follows_the_active_candidate() {
        struct Echo(bool);
        impl ApiClient for Echo {
            fn stream(&mut self, _request: ApiRequest) -> Result<StreamOutcome, RuntimeError> {
                unreachable!("not streamed in this test")
            }
            fn echoes_reasoning(&self) -> bool {
                self.0
            }
        }
        let mut fb = FallbackApiClient::new("a".into(), Box::new(Echo(true)), "m0".into())
            .add_model(Box::new(Echo(false)), "m1".into());
        assert!(fb.echoes_reasoning());
        fb.switch_model(0, 1).expect("switch to the second model");
        assert!(!fb.echoes_reasoning());
        fb.switch_model(0, 0).expect("switch back");
        assert!(fb.echoes_reasoning());
    }

    /// chela#1288 F1: `flat_rate` follows the ACTIVE candidate too (Go vs Zen after `/model`),
    /// or a dropped override silently reports Go calls at a per-token price.
    #[test]
    fn flat_rate_follows_the_active_candidate() {
        struct Flat(bool);
        impl ApiClient for Flat {
            fn stream(&mut self, _request: ApiRequest) -> Result<StreamOutcome, RuntimeError> {
                unreachable!("not streamed in this test")
            }
            fn flat_rate(&self) -> bool {
                self.0
            }
        }
        let mut fb = FallbackApiClient::new("a".into(), Box::new(Flat(true)), "m0".into())
            .add_model(Box::new(Flat(false)), "m1".into());
        assert!(fb.flat_rate());
        fb.switch_model(0, 1).expect("switch to the second model");
        assert!(!fb.flat_rate());
        fb.switch_model(0, 0).expect("switch back");
        assert!(fb.flat_rate());
    }

    /// chela#47.1 (chela#149 A2, D1): a task-end reset while a child is live is immediate; the
    /// child's carve stays reserved (freed only when the child is confirmed reaped), one stderr
    /// line says so, and task end is
    /// told `KeptLiveReserve`. Whether the child starts (charge) or not (refund), its confirmed reap
    /// frees the reserve and leaves the new task's own spend alone.
    #[test]
    fn reset_task_budget_is_immediate_and_keeps_live_children_reserved() {
        use chela_context::paid_budget::{BudgetLedger, SendGuard, Settlement, TaskGuard};
        use chela_kernel::TaskBudgetReset;
        let path = std::env::temp_dir().join(format!("reset-live-{}.db", std::process::id()));
        for started in [true, false] {
            let ledger = BudgetLedger::new(path.clone(), 1_000_000);
            let guard = Arc::new(TaskGuard::new(ledger, None, Some(10)));
            let client = ScriptedClient::new("opus", vec![Ok(ok_outcome())]);
            let mut fb = wrapper(vec![client], vec![1], RecordingSleeper::default())
                .with_paid_budget(Some(guard.clone()));
            let notes = Arc::new(Mutex::new(Vec::new()));
            fb.notes = Some(notes.clone());
            let child = guard.carve(Some(5)).unwrap();
            // Not started: the carve stays live (uncharged) until it is refunded below.
            let (running, unstarted) = if started {
                (Some(child.charge()), None)
            } else {
                (None, Some(child))
            };
            assert_eq!(fb.reset_task_budget(), TaskBudgetReset::KeptLiveReserve);
            let lines = notes.lock().unwrap().clone();
            assert_eq!(lines.len(), 1, "{lines:?}");
            assert!(
                lines[0].contains("0.000005 USD stays reserved"),
                "{lines:?}"
            );
            assert_eq!(guard.remaining(), Some(5), "started={started}");
            let next = guard.reserve(4).unwrap();
            guard.settle(next, Settlement::ActualMicros(4)).unwrap();
            drop((running, unstarted));
            assert_eq!(guard.remaining(), Some(6), "started={started}");
        }
    }

    /// chela#353: the leak wording and `KeptLeakedReserve` appear only when a reserve newly
    /// leaked, once; later resets (leak total is lifetime) stay quiet, and a live child is
    /// worded as live, never as leaked.
    #[test]
    fn reset_task_budget_mentions_a_leak_only_when_one_happened() {
        use chela_context::paid_budget::{BudgetLedger, TaskGuard};
        use chela_kernel::TaskBudgetReset;
        let ledger = BudgetLedger::new(
            std::env::temp_dir().join(format!("reset-leak-{}.db", std::process::id())),
            1_000_000,
        );
        let guard = Arc::new(TaskGuard::new(ledger, None, Some(10)));
        let client = ScriptedClient::new("opus", vec![Ok(ok_outcome())]);
        let mut fb = wrapper(vec![client], vec![1], RecordingSleeper::default())
            .with_paid_budget(Some(guard.clone()));
        let notes = Arc::new(Mutex::new(Vec::new()));
        fb.notes = Some(notes.clone());
        let live = guard.carve(Some(3)).unwrap().charge();
        assert_eq!(fb.reset_task_budget(), TaskBudgetReset::KeptLiveReserve);
        guard.carve(Some(2)).unwrap().charge().leak();
        assert_eq!(fb.reset_task_budget(), TaskBudgetReset::KeptLeakedReserve);
        // Same leak, no new one: only the live child is reported.
        assert_eq!(fb.reset_task_budget(), TaskBudgetReset::KeptLiveReserve);
        drop(live);
        // Nothing live, nothing new: the old leak is not repeated.
        assert_eq!(fb.reset_task_budget(), TaskBudgetReset::Applied);
        let lines = notes.lock().unwrap().clone();
        assert_eq!(lines.len(), 3, "{lines:?}");
        assert!(!lines[0].contains("leaked"), "{lines:?}");
        assert!(
            lines[1].contains("stays reserved by subagents"),
            "{lines:?}"
        );
        assert!(
            lines[1].contains("0.000002 USD leaked (a subagent was not confirmed reaped)"),
            "{lines:?}"
        );
        assert!(!lines[2].contains("leaked"), "{lines:?}");
    }

    /// chela#47.1: with no live child, reset_task_budget just resets (no stderr line).
    #[test]
    fn reset_task_budget_applies_immediately_with_no_live_carve() {
        use chela_context::paid_budget::{BudgetLedger, TaskGuard};
        use chela_kernel::TaskBudgetReset;
        let ledger = BudgetLedger::new(
            std::env::temp_dir().join(format!("reset-idle-{}.db", std::process::id())),
            1_000_000,
        );
        let guard = Arc::new(TaskGuard::new(ledger, None, Some(10)));
        drop(guard.carve(Some(3)).unwrap().charge());
        let client = ScriptedClient::new("opus", vec![Ok(ok_outcome())]);
        let mut fb = wrapper(vec![client], vec![1], RecordingSleeper::default())
            .with_paid_budget(Some(guard.clone()));
        let notes = Arc::new(Mutex::new(Vec::new()));
        fb.notes = Some(notes.clone());
        assert_eq!(guard.remaining(), Some(7));
        assert_eq!(fb.reset_task_budget(), TaskBudgetReset::Applied);
        assert_eq!(guard.remaining(), Some(10));
        assert!(
            notes.lock().unwrap().is_empty(),
            "{:?}",
            notes.lock().unwrap()
        );
    }

    /// chela#47.2: the budget reset is committed only after every per-client reset succeeded:
    /// a client whose reset fails leaves the task balance and the wrapper state untouched.
    /// Mutation: the budget reset moved back before the client resets reds this.
    #[test]
    fn reset_conversation_keeps_the_budget_when_a_client_reset_fails() {
        use chela_context::paid_budget::{BudgetLedger, TaskGuard};
        struct FailsReset;
        impl ApiClient for FailsReset {
            fn stream(&mut self, _request: ApiRequest) -> Result<StreamOutcome, RuntimeError> {
                unreachable!("not streamed in this test")
            }
            fn reset_conversation(&mut self) -> Result<(), RuntimeError> {
                Err(RuntimeError::of_known_kind(
                    "client reset failed",
                    "test_reset",
                ))
            }
        }
        let ledger = BudgetLedger::new(
            std::env::temp_dir().join(format!("reset-order-{}.db", std::process::id())),
            1_000_000,
        );
        let guard = Arc::new(TaskGuard::new(ledger, None, Some(10)));
        drop(guard.carve(Some(3)).unwrap().charge());
        let mut fb = FallbackApiClient::new("provider".into(), Box::new(FailsReset), "m".into())
            .with_paid_budget(Some(guard.clone()));
        fb.current_task_state = Some(TaskState::new("goal"));
        assert_eq!(guard.remaining(), Some(7));
        let error = fb.reset_conversation().expect_err("client reset fails");
        assert_eq!(error.kind(), "test_reset");
        assert_eq!(
            guard.remaining(),
            Some(7),
            "the budget reset must not commit"
        );
        assert!(fb.current_task_state.is_some(), "wrapper state kept");
    }

    /// chela#47.2 (chela#149 A2-B5): `reset_conversation` with a child carve live (the case that
    /// failed half-way before) resets every client and the task budget, with the carve kept
    /// reserved; nothing is left half-reset.
    #[test]
    fn reset_conversation_with_a_live_carve_resets_clients_and_budget() {
        use chela_context::paid_budget::{BudgetLedger, SendGuard, TaskGuard};
        struct CountsResets(Arc<Mutex<usize>>);
        impl ApiClient for CountsResets {
            fn stream(&mut self, _request: ApiRequest) -> Result<StreamOutcome, RuntimeError> {
                unreachable!("not streamed in this test")
            }
            fn reset_conversation(&mut self) -> Result<(), RuntimeError> {
                *self.0.lock().unwrap() += 1;
                Ok(())
            }
        }
        let ledger = BudgetLedger::new(
            std::env::temp_dir().join(format!("reset-outstanding-{}.db", std::process::id())),
            1_000_000,
        );
        let guard = Arc::new(TaskGuard::new(ledger, None, Some(10)));
        let resets = Arc::new(Mutex::new(0));
        let client = Box::new(CountsResets(resets.clone()));
        let mut fb = FallbackApiClient::new("provider".into(), client, "m".into())
            .with_paid_budget(Some(guard.clone()));
        fb.current_task_state = Some(TaskState::new("goal"));
        let _abandoned = guard.reserve(2).unwrap();
        let child = guard.carve(Some(5)).unwrap();
        fb.reset_conversation()
            .expect("a live carve never refuses the reset");
        assert_eq!(*resets.lock().unwrap(), 1);
        assert!(fb.current_task_state.is_none());
        // Before: 10 - 2 (parent) - 5 (carve) = 3. After: the parent's spend is reset and
        // the live carve stays reserved.
        assert_eq!(guard.remaining(), Some(5), "the live carve stays reserved");
        drop(child);
        assert_eq!(guard.remaining(), Some(10));
    }

    #[test]
    fn try_active_sets_then_clears_send_guard() {
        use chela_context::paid_budget::{BudgetLedger, TaskGuard};

        let client = ScriptedClient::new("opus", vec![Ok(ok_outcome())]);
        let ledger = BudgetLedger::new(std::env::temp_dir().join("unused-send-guard.db"), 1);
        let guard = Arc::new(TaskGuard::new(ledger, None, None));
        let mut fb = wrapper(vec![client.clone()], vec![1], RecordingSleeper::default())
            .with_paid_budget(Some(guard));
        fb.stream(request()).unwrap();
        assert_eq!(*client.send_guards.lock().unwrap(), [true, false]);
    }

    /// chela#1277 M3: the guard is cleared on every way out of `try_active`, not only success.
    /// `try_active` has no cancel branch of its own; its early returns are a retried error,
    /// a non-retried `credits_exhausted`, and the wait-budget exit.
    #[test]
    fn try_active_clears_send_guard_on_error_and_early_exit_paths() {
        use chela_context::paid_budget::{BudgetLedger, TaskGuard};

        let cases = [
            ("retried error", ScriptedClient::exhausted_429(), 100_000, 3),
            (
                "credits exhausted",
                vec![Err(RuntimeError::credits_exhausted("p", "m"))],
                100_000,
                1,
            ),
            (
                "wait budget",
                vec![Err(rate_limited_err("429", Some(Duration::from_secs(90))))],
                30,
                1,
            ),
        ];
        for (label, script, budget, attempts) in cases {
            let client = ScriptedClient::new("opus", script);
            let ledger = BudgetLedger::new(std::env::temp_dir().join("unused-send-guard.db"), 1);
            let guard = Arc::new(TaskGuard::new(ledger, None, None));
            let mut fb = wrapper(vec![client.clone()], vec![1], RecordingSleeper::default())
                .with_paid_budget(Some(guard))
                .with_provider_call_budget(budget);
            assert!(fb.stream(request()).is_err(), "{label}");
            let mut expected = vec![true; attempts];
            expected.push(false);
            assert_eq!(*client.send_guards.lock().unwrap(), expected, "{label}");
        }
    }

    #[test]
    fn fallback_primary_3_retries() {
        // F15: a model-level error gets 3 attempts on the SAME model.
        let primary = ScriptedClient::new("opus", ScriptedClient::exhausted_429());
        let mut fb = wrapper(vec![primary.clone()], vec![1], RecordingSleeper::default());
        assert!(fb.stream(request()).is_err());
        assert_eq!(primary.attempts(), 3);
    }

    #[test]
    fn fallback_backoff_durations() {
        // F15: 3 total attempts = exactly two sleeps, 200 ms then 400 ms.
        let sleeper = RecordingSleeper::default();
        let primary = ScriptedClient::new("opus", ScriptedClient::exhausted_429());
        let mut fb = wrapper(vec![primary], vec![1], sleeper.clone());
        assert!(fb.stream(request()).is_err());
        assert_eq!(*sleeper.slept.lock().unwrap(), vec![200, 400]);
    }

    #[test]
    fn fallback_per_turn_counts_reset() {
        // F4: turn 1 exhausts the primary; turn 2 retries it from scratch.
        let primary = ScriptedClient::new(
            "opus",
            vec![
                Err(err("status: 429")),
                Err(err("status: 429")),
                Err(err("status: 429")),
                Ok(ok_outcome()),
            ],
        );
        let mut fb = wrapper(vec![primary.clone()], vec![1], RecordingSleeper::default());
        assert!(fb.stream(request()).is_err());
        assert_eq!(primary.attempts(), 3);
        assert!(fb.stream(request()).is_ok(), "counts are per-turn");
        assert_eq!(primary.attempts(), 4);
    }

    /// chela#882 PR-C: `chela-kernel`'s five rate-limit config defaults
    /// (asserted against their literal values by
    /// `config_rate_limit_keys_defaults` in chela-kernel, which cannot
    /// import this crate's `DEFAULT_*` constants — chela-providers depends
    /// on chela-kernel, not the reverse) must equal the constants this
    /// module actually uses when no config value is supplied. This is the
    /// other half of that equality, checked from the crate that CAN see
    /// both sides.
    #[test]
    fn rate_limit_defaults_match_fallback_constants() {
        let config =
            chela_kernel::ChelaConfig::defaults_in("/tmp/chela-providers-test-home-defaults-eq");
        let loop_config = config.loop_config();
        assert_eq!(
            loop_config.rate_limit_max_retries,
            DEFAULT_RATE_LIMIT_MAX_RETRIES
        );
        assert_eq!(
            loop_config.provider_call_budget_secs,
            DEFAULT_PROVIDER_CALL_BUDGET_SECS
        );
        assert_eq!(
            loop_config.rate_limit_backoff_min_secs,
            DEFAULT_RATE_LIMIT_BACKOFF_MIN_SECS
        );
        assert_eq!(
            loop_config.rate_limit_backoff_max_secs,
            DEFAULT_RATE_LIMIT_BACKOFF_MAX_SECS
        );
        assert_eq!(
            loop_config.retry_after_max_secs,
            DEFAULT_RETRY_AFTER_MAX_SECS
        );
        assert_eq!(
            loop_config.provider_concurrency,
            DEFAULT_PROVIDER_CONCURRENCY
        );
    }

    /// chela#882 B1: 5 rate-limited responses then success — all 5 retried
    /// on the SAME model with the backoff schedule (jitter fixed to 1.0 for
    /// a deterministic assertion): 15s, 30s, 60s, 60s (capped), 60s (capped).
    #[test]
    fn rate_limit_b1_retries_until_success_with_backoff_schedule() {
        let sleeper = RecordingSleeper::default();
        let primary = ScriptedClient::new(
            "glm-5.3",
            vec![
                Err(rate_limited_err("429", None)),
                Err(rate_limited_err("429", None)),
                Err(rate_limited_err("429", None)),
                Err(rate_limited_err("429", None)),
                Err(rate_limited_err("429", None)),
                Ok(ok_outcome()),
            ],
        );
        let mut fb = wrapper(vec![primary.clone()], vec![1], sleeper.clone())
            .with_jitter(Box::new(FixedJitter(1.0)));
        assert!(fb.stream(request()).is_ok());
        assert_eq!(primary.attempts(), 6);
        assert_eq!(
            *sleeper.slept.lock().unwrap(),
            vec![15_000, 30_000, 60_000, 60_000, 60_000]
        );
    }

    /// chela#882 B4 (the Invariant): rate-limit retries are a SEPARATE
    /// budget from the model-level `max_attempts` (default 3) — 4
    /// rate-limited responses (more than `max_attempts`) still succeed on
    /// attempt 5, proving the generic model-retry gate never sees them.
    #[test]
    fn rate_limit_b4_retry_budget_is_not_shared_with_model_level_attempts() {
        let primary = ScriptedClient::new(
            "glm-5.3",
            vec![
                Err(rate_limited_err("429", None)),
                Err(rate_limited_err("429", None)),
                Err(rate_limited_err("429", None)),
                Err(rate_limited_err("429", None)),
                Ok(ok_outcome()),
            ],
        );
        let mut fb = wrapper(vec![primary.clone()], vec![1], RecordingSleeper::default())
            .with_jitter(Box::new(FixedJitter(1.0)));
        assert!(
            fb.stream(request()).is_ok(),
            "4 rate-limited attempts exceed max_attempts=3 but must still succeed — \
             the model-level budget never applies to a rate-limited error"
        );
        assert_eq!(primary.attempts(), 5);
    }

    /// chela#882 B5: a `Retry-After` hint under the cap is honored exactly,
    /// not replaced by the backoff schedule.
    #[test]
    fn rate_limit_b5_retry_after_is_honored_under_the_cap() {
        let sleeper = RecordingSleeper::default();
        let primary = ScriptedClient::new(
            "glm-5.3",
            vec![
                Err(rate_limited_err("429", Some(Duration::from_secs(10)))),
                Ok(ok_outcome()),
            ],
        );
        let mut fb = wrapper(vec![primary], vec![1], sleeper.clone());
        assert!(fb.stream(request()).is_ok());
        assert_eq!(*sleeper.slept.lock().unwrap(), vec![10_000]);
    }

    /// chela#882 B6: a `Retry-After` hint ABOVE `retry_after_max_secs` is
    /// capped, never waited on in full — an attacker- or bug-controlled
    /// header must not stall the process indefinitely.
    #[test]
    fn rate_limit_b6_retry_after_is_capped_at_configured_max() {
        let sleeper = RecordingSleeper::default();
        let primary = ScriptedClient::new(
            "glm-5.3",
            vec![
                Err(rate_limited_err("429", Some(Duration::from_secs(99_999)))),
                Ok(ok_outcome()),
            ],
        );
        let mut fb =
            wrapper(vec![primary], vec![1], sleeper.clone()).with_rate_limit_config(6, 15, 60, 30);
        assert!(fb.stream(request()).is_ok());
        assert_eq!(
            *sleeper.slept.lock().unwrap(),
            vec![30_000],
            "must cap at retry_after_max_secs (30s), not wait the full 99999s header"
        );
    }

    /// chela#907 C6: `Retry-After: 0` — [`crate::error::parse_retry_after`]
    /// returns `Duration::ZERO` for the literal `"0"` — must be floored to
    /// `RATE_LIMIT_MIN_WAIT` (1s), not retried in a tight zero-wait loop.
    #[test]
    fn retry_after_zero_is_floored_to_one_second() {
        let sleeper = RecordingSleeper::default();
        let primary = ScriptedClient::new(
            "glm-5.3",
            vec![
                Err(rate_limited_err("429", Some(Duration::ZERO))),
                Ok(ok_outcome()),
            ],
        );
        let mut fb = wrapper(vec![primary], vec![1], sleeper.clone());
        assert!(fb.stream(request()).is_ok());
        assert_eq!(
            *sleeper.slept.lock().unwrap(),
            vec![1_000],
            "Retry-After: 0 must be floored to 1s, not waited on as 0"
        );
    }

    /// chela#882 AC2 regression (C7): the 1s floor from chela#907 must NOT
    /// raise a real wait — `Retry-After: 7` still waits ~7s, not bumped up
    /// to `rate_limit_backoff_min_secs` (15s) or anything else above 7.
    #[test]
    fn retry_after_seven_still_waits_seven() {
        let sleeper = RecordingSleeper::default();
        let primary = ScriptedClient::new(
            "glm-5.3",
            vec![
                Err(rate_limited_err("429", Some(Duration::from_secs(7)))),
                Ok(ok_outcome()),
            ],
        );
        let mut fb = wrapper(vec![primary], vec![1], sleeper.clone());
        assert!(fb.stream(request()).is_ok());
        assert_eq!(
            *sleeper.slept.lock().unwrap(),
            vec![7_000],
            "AC2: Retry-After: 7 must still wait ~7s after the 1s-floor fix"
        );
    }

    /// chela#882 B8 regression: a model-level error that is NOT flagged
    /// rate-limited (plain 429 string, `RuntimeError::is_rate_limited() ==
    /// false`) must keep the pre-chela#882 behavior exactly — 3 attempts,
    /// 200ms/400ms backoff, no jitter, no concurrency permit involved. Also
    /// proves the two retry paths are mutually exclusive on one error.
    #[test]
    fn rate_limit_b8_regression_non_rate_limited_error_keeps_old_behavior() {
        let sleeper = RecordingSleeper::default();
        let primary = ScriptedClient::new("opus", ScriptedClient::exhausted_429());
        let mut fb = wrapper(vec![primary.clone()], vec![1], sleeper.clone())
            .with_jitter(Box::new(FixedJitter(1.0)));
        assert!(fb.stream(request()).is_err());
        assert_eq!(primary.attempts(), 3);
        assert_eq!(
            *sleeper.slept.lock().unwrap(),
            vec![200, 400],
            "an error without is_rate_limited() must use the OLD model-level \
             backoff, never the new rate-limit schedule"
        );
    }

    fn budget_client(
        budget: u64,
        outcomes: Vec<Result<StreamOutcome, RuntimeError>>,
    ) -> (FallbackApiClient, ScriptedClient, RecordingSleeper) {
        let sleeper = RecordingSleeper::default();
        let client = ScriptedClient::new("glm-5.3", outcomes);
        let fb = wrapper(vec![client.clone()], vec![1], sleeper.clone())
            .with_jitter(Box::new(FixedJitter(1.0)))
            .with_rate_limit_config(6, 1, 2, 120)
            .with_provider_call_budget(budget);
        (fb, client, sleeper)
    }

    /// agent-devops#1476 T1/B1: a `Retry-After` larger than what is left fails now, without sleeping.
    #[test]
    fn budget_retry_after_over_remaining_fails_without_sleeping() {
        let hint = Some(Duration::from_secs(90));
        let (mut fb, client, sleeper) = budget_client(30, vec![Err(rate_limited_err("429", hint))]);
        let error = fb.stream(request()).expect_err("must fail");
        assert!(error.is_provider_budget_exhausted(), "{error}");
        assert!(
            sleeper.slept.lock().unwrap().is_empty(),
            "no sleep may start"
        );
        let message = error.to_string();
        assert!(
            message.contains("attempts=1") && message.contains("spent=0s"),
            "{message}"
        );
        assert_eq!(client.attempts(), 1);
    }

    /// agent-devops#1476 T3/B3: success on the last retry that fits in the budget is Ok.
    #[test]
    fn budget_success_on_last_fitting_retry_is_ok() {
        let hint = Some(Duration::from_secs(5));
        let (mut fb, _client, sleeper) = budget_client(
            11,
            vec![
                Err(rate_limited_err("429", hint)),
                Err(rate_limited_err("429", hint)),
                Ok(ok_outcome()),
            ],
        );
        assert!(fb.stream(request()).is_ok());
        assert_eq!(*sleeper.slept.lock().unwrap(), vec![5_000, 5_000]);
    }

    /// agent-devops#1476: waits add up. Two 5 s waits fit in 12 s, the third does not, and the
    /// error carries the attempt count and the seconds spent.
    #[test]
    fn budget_accumulates_across_waits() {
        let hint = Some(Duration::from_secs(5));
        let (mut fb, client, sleeper) = budget_client(12, vec![Err(rate_limited_err("429", hint))]);
        let error = fb.stream(request()).expect_err("must fail");
        assert!(error.is_provider_budget_exhausted(), "{error}");
        assert_eq!(*sleeper.slept.lock().unwrap(), vec![5_000, 5_000]);
        let message = error.to_string();
        assert!(
            message.contains("attempts=3") && message.contains("spent=10s"),
            "{message}"
        );
        assert!(message.contains("budget=12s"), "{message}");
        assert_eq!(client.attempts(), 3);
    }

    /// agent-devops#1476 T9 (Invariant: an auth failure keeps its error class): at the default
    /// budget and the real 30/60/120 s ladder the 120 s wait does not fit, so the call ends at
    /// once with the ORIGINAL auth error (exit 3), never `provider_budget_exhausted`.
    #[test]
    fn budget_auth_wait_that_does_not_fit_keeps_the_auth_class() {
        assert_eq!(AUTH_BACKOFF_SECS, [30, 60, 120]);
        let (mut fb, client, sleeper) =
            budget_client(DEFAULT_PROVIDER_CALL_BUDGET_SECS, vec![auth_err()]);
        let error = fb.stream(request()).expect_err("must fail");
        assert!(error.is_auth_failure(), "{error}");
        assert!(!error.is_provider_budget_exhausted(), "{error}");
        assert_eq!(*sleeper.slept.lock().unwrap(), vec![30_000, 60_000]);
        assert_eq!(client.attempts(), 3);
    }

    /// agent-devops#1476 T10 (Invariant: wall time of every attempt counts toward `spent`): each
    /// failed attempt takes 40 s on the fake clock, with 1 s waits. 40+1+40+1+40 = 122 s, so the
    /// third wait cannot fit in 100 s. Deleting the `spent +=` line leaves spent at 2 s and the
    /// call runs on to `rate_limit_retries_exhausted`, so this goes red (checked by mutation).
    #[test]
    fn budget_counts_failed_attempt_time() {
        let hint = Some(Duration::from_secs(1));
        let clock = FakeClock::new();
        let sleeper = RecordingSleeper::default();
        let client = ScriptedClient::new("glm-5.3", vec![Err(rate_limited_err("429", hint))])
            .with_tick(&clock, Duration::from_secs(40));
        let mut fb = FallbackApiClient::new(
            "provider-0".to_string(),
            Box::new(client.clone()),
            client.name.clone(),
        )
        .with_sleeper(Box::new(sleeper.clone()))
        .with_jitter(Box::new(FixedJitter(1.0)))
        .with_rate_limit_config(6, 1, 2, 120)
        .with_provider_call_budget(100)
        .with_clock(Box::new(clock));
        let error = fb.stream(request()).expect_err("must fail");
        assert!(error.is_provider_budget_exhausted(), "{error}");
        let message = error.to_string();
        assert!(
            message.contains("attempts=3") && message.contains("spent=122s"),
            "{message}"
        );
        assert_eq!(*sleeper.slept.lock().unwrap(), vec![1_000, 1_000]);
        assert_eq!(client.attempts(), 3);
    }

    fn timed(
        budget: u64,
        clock: FakeClock,
        client: impl ApiClient + 'static,
    ) -> (FallbackApiClient, RecordingSleeper) {
        let sleeper = RecordingSleeper::default();
        let fb = FallbackApiClient::new("zai".into(), Box::new(client), "glm-5.3".into())
            .with_sleeper(Box::new(sleeper.clone()))
            .with_clock(Box::new(clock))
            .with_provider_call_budget(budget);
        (fb, sleeper)
    }

    fn assert_exhausted(error: &RuntimeError, attempts: &str, spent: &str) {
        assert!(error.is_provider_budget_exhausted(), "{error}");
        let message = error.to_string();
        assert!(
            message.contains(attempts) && message.contains(spent),
            "{message}"
        );
    }

    /// chela#1239 T2. No deadline sleeps 2s here: `FallbackApiClient` is not `Send`.
    #[test]
    fn hung_attempt_ends_inside_the_budget_as_budget_exhausted() {
        struct Hung {
            clock: FakeClock,
            deadline: Arc<Mutex<Option<std::time::Instant>>>,
        }
        impl ApiClient for Hung {
            fn stream(&mut self, _: ApiRequest) -> Result<StreamOutcome, RuntimeError> {
                let Some(deadline) = *self.deadline.lock().unwrap() else {
                    std::thread::sleep(Duration::from_secs(2));
                    return Err(RuntimeError::new("no attempt deadline was set"));
                };
                let now = self.clock.now();
                if deadline > now {
                    *self.clock.offset.lock().unwrap() += deadline.saturating_duration_since(now);
                }
                Err(RuntimeError::new(
                    "api returned 408 Request Timeout: no response headers before the attempt deadline",
                ))
            }
            fn set_attempt_deadline(&mut self, deadline: Option<std::time::Instant>) {
                *self.deadline.lock().unwrap() = deadline;
            }
        }
        let clock = FakeClock::new();
        let hung_clock = clock.clone();
        let (mut fb, sleeper) = timed(
            1,
            clock,
            Hung {
                clock: hung_clock,
                deadline: Arc::new(Mutex::new(None)),
            },
        );
        let started = std::time::Instant::now();
        let error = fb.stream(request()).expect_err("must fail");
        assert!(
            started.elapsed() < Duration::from_secs(1),
            "{:?}",
            started.elapsed()
        );
        assert_exhausted(&error, "attempts=1", "spent=1s");
        assert!(sleeper.slept.lock().unwrap().is_empty());
    }

    /// chela#1239 M-d: a permit wait is part of `spent`.
    #[test]
    fn permit_wait_counts_toward_the_budget() {
        use std::sync::atomic::{AtomicBool, Ordering};
        let clock = FakeClock::new();
        let registry = Arc::new(ConcurrencyRegistry::new());
        let holder = registry.acquire("k", 1, None).expect("permit");
        let release = Arc::new(AtomicBool::new(false));
        let flag = release.clone();
        let offset = clock.offset.clone();
        std::thread::spawn(move || {
            while !flag.load(Ordering::SeqCst) {
                std::thread::yield_now();
            }
            std::thread::sleep(Duration::from_millis(300));
            *offset.lock().unwrap() += Duration::from_millis(1500);
            drop(holder);
        });
        let client = ScriptedClient::new(
            "glm-5.3",
            vec![Err(rate_limited_err("429", Some(Duration::from_secs(1))))],
        )
        .with_concurrency_key("k");
        let (fb, sleeper) = timed(2, clock, client);
        let mut fb = fb
            .with_provider_concurrency(1)
            .with_concurrency_registry(registry)
            .with_jitter(Box::new(FixedJitter(1.0)));
        release.store(true, Ordering::SeqCst);
        let error = fb.stream(request()).expect_err("must fail");
        assert_exhausted(&error, "attempts=1", "spent=1s");
        assert!(
            sleeper.slept.lock().unwrap().is_empty(),
            "{:?}",
            sleeper.slept
        );
    }

    /// chela#1262: a permit held past the budget ends the call. The client is not
    /// `Send`, so the call stays on this thread and a timeout thread exits the
    /// process if the wait is unbounded (a revert hangs instead of failing).
    #[test]
    fn permit_wait_past_the_budget_is_budget_exhausted() {
        use std::sync::mpsc::{self, RecvTimeoutError};
        let registry = Arc::new(ConcurrencyRegistry::new());
        let held = Arc::clone(&registry);
        let (ready_tx, ready_rx) = mpsc::channel();
        let (release_tx, release_rx) = mpsc::channel::<()>();
        let holder = std::thread::spawn(move || {
            let permit = held.acquire("k", 1, None).expect("holder");
            ready_tx.send(()).expect("ready");
            let _ = release_rx.recv_timeout(Duration::from_secs(30));
            drop(permit);
        });
        ready_rx
            .recv_timeout(Duration::from_secs(2))
            .expect("holder did not acquire");
        let client =
            ScriptedClient::new("glm-5.3", vec![Ok(ok_outcome())]).with_concurrency_key("k");
        let (fb, _sleeper) = timed(1, FakeClock::new(), client.clone());
        let mut fb = fb
            .with_provider_concurrency(1)
            .with_concurrency_registry(registry);
        let (done_tx, done_rx) = mpsc::channel();
        let watcher =
            std::thread::spawn(move || match done_rx.recv_timeout(Duration::from_secs(3)) {
                Ok(()) | Err(RecvTimeoutError::Disconnected) => {}
                Err(RecvTimeoutError::Timeout) => {
                    eprintln!("permit wait was not bounded by the budget");
                    std::process::exit(101);
                }
            });
        let started = std::time::Instant::now();
        let error = fb.stream(request());
        let elapsed = started.elapsed();
        let _ = done_tx.send(());
        watcher.join().expect("watcher");
        let _ = release_tx.send(());
        holder.join().expect("holder");
        let error = error.expect_err("must fail");
        assert!(error.is_provider_budget_exhausted(), "{error}");
        assert!(
            elapsed < Duration::from_secs(1) + Duration::from_millis(750),
            "{elapsed:?}"
        );
        assert_eq!(client.attempts(), 0, "the call must not be attempted");
        assert_eq!(
            error.to_string(),
            "provider_budget_exhausted: attempts=0 spent=1s budget=1s on zai/glm-5.3; \
             last error: concurrency permit was still held at the attempt deadline"
        );
    }

    /// chela#1263 item 2: a permit wait that runs out after a failed attempt names that
    /// attempt's error, then the permit. The sleeper takes the only permit on the retry wait.
    #[test]
    fn permit_wait_after_a_failed_attempt_keeps_the_last_error() {
        struct GrabSleeper {
            registry: Arc<ConcurrencyRegistry>,
            held: Mutex<Option<ConcurrencyPermit>>,
        }
        impl Sleeper for GrabSleeper {
            fn sleep(&self, _millis: u64) {
                let mut held = self.held.lock().unwrap();
                if held.is_none() {
                    *held = Some(self.registry.acquire("k", 1, None).expect("permit"));
                }
            }
        }
        let registry = Arc::new(ConcurrencyRegistry::new());
        let client = ScriptedClient::new(
            "glm-5.3",
            vec![
                Err(rate_limited_err(
                    "429 slow down",
                    Some(Duration::from_secs(1)),
                )),
                Ok(ok_outcome()),
            ],
        )
        .with_concurrency_key("k");
        let (fb, _sleeper) = timed(2, FakeClock::new(), client.clone());
        let mut fb = fb
            .with_sleeper(Box::new(GrabSleeper {
                registry: Arc::clone(&registry),
                held: Mutex::new(None),
            }))
            .with_provider_concurrency(1)
            .with_concurrency_registry(registry);
        let error = fb.stream(request()).expect_err("must fail");
        assert_eq!(
            error.to_string(),
            "provider_budget_exhausted: attempts=1 spent=2s budget=2s on zai/glm-5.3; \
             last error: 429 slow down; then concurrency permit was still held at the attempt \
             deadline"
        );
        assert_eq!(client.attempts(), 1);
    }

    /// chela#1239 M-d: time inside `reload_credentials` counts toward the next auth wait.
    #[test]
    fn reload_time_counts_toward_the_budget() {
        let clock = FakeClock::new();
        let notes = Arc::new(Mutex::new(Vec::new()));
        let client = ScriptedClient::new("glm-5.3", vec![auth_err(), auth_err(), Ok(ok_outcome())])
            .with_reload_tick(&clock, Duration::from_secs(2));
        let (fb, sleeper) = timed(3, clock, client);
        let mut fb = fb.with_auth_backoff(vec![1, 1]);
        fb.notes = Some(notes.clone());
        let error = fb.stream(request()).expect_err("must fail");
        assert!(
            error.is_auth_failure() && !error.is_provider_budget_exhausted(),
            "{error}"
        );
        assert_eq!(*sleeper.slept.lock().unwrap(), vec![1_000]);
        assert!(notes
            .lock()
            .unwrap()
            .iter()
            .any(|line| line.contains("auth retry skipped")));
    }

    /// chela#1239: a rate-limit wait that does not fit prints no "retry in" line.
    #[test]
    fn rate_limit_over_budget_prints_no_retry_line() {
        let notes = Arc::new(Mutex::new(Vec::new()));
        let (mut fb, _client, sleeper) = budget_client(
            1,
            vec![Err(rate_limited_err("429", Some(Duration::from_secs(5))))],
        );
        fb.notes = Some(notes.clone());
        let error = fb.stream(request()).expect_err("must fail");
        assert!(error.is_provider_budget_exhausted(), "{error}");
        assert!(sleeper.slept.lock().unwrap().is_empty());
        assert!(!notes
            .lock()
            .unwrap()
            .iter()
            .any(|line| line.contains("rate limited")));
    }

    /// chela#1239 M-b: the 200 ms model backoff is refused when it does not fit.
    #[test]
    fn model_backoff_over_budget_is_refused() {
        let clock = FakeClock::new();
        let client = ScriptedClient::new("glm-5.3", ScriptedClient::exhausted_429())
            .with_tick(&clock, Duration::from_millis(900));
        let (mut fb, sleeper) = timed(1, clock, client.clone());
        let error = fb.stream(request()).expect_err("must fail");
        assert_exhausted(&error, "attempts=1", "spent=");
        assert!(
            sleeper.slept.lock().unwrap().is_empty(),
            "{:?}",
            sleeper.slept
        );
        assert_eq!(client.attempts(), 1);
    }

    /// agent-devops#1476 T11: the boundary is `spent + wait <= budget`. A wait that lands exactly
    /// on the budget is slept; one millisecond more is refused.
    #[test]
    fn budget_exact_fit_is_slept_and_one_ms_over_is_not() {
        let exact = Some(Duration::from_secs(5));
        let (fb, _client, sleeper) = budget_client(
            10,
            vec![
                Err(rate_limited_err("429", exact)),
                Err(rate_limited_err("429", exact)),
                Ok(ok_outcome()),
            ],
        );
        let mut fb = fb.with_clock(Box::new(FakeClock::new()));
        assert!(fb.stream(request()).is_ok());
        assert_eq!(*sleeper.slept.lock().unwrap(), vec![5_000, 5_000]);

        let over = Some(Duration::from_millis(5_001));
        let (fb, client, sleeper) = budget_client(
            10,
            vec![
                Err(rate_limited_err("429", over)),
                Err(rate_limited_err("429", over)),
                Ok(ok_outcome()),
            ],
        );
        let mut fb = fb.with_clock(Box::new(FakeClock::new()));
        let error = fb.stream(request()).expect_err("must fail");
        assert!(error.is_provider_budget_exhausted(), "{error}");
        assert_eq!(*sleeper.slept.lock().unwrap(), vec![5_001]);
        assert_eq!(client.attempts(), 2);
    }

    /// agent-devops#1476 T5/B5: a provider error that is not retried is returned unchanged, with no
    /// wait and no budget wrapping.
    #[test]
    fn budget_leaves_non_retried_errors_alone() {
        let (mut fb, client, sleeper) = budget_client(1, ScriptedClient::provider_down_502());
        let error = fb.stream(request()).expect_err("must fail");
        assert!(!error.is_provider_budget_exhausted());
        assert!(error.to_string().contains("502 Bad Gateway"), "{error}");
        assert!(sleeper.slept.lock().unwrap().is_empty());
        assert_eq!(client.attempts(), 1);
    }

    /// agent-devops#1476 T6/B6: the kernel's turn retry never sees this error as retryable.
    #[test]
    fn budget_error_is_not_transient() {
        let error = RuntimeError::provider_budget_exhausted("z.ai", "glm-5.3", 3, 90, 100, "429");
        assert!(!error.is_transient() && !error.is_rate_limited() && !error.is_auth_failure());
        assert_eq!(error.kind(), "provider_budget_exhausted");
    }

    /// agent-devops#1476 T7: the default budget is inside its configurable range and the kernel
    /// key's ceiling is the default, so a config can lower the budget but never raise it.
    #[test]
    fn budget_default_is_the_ceiling() {
        assert_eq!(DEFAULT_PROVIDER_CALL_BUDGET_SECS, 100);
        // The largest provider read timeout bounds the "486 s" claim: 3 x (100 + max) + 6 < 600.
        let max_read = [
            crate::client::READ_TIMEOUT,
            crate::responses_api::READ_TIMEOUT,
            crate::openai::READ_TIMEOUT,
        ]
        .into_iter()
        .max()
        .unwrap();
        assert!(
            3 * (DEFAULT_PROVIDER_CALL_BUDGET_SECS + max_read.as_secs()) + 6 < 600,
            "{max_read:?}"
        );
        let mut config =
            chela_kernel::ChelaConfig::defaults_in("/tmp/chela-providers-test-home-budget");
        let over = serde_json::json!({ "provider_call_budget_secs": DEFAULT_PROVIDER_CALL_BUDGET_SECS + 1 });
        assert!(config
            .apply_file(&over, &std::path::PathBuf::from("config.json"))
            .is_err());
    }

    /// chela#882: once the configured retry budget is exhausted, the error
    /// returned is `rate_limit_retries_exhausted` (terminal, L3 never
    /// retries it again — see conversation.rs's B11 test).
    #[test]
    fn rate_limit_retries_exhausted_returns_terminal_error() {
        let primary = ScriptedClient::new(
            "glm-5.3",
            vec![Err(rate_limited_err("429 try later", None))],
        );
        let mut fb = wrapper(vec![primary.clone()], vec![1], RecordingSleeper::default())
            .with_jitter(Box::new(FixedJitter(1.0)))
            .with_rate_limit_config(2, 1, 2, 10);
        let error = fb.stream(request()).expect_err("budget must exhaust");
        assert!(error.is_rate_limit_retries_exhausted());
        assert!(error.to_string().contains("429 try later"), "{error}");
        assert!(!is_retryable_error(&error), "{error}");
        assert!(
            !error.is_rate_limited(),
            "exhaustion is terminal, not retryable"
        );
        // 1 initial attempt + 2 retries = 3 calls before giving up.
        assert_eq!(primary.attempts(), 3);
    }

    /// chela#715: a rate-limit retry warning strips the whole colour sequence, not
    /// just its ESC byte, and still masks a secret split by that sequence.
    #[test]
    fn rate_limit_retry_note_strips_colour_sequences_and_masks_secrets() {
        const SECRET: &str = "QaSyntheticBlueCedar7174";
        let redactor = chela_context::redactor::SecretRedactor::new(
            &std::collections::HashMap::from([("MY_KEY".to_string(), SECRET.to_string())]),
        );
        let notes = Arc::new(Mutex::new(Vec::new()));
        let primary = ScriptedClient::new(
            "glm-5.3",
            vec![
                Err(rate_limited_err(
                    "\x1b[31mretry later\x1b[0m QaSynthetic\x1b[32mBlueCedar7174",
                    Some(Duration::from_secs(1)),
                )),
                Ok(ok_outcome()),
            ],
        );
        let mut fb = wrapper(vec![primary], vec![1], RecordingSleeper::default())
            .with_display_redactor(Arc::new(move |text| redactor.redact_for_display(text)));
        fb.notes = Some(notes.clone());
        assert!(fb.stream(request()).is_ok());
        let lines = notes.lock().unwrap();
        let note = lines
            .iter()
            .find(|line| line.contains("rate limited"))
            .expect("rate limit retry note");
        assert!(
            !note.contains("31m") && !note.contains("[0m") && !note.contains("[32"),
            "{note:?}"
        );
        assert!(!note.contains('\x1b'), "{note:?}");
        assert!(note.contains("retry later [REDACTED:MY_KEY]"), "{note:?}");
        assert!(!note.contains("BlueCedar"), "{note:?}");
    }

    #[test]
    fn error_detail_never_shows_more_than_the_plain_reading() {
        const KEY: &str = "QaSyntheticBlueCedar7174";
        const SPACED: &str = "Invented Spaced Value 5521";
        let redactor =
            chela_context::redactor::SecretRedactor::new(&std::collections::HashMap::from([
                ("MY_KEY".to_string(), KEY.to_string()),
                ("SPACED".to_string(), SPACED.to_string()),
            ]));
        let redact: Option<DisplayRedactor> =
            Some(Arc::new(move |text| redactor.redact_for_display(text)));
        const HIDDEN: &str = "error text hidden: a secret in it cannot be masked safely";
        for (sent, want) in [
            // An escape byte takes the next byte with it.
            ("429 Qa\x1bSyntheticBlueCedar7174", HIDDEN),
            // The rest of the value also stands, spread out, in another sequence.
            (
                "Qa\x1bSyntheticBlueCedar7174 \x1b]0;zQzazyznztzhzeztzizczBzlzuzezCzezdzazrz7z1z7z4\x07",
                HIDDEN,
            ),
            // Two values, each readable in one form only.
            (
                "Qa\x1bSyntheticBlueCedar7174 Invented \x1b[1mSpaced Value 5521",
                HIDDEN,
            ),
            (
                "401 QaSynthetic\x1b[32mBlueCedar7174",
                "401 [REDACTED:MY_KEY]",
            ),
            (
                "slow down\x07 QaSyntheticBlueCedar7174",
                "slow down [REDACTED:MY_KEY]",
            ),
            ("\x1b[31mretry later\x1b[0m", "retry later"),
            // A sequence elsewhere does not hide a text whose secret is masked.
            (
                "429 bad key QaSyntheticBlueCedar7174 \x1b[31mretry\x1b[0m please",
                "429 bad key [REDACTED:MY_KEY] retry please",
            ),
        ] {
            assert_eq!(error_detail(&redact, &sent), want, "{sent:?}");
        }
        let token = format!("ghp_{}", "F".repeat(36));
        for gap in ["\n", "\r", "\t"] {
            let shown = error_detail(&redact, &SPACED.replacen(' ', gap, 1));
            assert_eq!(shown, "[REDACTED:SPACED]", "{gap:?}");
            let shown = error_detail(&redact, &format!("QaSynthetic{gap}BlueCedar7174"));
            assert_eq!(shown, "[REDACTED:MY_KEY]", "{gap:?}");
            let shown = error_detail(&redact, &format!("{}{gap}{}", &token[..10], &token[10..]));
            assert_eq!(shown, "[REDACTED:github-token]", "{gap:?}");
        }
        assert_eq!(error_detail(&redact, &"429 slow\ndown"), "429 slow down");
        assert_eq!(
            error_detail(&redact, &format!("bad key {KEY}")),
            "bad key [REDACTED:MY_KEY]"
        );
    }

    #[test]
    fn final_errors_strip_colour_sequences_and_mask_secrets() {
        const SECRET: &str = "QaSyntheticBlueCedar7174";
        let redactor = chela_context::redactor::SecretRedactor::new(
            &std::collections::HashMap::from([("MY_KEY".to_string(), SECRET.to_string())]),
        );
        let redact: DisplayRedactor = Arc::new(move |text: &str| redactor.redact_for_display(text));
        for (head, auth) in [
            ("anthropic returned 401 Unauthorized", true),
            ("anthropic returned 403 Forbidden", true),
            ("anthropic returned 500 Internal Server Error", false),
            ("anthropic returned 502 Bad Gateway", false),
            ("anthropic returned 529 overloaded", false),
        ] {
            let message = format!("{head}: \x1b[31mdenied\x1b[0m QaSynthetic\x1b[32mBlueCedar7174");
            let error = if auth {
                RuntimeError::auth(message.clone())
            } else {
                RuntimeError::new(message.clone())
            };
            let client = ScriptedClient::new("m", vec![Err(error)]);
            let mut fb = wrapper(vec![client], vec![1], RecordingSleeper::default())
                .with_auth_backoff(Vec::new())
                .with_display_redactor(Arc::clone(&redact));
            let out = fb.stream(request()).expect_err("fails");
            let text = out.to_string();
            assert!(
                !text.contains("31m") && !text.contains("[0m") && !text.contains('\x1b'),
                "{head}: {text:?}"
            );
            assert!(text.contains("[REDACTED:MY_KEY]"), "{head}: {text:?}");
            assert!(!text.contains("BlueCedar"), "{head}: {text:?}");
            assert_eq!(out.classification_text(), message, "{head}");
            if auth {
                assert!(out.is_auth_failure(), "{head}");
            }
        }
    }

    #[test]
    fn budget_and_permit_texts_strip_colour_sequences_and_mask_secrets() {
        const SECRET: &str = "QaSyntheticBlueCedar7174";
        let redactor = chela_context::redactor::SecretRedactor::new(
            &std::collections::HashMap::from([("MY_KEY".to_string(), SECRET.to_string())]),
        );
        let redact: DisplayRedactor = Arc::new(move |text: &str| redactor.redact_for_display(text));
        let colored =
            "\x1b[31m429 context_\x1b[31mlength_exceeded\x1b[0m QaSynthetic\x1b[32mBlueCedar7174";
        let (fb, _client, _sleeper) = budget_client(
            1,
            vec![Err(rate_limited_err(colored, Some(Duration::from_secs(5))))],
        );
        let mut fb = fb.with_display_redactor(Arc::clone(&redact));
        let error = fb.stream(request()).expect_err("fails");
        assert!(error.is_provider_budget_exhausted(), "{error:?}");
        let text = error.to_string();
        assert!(
            !text.contains("31m") && !text.contains("[0m") && !text.contains('\x1b'),
            "{text:?}"
        );
        assert!(text.contains("context_length_exceeded"), "{text:?}");
        assert!(text.contains("[REDACTED:MY_KEY]"), "{text:?}");
        assert!(!text.contains("BlueCedar"), "{text:?}");
        assert!(
            !error.is_context_overflow(),
            "classifier saw the original text"
        );

        struct GrabSleeper {
            registry: Arc<ConcurrencyRegistry>,
            held: Mutex<Option<ConcurrencyPermit>>,
        }
        impl Sleeper for GrabSleeper {
            fn sleep(&self, _millis: u64) {
                let mut held = self.held.lock().unwrap();
                if held.is_none() {
                    *held = Some(self.registry.acquire("k", 1, None).expect("permit"));
                }
            }
        }
        let registry = Arc::new(ConcurrencyRegistry::new());
        let client = ScriptedClient::new(
            "glm-5.3",
            vec![
                Err(rate_limited_err(colored, Some(Duration::from_secs(1)))),
                Ok(ok_outcome()),
            ],
        )
        .with_concurrency_key("k");
        let (fb, _sleeper) = timed(2, FakeClock::new(), client.clone());
        let mut fb = fb
            .with_sleeper(Box::new(GrabSleeper {
                registry: Arc::clone(&registry),
                held: Mutex::new(None),
            }))
            .with_display_redactor(Arc::clone(&redact))
            .with_provider_concurrency(1)
            .with_concurrency_registry(registry);
        let error = fb.stream(request()).expect_err("must fail");
        let text = error.to_string();
        assert!(error.is_provider_budget_exhausted(), "{text:?}");
        assert!(
            !text.contains("31m") && !text.contains("[0m") && !text.contains('\x1b'),
            "{text:?}"
        );
        assert!(text.contains("[REDACTED:MY_KEY]"), "{text:?}");
        assert!(!text.contains("BlueCedar"), "{text:?}");
        assert!(
            text.contains("concurrency permit was still held"),
            "{text:?}"
        );
    }

    #[test]
    fn exhausted_rate_limit_masks_a_registered_value_before_the_cut() {
        const SECRET: &str = "InventedLongProviderValue0123456789";
        let redactor = chela_context::redactor::SecretRedactor::new(
            &std::collections::HashMap::from([("MY_KEY".to_string(), SECRET.to_string())]),
        );
        let client = ScriptedClient::new(
            "glm",
            vec![Err(rate_limited_err(
                &format!("429 {} {SECRET} {}", "x".repeat(189), "y".repeat(300)),
                None,
            ))],
        );
        let mut fb = wrapper(vec![client], vec![1], RecordingSleeper::default())
            .with_rate_limit_config(0, 1, 2, 10)
            .with_display_redactor(Arc::new(move |text| redactor.redact_for_display(text)));
        let error = fb.stream(request()).unwrap_err().to_string();
        assert!(error.contains("[REDACTED:MY_KEY]"), "{error}");
        assert!(!error.contains("Invented"), "{error}");
        assert!(error.chars().count() <= 280, "{error}");
    }

    /// chela#882 B9: the per-provider-key `ConcurrencyRegistry` never lets
    /// more than `max` permits for one key be held at once, even with many
    /// threads racing to acquire it concurrently.
    #[test]
    fn rate_limit_b9_concurrency_registry_caps_contention() {
        let registry = Arc::new(ConcurrencyRegistry::new());
        let max = 2u32;
        let current = Arc::new(AtomicU32::new(0));
        let peak = Arc::new(AtomicU32::new(0));
        let handles: Vec<_> = (0..8)
            .map(|_| {
                let registry = Arc::clone(&registry);
                let current = Arc::clone(&current);
                let peak = Arc::clone(&peak);
                thread::spawn(move || {
                    let _permit = registry.acquire("shared-key", max, None).expect("permit");
                    let now = current.fetch_add(1, Ordering::SeqCst) + 1;
                    peak.fetch_max(now, Ordering::SeqCst);
                    thread::sleep(Duration::from_millis(20));
                    current.fetch_sub(1, Ordering::SeqCst);
                })
            })
            .collect();
        for h in handles {
            h.join().expect("worker thread must not panic");
        }
        assert!(
            peak.load(Ordering::SeqCst) <= max,
            "observed {} permits held at once, cap is {max}",
            peak.load(Ordering::SeqCst)
        );
        assert_eq!(registry.in_flight("shared-key"), 0, "all permits released");
    }

    /// chela#882 B10: the concurrency permit is released BEFORE the
    /// rate-limit backoff sleep begins — a waiting caller for the same key
    /// must never be blocked behind a sleeping one.
    ///
    /// chela#904 review: the original version of this test only probed
    /// `in_flight` during the sleep and asserted `0` — which holds
    /// trivially whenever `concurrency_key()` resolves to `None` (no
    /// permit is ever acquired, so nothing is ever "in flight" to begin
    /// with). That made the test pass even while `impl ApiClient for
    /// Box<dyn ApiClient>` (chela-kernel conversation.rs) silently dropped
    /// `concurrency_key` and always returned the trait default instead of
    /// forwarding to the real client — the exact bug `try_active` hits,
    /// since its `client` field is typed `Box<dyn ApiClient>`. This
    /// version drives the keyed client through an explicit
    /// `Box<dyn ApiClient>` (matching `try_active`'s call site) and also
    /// probes `in_flight` from *inside* `stream()`, so it fails unless a
    /// permit was actually held during the call — not just absent during
    /// the sleep.
    #[test]
    fn rate_limit_b10_permit_released_before_backoff_sleep() {
        /// Probes the registry's `in_flight` count at the moment of sleep.
        #[derive(Clone)]
        struct ProbeSleeper {
            registry: Arc<ConcurrencyRegistry>,
            key: String,
            probed: Arc<Mutex<Vec<u32>>>,
        }
        impl Sleeper for ProbeSleeper {
            fn sleep(&self, _millis: u64) {
                self.probed
                    .lock()
                    .unwrap()
                    .push(self.registry.in_flight(&self.key));
            }
        }

        let registry = Arc::new(ConcurrencyRegistry::new());
        let probed_at_sleep = Arc::new(Mutex::new(Vec::new()));
        let probed_at_stream = Arc::new(Mutex::new(Vec::new()));
        let probe_sleeper = ProbeSleeper {
            registry: Arc::clone(&registry),
            key: "probe-key".to_string(),
            probed: Arc::clone(&probed_at_sleep),
        };
        let primary = ScriptedClient::new(
            "glm-5.3",
            vec![Err(rate_limited_err("429", None)), Ok(ok_outcome())],
        )
        .with_concurrency_key("probe-key")
        .with_stream_probe(
            Arc::clone(&registry),
            "probe-key",
            Arc::clone(&probed_at_stream),
        );
        // chela#904 review (round 2): the `stream_probe` assertion below is
        // what proves the fix — it reads `in_flight` from inside `stream()`
        // through this exact `Box<dyn ApiClient>`, the same static type
        // `try_active` holds via `ModelEntry.client`. `boxed`'s explicit type
        // annotation itself changes nothing: `FallbackApiClient::new`'s
        // `client` parameter was already typed `Box<dyn ApiClient>` even in
        // round 1, before this bug was found.
        let boxed: Box<dyn ApiClient> = Box::new(primary);
        let mut fb = FallbackApiClient::new("provider-0".to_string(), boxed, "glm-5.3".to_string())
            .with_sleeper(Box::new(probe_sleeper))
            .with_concurrency_registry(registry)
            .with_provider_concurrency(1);
        assert!(fb.stream(request()).is_ok());
        assert_eq!(
            *probed_at_stream.lock().unwrap(),
            vec![1, 1],
            "a permit for the key must be held during BOTH stream() calls — \
             proves concurrency_key() reaches the real client through \
             Box<dyn ApiClient>, not just the ApiClient trait default"
        );
        assert_eq!(
            *probed_at_sleep.lock().unwrap(),
            vec![0],
            "the permit held during the failed stream() call must already be \
             released by the time the backoff sleep starts"
        );
    }

    /// chela#882 B12: a rate-limited retry never switches model — even with
    /// a second candidate available, only the active model is ever called.
    #[test]
    fn rate_limit_b12_never_switches_model() {
        let primary = ScriptedClient::new(
            "glm-5.3",
            vec![Err(rate_limited_err("429", None)), Ok(ok_outcome())],
        );
        let secondary = ScriptedClient::new("glm-5.3-backup", vec![Ok(ok_outcome())]);
        let mut fb = wrapper(
            vec![primary.clone(), secondary.clone()],
            vec![2],
            RecordingSleeper::default(),
        )
        .with_jitter(Box::new(FixedJitter(1.0)));
        assert!(fb.stream(request()).is_ok());
        assert_eq!(primary.attempts(), 2, "retried on the primary");
        assert_eq!(secondary.attempts(), 0, "the backup must never be called");
        assert_eq!(fb.active_model_name(), "glm-5.3", "active model unchanged");
    }

    #[test]
    fn fallback_non_retryable_immediate() {
        // F13: 403 returns at once — 1 attempt, no switch (chela#627).
        let opus = ScriptedClient::new("opus", vec![Err(err("status: 403 forbidden"))]);
        let sonnet = ScriptedClient::new("sonnet", vec![Ok(ok_outcome())]);
        let glm = ScriptedClient::new("glm", vec![Ok(ok_outcome())]);
        let mut fb = wrapper(
            vec![opus.clone(), sonnet.clone(), glm.clone()],
            vec![2, 1],
            RecordingSleeper::default(),
        );
        let error = fb.stream(request()).expect_err("403 must surface");
        assert!(error.to_string().contains("403"));
        assert_eq!(opus.attempts(), 1);
        assert_eq!(sonnet.attempts(), 0);
        assert_eq!(glm.attempts(), 0);
    }

    // ── chela#627: no automatic failover; auth backs off on the same model ──

    fn auth_err() -> Result<StreamOutcome, RuntimeError> {
        Err(RuntimeError::auth("zai returned 401 Unauthorized"))
    }

    #[test]
    fn auth_failure_retries_same_model_with_30_60_120_backoff() {
        let sleeper = RecordingSleeper::default();
        let glm = ScriptedClient::new(
            "glm",
            vec![auth_err(), auth_err(), auth_err(), Ok(ok_outcome())],
        );
        let gpt = ScriptedClient::new("gpt", vec![Ok(ok_outcome())]);
        let mut fb = wrapper(vec![glm.clone(), gpt.clone()], vec![1, 1], sleeper.clone());
        assert!(fb.stream(request()).is_ok(), "the 3rd auth retry recovers");
        assert_eq!(
            *sleeper.slept.lock().unwrap(),
            vec![30_000, 60_000, 120_000]
        );
        assert_eq!((glm.attempts(), gpt.attempts()), (4, 0));
    }

    /// chela#1378 fix r1 (F4): the auth-retry stderr diagnostic redacts a registered
    /// secret echoed by the provider body, and leaves a non-secret value unchanged.
    #[test]
    fn auth_retry_note_redacts_a_registered_secret_value() {
        let redactor =
            chela_context::redactor::SecretRedactor::new(&std::collections::HashMap::from([(
                "MY_KEY".to_string(),
                "QaSyntheticBlueCedar7174".to_string(),
            )]));
        let notes = Arc::new(Mutex::new(Vec::new()));
        let client = ScriptedClient::new(
            "glm",
            vec![
                Err(RuntimeError::auth("401 echo: QaSyntheticBlueCedar7174")),
                Ok(ok_outcome()),
            ],
        );
        let mut fb = wrapper(vec![client], vec![1], RecordingSleeper::default())
            .with_auth_backoff(vec![1])
            .with_display_redactor(Arc::new(move |text: &str| {
                redactor.redact_for_display(text)
            }));
        fb.notes = Some(notes.clone());
        assert!(fb.stream(request()).is_ok(), "the auth retry recovers");
        let lines = notes.lock().unwrap();
        let retry = lines
            .iter()
            .find(|line| line.contains("auth failed"))
            .expect("auth retry note");
        assert!(retry.contains("[REDACTED:MY_KEY]"), "{retry}");
        assert!(!retry.contains("QaSyntheticBlueCedar7174"), "{retry}");
    }

    /// chela#1378 fix r1 (F4): a non-secret provider body stays byte-identical.
    #[test]
    fn auth_retry_note_leaves_a_non_secret_value_unchanged() {
        let redactor =
            chela_context::redactor::SecretRedactor::new(&std::collections::HashMap::from([(
                "MY_KEY".to_string(),
                "QaSyntheticBlueCedar7174".to_string(),
            )]));
        let notes = Arc::new(Mutex::new(Vec::new()));
        let client = ScriptedClient::new(
            "glm",
            vec![
                Err(RuntimeError::auth("401 echo: QaOrdinaryBlueMaple7174")),
                Ok(ok_outcome()),
            ],
        );
        let mut fb = wrapper(vec![client], vec![1], RecordingSleeper::default())
            .with_auth_backoff(vec![1])
            .with_display_redactor(Arc::new(move |text: &str| {
                redactor.redact_for_display(text)
            }));
        fb.notes = Some(notes.clone());
        assert!(fb.stream(request()).is_ok(), "the auth retry recovers");
        let lines = notes.lock().unwrap();
        let retry = lines
            .iter()
            .find(|line| line.contains("auth failed"))
            .expect("auth retry note");
        assert!(retry.contains("QaOrdinaryBlueMaple7174"), "{retry}");
    }

    #[test]
    fn auth_failure_exhausts_backoff_and_returns_auth_error() {
        let sleeper = RecordingSleeper::default();
        let glm = ScriptedClient::new("glm", vec![auth_err()]);
        let gpt = ScriptedClient::new("gpt", vec![Ok(ok_outcome())]);
        let mut fb = wrapper(vec![glm.clone(), gpt.clone()], vec![1, 1], sleeper.clone());
        let error = fb.stream(request()).expect_err("auth never recovers");
        assert!(error.is_auth_failure(), "auth flag must survive: {error}");
        assert_eq!(sleeper.slept.lock().unwrap().len(), 3);
        assert_eq!((glm.attempts(), gpt.attempts()), (4, 0));
    }

    #[test]
    fn auth_retry_reloads_credentials_before_each_attempt() {
        let glm = ScriptedClient::new("glm", vec![auth_err()]);
        glm.fail_reload("still bad");
        let mut fb = wrapper(vec![glm.clone()], vec![1], RecordingSleeper::default());
        assert!(fb.stream(request()).is_err());
        assert_eq!(
            glm.reloads(),
            3,
            "a failing reload is warned, retries continue"
        );
    }

    #[test]
    fn credits_exhausted_does_not_retry_or_switch_paid_models() {
        let error = RuntimeError::credits_exhausted("anthropic", "service unavailable");
        assert!(matches!(classify(&error), Class::NonRetryable));
        let active = ScriptedClient::new("claude-sonnet-5", vec![Err(error)]);
        let other = ScriptedClient::new("gpt-5.5", vec![Ok(ok_outcome())]);
        let sleeper = RecordingSleeper::default();
        let mut fb = wrapper(
            vec![active.clone(), other.clone()],
            vec![1, 1],
            sleeper.clone(),
        );
        assert!(fb.stream(request()).unwrap_err().is_credits_exhausted());
        assert_eq!((active.attempts(), other.attempts()), (1, 0));
        assert_eq!(fb.active_model(), Some("claude-sonnet-5"));
        assert!(sleeper.slept.lock().unwrap().is_empty());
    }

    #[test]
    fn no_automatic_failover_on_provider_down() {
        let glm = ScriptedClient::new("glm", ScriptedClient::provider_down_502());
        let gpt = ScriptedClient::new("gpt", vec![Ok(ok_outcome())]);
        let sleeper = RecordingSleeper::default();
        let mut fb = wrapper(vec![glm.clone(), gpt.clone()], vec![1, 1], sleeper.clone());
        let error = fb.stream(request()).expect_err("502 surfaces");
        assert!(error.to_string().contains("502"));
        assert_eq!((glm.attempts(), gpt.attempts()), (1, 0));
        assert!(sleeper.slept.lock().unwrap().is_empty());
        assert_eq!(fb.active_model(), Some("glm"));
    }

    #[test]
    fn no_automatic_failover_on_429() {
        let glm = ScriptedClient::new("glm", ScriptedClient::exhausted_429());
        let sonnet = ScriptedClient::new("sonnet", vec![Ok(ok_outcome())]);
        let gpt = ScriptedClient::new("gpt", vec![Ok(ok_outcome())]);
        let mut fb = wrapper(
            vec![glm.clone(), sonnet.clone(), gpt.clone()],
            vec![2, 1],
            RecordingSleeper::default(),
        );
        assert!(fb.stream(request()).is_err());
        assert_eq!(
            (glm.attempts(), sonnet.attempts(), gpt.attempts()),
            (3, 0, 0)
        );
        assert_eq!(fb.active_model(), Some("glm"));
    }

    /// chela#767 (นุด 2026-10-31, restoring the #627 decision): a quota-exhaustion
    /// 429 is a 429 like any other — it never moves the active model, and the next
    /// turn calls the same model again (no session-long mark). #714 had switched
    /// here and left trex/mako stuck on a dead fallback.
    #[test]
    fn quota_exhaustion_429_never_switches_and_next_turn_reprobes() {
        let quota = || {
            Err(err(
                "zai returned 429 Too Many Requests: \
                 {\"error\":{\"code\":\"1308\",\"message\":\"Usage limit reached for 5 hour\"}}",
            ))
        };
        let glm = ScriptedClient::new("glm", vec![quota(), quota(), quota(), Ok(ok_outcome())]);
        let codex = ScriptedClient::new("codex", vec![Ok(ok_outcome())]);
        let sonnet = ScriptedClient::new("sonnet", vec![Ok(ok_outcome())]);
        let mut fb = wrapper(
            vec![glm.clone(), codex.clone(), sonnet.clone()],
            vec![1, 1, 1],
            RecordingSleeper::default(),
        );
        let turn1 = fb
            .stream(request())
            .expect_err("turn 1 fails on the primary");
        assert!(
            turn1.to_string().contains("1308"),
            "the provider's quota body reaches the caller: {turn1}"
        );
        assert_eq!(fb.active_model(), Some("glm"));
        assert!(fb.stream(request()).is_ok(), "turn 2 re-probes the primary");
        assert_eq!(
            (glm.attempts(), codex.attempts(), sonnet.attempts()),
            (4, 0, 0),
            "no fallback candidate is ever called"
        );
        assert_eq!(fb.active_model(), Some("glm"));
    }

    #[test]
    fn model_gone_does_not_move_position() {
        let glm = ScriptedClient::new("glm", vec![Ok(ok_outcome())]);
        let gpt = ScriptedClient::new("gpt", vec![Err(err("status: 404 model does not exist"))]);
        let mut fb = wrapper(
            vec![glm.clone(), gpt.clone()],
            vec![1, 1],
            RecordingSleeper::default(),
        );
        fb.set_active(1, 0).expect("switch to gpt");
        assert!(fb.stream(request()).is_err());
        assert!(fb.stream(request()).is_err(), "still on gpt next turn");
        assert_eq!((glm.attempts(), gpt.attempts()), (0, 2));
    }

    #[test]
    fn manual_switch_survives_reset_conversation() {
        let glm = ScriptedClient::new("glm", vec![Ok(ok_outcome())]);
        let gpt = ScriptedClient::new("gpt", vec![Ok(ok_outcome())]);
        let mut fb = wrapper(
            vec![glm.clone(), gpt.clone()],
            vec![1, 1],
            RecordingSleeper::default(),
        );
        fb.set_active(1, 0).expect("switch to gpt");
        fb.reset_conversation().expect("reset");
        assert_eq!(
            (*glm.resets.lock().unwrap(), *gpt.resets.lock().unwrap()),
            (1, 1)
        );
        assert!(fb.stream(request()).is_ok());
        assert_eq!((glm.attempts(), gpt.attempts()), (0, 1));
    }

    #[test]
    fn ping_context_reaches_manually_switched_model() {
        let glm = ScriptedClient::new("glm", vec![Ok(ok_outcome())]);
        let gpt = ScriptedClient::new("gpt", vec![Ok(ok_outcome())]);
        let mut fb = wrapper(
            vec![glm.clone(), gpt.clone()],
            vec![1, 1],
            RecordingSleeper::default(),
        );
        fb.set_active(1, 0).expect("switch to gpt");
        fb.set_ping_context(PingContext {
            caller: "psak".to_string(),
            tmux_target: Some("cw-1".to_string()),
            reply_path: "/tmp/reply".to_string(),
        });
        assert!(fb.stream(request()).is_ok());
        assert_eq!(gpt.ping_callers(), vec!["psak".to_string()]);
        assert!(glm.ping_callers().is_empty());
    }

    #[test]
    fn delegation_context_reaches_active_client() {
        let opus = ScriptedClient::new("opus", vec![Ok(ok_outcome())]);
        let mut fb = wrapper(vec![opus.clone()], vec![1], RecordingSleeper::default());
        fb.set_delegation_context(Some(chela_context::DelegationInfo {
            caller: "psak".to_string(),
            caller_tmux: None,
            reply_path: None,
            task_id: None,
            issue: None,
            repo: None,
            ping_form: true,
        }));
        assert!(fb.stream(request()).is_ok());
        fb.reset_conversation().expect("reset");
        assert!(fb.stream(request()).is_ok());
        assert_eq!(
            *opus.delegations.lock().unwrap(),
            vec!["psak".to_string(), "<none>".to_string()]
        );
    }

    #[test]
    fn switch_model_reloads_credentials_on_new_active() {
        let glm = ScriptedClient::new("glm", vec![Ok(ok_outcome())]);
        let gpt = ScriptedClient::new("gpt", vec![Ok(ok_outcome())]);
        gpt.fail_reload("expired");
        let mut fb = wrapper(
            vec![glm.clone(), gpt.clone()],
            vec![1, 1],
            RecordingSleeper::default(),
        );
        let boxed: &mut dyn ApiClient = &mut fb;
        assert_eq!(
            boxed.switch_model(1, 0),
            Ok("gpt".to_string()),
            "reload failure is a warning"
        );
        assert_eq!((glm.reloads(), gpt.reloads()), (0, 1));
        assert_eq!(boxed.active_model(), Some("gpt"));
    }

    #[test]
    fn fallback_task_state_context_reaches_active_client() {
        // chela#285 review H1: the kernel pushes task state every turn; the
        // wrapper must forward it so a wrapped agent/ primary does not run
        // its bridge task tools against `None`.
        let opus = ScriptedClient::new("opus", vec![Ok(ok_outcome())]);
        let mut fb = wrapper(vec![opus.clone()], vec![1], RecordingSleeper::default());
        fb.set_task_state_context(Some(TaskState::new("ship it")));
        assert!(fb.stream(request()).is_ok());
        assert_eq!(opus.recorded_task_goals(), vec!["ship it".to_string()]);
    }

    /// chela#553: the per-turn sections the runtime announces reach the active client behind the
    /// wrapper (an `agent/` primary keeps them out of its spawn prompt), and only that client.
    /// Mutant: do not forward `set_turn_sections` (the trait default drops it).
    #[test]
    fn fallback_turn_sections_reach_only_the_active_client() {
        let opus = ScriptedClient::new("opus", vec![Ok(ok_outcome())]);
        let gpt = ScriptedClient::new("gpt", vec![Ok(ok_outcome())]);
        let mut fb = wrapper(
            vec![opus.clone(), gpt.clone()],
            vec![1, 1],
            RecordingSleeper::default(),
        );
        fb.set_turn_sections(vec!["recall".to_string()]);
        assert!(fb.stream(request()).is_ok());
        assert_eq!(
            *opus.turn_sections.lock().unwrap(),
            vec![vec!["recall".to_string()]]
        );
        assert!(gpt.turn_sections.lock().unwrap().is_empty());
    }

    #[test]
    fn task_state_and_budget_reach_only_the_switched_model() {
        // chela#639 review: after /model, the turn's state and budget go to
        // the NEW active client only, and its bridge update flows back.
        let glm = ScriptedClient::new("glm", vec![Ok(ok_outcome())]);
        let gpt = ScriptedClient::new("gpt", vec![Ok(ok_outcome())]);
        let mut fb = wrapper(
            vec![glm.clone(), gpt.clone()],
            vec![1, 1],
            RecordingSleeper::default(),
        );
        fb.set_active(1, 0).expect("switch to gpt");
        fb.set_task_state_context(Some(TaskState::new("ship it")));
        fb.set_budget_spent(42);
        gpt.stage_update("mutated on gpt");
        glm.stage_update("must stay unread");
        assert!(fb.stream(request()).is_ok());
        assert_eq!(gpt.recorded_task_goals(), vec!["ship it".to_string()]);
        assert_eq!(*gpt.budgets.lock().unwrap(), vec![42]);
        assert!(glm.recorded_task_goals().is_empty());
        assert!(glm.budgets.lock().unwrap().is_empty());
        let update = fb.take_task_state_update().expect("gpt's update");
        assert_eq!(update.goal, "mutated on gpt");
    }

    // ── chela#639 review: auth/quick-retry counter edge cases ──

    #[test]
    fn mixed_429_and_auth_use_independent_counters() {
        let sleeper = RecordingSleeper::default();
        let script = vec![
            Err(err("status: 429 slow down")),
            auth_err(),
            Err(err("status: 429 slow down")),
            Ok(ok_outcome()),
        ];
        let glm = ScriptedClient::new("glm", script);
        let mut fb = wrapper(vec![glm.clone()], vec![1], sleeper.clone());
        assert!(
            fb.stream(request()).is_ok(),
            "the auth wait must not eat the 429 budget"
        );
        assert_eq!(*sleeper.slept.lock().unwrap(), vec![200, 30_000, 400]);
        assert_eq!(glm.attempts(), 4);

        // Auth first, then 429 until the quick budget runs out: the 429 wins,
        // and its error (not an auth error) surfaces.
        let sleeper = RecordingSleeper::default();
        let script = vec![auth_err(), Err(err("status: 429 slow down"))];
        let glm = ScriptedClient::new("glm", script);
        let mut fb = wrapper(vec![glm.clone()], vec![1], sleeper.clone());
        let error = fb.stream(request()).expect_err("429 exhausts");
        assert!(!error.is_auth_failure(), "{error}");
        assert_eq!(*sleeper.slept.lock().unwrap(), vec![30_000, 200, 400]);
        assert_eq!(glm.attempts(), 4);
    }

    #[test]
    fn auth_recovery_stops_the_backoff_early() {
        for (failures, expected) in [(1, vec![30_000]), (2, vec![30_000, 60_000])] {
            let sleeper = RecordingSleeper::default();
            let mut script: Vec<_> = (0..failures).map(|_| auth_err()).collect();
            script.push(Ok(ok_outcome()));
            let glm = ScriptedClient::new("glm", script);
            let mut fb = wrapper(vec![glm.clone()], vec![1], sleeper.clone());
            assert!(fb.stream(request()).is_ok());
            assert_eq!(*sleeper.slept.lock().unwrap(), expected);
            assert_eq!(glm.reloads(), failures);
        }
    }

    #[test]
    fn auth_backoff_restarts_every_turn() {
        let sleeper = RecordingSleeper::default();
        let glm = ScriptedClient::new("glm", vec![auth_err()]);
        let mut fb = wrapper(vec![glm.clone()], vec![1], sleeper.clone());
        assert!(fb.stream(request()).is_err());
        assert!(fb.stream(request()).is_err());
        let expected = [30_000, 60_000, 120_000].repeat(2);
        assert_eq!(*sleeper.slept.lock().unwrap(), expected);
    }

    #[test]
    fn auth_retry_ending_on_another_class_returns_that_error() {
        // [auth, 502]: the 502 surfaces at once with its own classification.
        let sleeper = RecordingSleeper::default();
        let glm = ScriptedClient::new(
            "glm",
            vec![
                auth_err(),
                Err(RuntimeError::transient("zai returned 502 Bad Gateway")),
            ],
        );
        let mut fb = wrapper(vec![glm.clone()], vec![1], sleeper.clone());
        let error = fb.stream(request()).expect_err("502 surfaces");
        assert!(error.is_transient() && !error.is_auth_failure(), "{error}");
        assert_eq!(*sleeper.slept.lock().unwrap(), vec![30_000]);
        // [auth, 400]: a non-retryable error after an auth retry also surfaces as-is.
        let glm = ScriptedClient::new("glm", vec![auth_err(), Err(err("status: 400 bad request"))]);
        let mut fb = wrapper(vec![glm.clone()], vec![1], RecordingSleeper::default());
        let error = fb.stream(request()).expect_err("400 surfaces");
        assert!(error.to_string().contains("400") && !error.is_auth_failure());
        assert_eq!(glm.attempts(), 2);
    }

    #[test]
    fn auth_retry_order_is_rollback_sleep_reload_stream() {
        let sleeper = RecordingSleeper::default();
        let mut glm = ScriptedClient::new("glm", vec![auth_err(), Ok(ok_outcome())]);
        glm.log = Arc::clone(&sleeper.log);
        let mut fb = wrapper(vec![glm], vec![1], sleeper.clone());
        assert!(fb.stream(request()).is_ok());
        assert_eq!(
            *sleeper.log.lock().unwrap(),
            vec!["stream", "rollback", "sleep 30000", "reload", "stream"]
        );
    }

    #[test]
    fn quick_retry_rolls_the_client_back_before_each_retry() {
        let glm = ScriptedClient::new("glm", ScriptedClient::exhausted_429());
        let mut fb = wrapper(vec![glm.clone()], vec![1], RecordingSleeper::default());
        assert!(fb.stream(request()).is_err());
        assert_eq!(*glm.rollbacks.lock().unwrap(), 2, "3 attempts = 2 retries");
    }

    /// chela#869 R1: each retried attempt that failed mid-stream surfaces as a failed call
    /// named with its candidate's model, so the runtime can count all three.
    #[test]
    fn failed_attempts_surface_as_calls_named_with_their_model() {
        struct FailsMidStream(usize);
        impl ApiClient for FailsMidStream {
            fn stream(&mut self, _request: ApiRequest) -> Result<StreamOutcome, RuntimeError> {
                self.0 += 1;
                // A retried error, so the fallback makes all three attempts; each one
                // reported usage before failing (as `message_start` does).
                Err(err("status: 429 too many requests"))
            }
            /// The first attempt saw a `message_delta` (complete usage); the retries failed
            /// after `message_start` alone, so the client reports them usage-missing (R2 I1).
            /// This fake states what the Anthropic client reports, so the test covers only
            /// the fallback's draining and naming and the `Spend::add` aggregation, not the
            /// client's `message_delta` rule (`interrupt_drops_a_stalled_provider_stream_at_once`
            /// and the bin's `failed_attempts_after_the_stream_opened_are_counted_calls` do).
            fn take_failed_calls(&mut self) -> Vec<FailedCall> {
                let usage = Some(chela_context::TokenUsage {
                    input_tokens: 100,
                    output_tokens: 10,
                    ..Default::default()
                });
                (0..std::mem::take(&mut self.0))
                    .map(|i| FailedCall {
                        model: None,
                        usage: usage.filter(|_| i == 0),
                        flat: false,
                    })
                    .collect()
            }
        }
        let mut fb = FallbackApiClient::new(
            "anthropic".to_string(),
            Box::new(FailsMidStream(0)),
            "claude-opus-5".to_string(),
        )
        .with_sleeper(Box::new(RecordingSleeper::default()));
        assert!(fb.stream(request()).is_err());
        let calls = fb.take_failed_calls();
        assert_eq!(calls.len(), 3, "every attempt was sent: {calls:?}");
        assert!(calls
            .iter()
            .all(|c| c.model.as_deref() == Some("claude-opus-5")));
        // The usage-missing attempts stay usage-missing through the fallback, so the spend
        // they add is partial: priced for one call, unknown for two — never exact.
        let mut spend = chela_context::Spend::default();
        for call in &calls {
            spend.add(call.usage, call.model.as_deref(), None);
        }
        assert_eq!(
            (spend.calls, spend.priced_calls(), spend.usage_missing_calls),
            (3, 1, 2),
            "{calls:?}"
        );
        assert!(
            spend.known_usd().is_some_and(|usd| usd > 0.0),
            "partial, not unknown"
        );
        assert!(fb.take_failed_calls().is_empty(), "drained");
    }

    /// chela#1192 K1: records one `stream_live` call's sink traffic.
    #[derive(Default)]
    struct RecSink(Vec<String>);
    impl LiveSink for RecSink {
        fn agent_live(&self) -> bool {
            true
        }
        fn agent_event(&mut self, event: AgentLiveEvent<'_>) {
            if let AgentLiveEvent::ToolCall { id, .. } = event {
                self.0.push(format!("tool:{id}"));
            }
        }
        fn delta(&mut self, text: &str) {
            self.0.push(format!("d:{text}"));
        }
        fn discard(&mut self) {
            self.0.push("discard".to_string());
        }
    }

    /// A client whose attempts are scripted `(text, ok)`: text goes to the sink first.
    struct Flaky(Vec<(&'static str, bool)>);
    impl ApiClient for Flaky {
        fn stream(&mut self, request: ApiRequest) -> Result<StreamOutcome, RuntimeError> {
            self.stream_live(request, &mut NoLiveSink)
        }
        fn stream_live(
            &mut self,
            _request: ApiRequest,
            sink: &mut dyn LiveSink,
        ) -> Result<StreamOutcome, RuntimeError> {
            let (text, ok) = self.0.remove(0);
            if text == "tool" && sink.agent_live() {
                sink.agent_event(AgentLiveEvent::ToolCall {
                    id: if ok { "second" } else { "first" },
                    name: "bash",
                    input: "{}",
                });
            } else if !text.is_empty() {
                sink.delta(text);
            }
            if ok {
                Ok(StreamOutcome {
                    events: Vec::new(),
                    provider_finished: true,
                })
            } else {
                Err(err("status: 429 too many requests"))
            }
        }
    }

    fn flaky_fb(script: Vec<(&'static str, bool)>) -> FallbackApiClient {
        FallbackApiClient::new(
            "anthropic".to_string(),
            Box::new(Flaky(script)),
            "claude-opus-5".to_string(),
        )
        .with_sleeper(Box::new(RecordingSleeper::default()))
    }

    fn live(fb: &mut FallbackApiClient) -> (bool, Vec<String>) {
        let mut sink = RecSink::default();
        (fb.stream_live(request(), &mut sink).is_ok(), sink.0)
    }

    #[test]
    fn live_tool_only_retry_discards_attempt_and_forwards_next_call() {
        let (ok, events) = live(&mut flaky_fb(vec![("tool", false), ("tool", true)]));
        assert!(ok);
        assert_eq!(events, ["tool:first", "discard", "tool:second"]);
        assert!(!is_retryable_error(&RuntimeError::policy_blocked(
            "terminal",
            "status: 429 too many requests",
        )));
    }

    /// chela#1192 K1 (#1201 item 3): the discard goes out BEFORE the retry wait, not after it,
    /// so the consumer does not show an abandoned attempt's preview for the whole backoff.
    #[test]
    fn live_discard_precedes_the_retry_wait() {
        #[derive(Clone)]
        struct Shared(Arc<Mutex<Vec<String>>>);
        impl LiveSink for Shared {
            fn delta(&mut self, text: &str) {
                self.0.lock().unwrap().push(format!("d:{text}"));
            }
            fn discard(&mut self) {
                self.0.lock().unwrap().push("discard".to_string());
            }
        }
        struct LogSleeper(Arc<Mutex<Vec<String>>>);
        impl Sleeper for LogSleeper {
            fn sleep(&self, millis: u64) {
                self.0.lock().unwrap().push(format!("sleep {millis}"));
            }
        }
        let log = Arc::new(Mutex::new(Vec::new()));
        let mut fb = FallbackApiClient::new(
            "anthropic".to_string(),
            Box::new(Flaky(vec![("a", false), ("b", true)])),
            "claude-opus-5".to_string(),
        )
        .with_sleeper(Box::new(LogSleeper(log.clone())));
        let mut sink = Shared(log.clone());
        assert!(fb.stream_live(request(), &mut sink).is_ok());
        let seen = log.lock().unwrap().clone();
        assert_eq!(seen.len(), 4, "{seen:?}");
        assert_eq!(seen[..3], ["d:a", "discard", "sleep 200"], "{seen:?}");
        assert_eq!(seen[3], "d:b");
    }

    /// A client whose attempts are scripted `(text, error)`: `None` is a success.
    struct FlakyErr(Vec<(&'static str, Option<RuntimeError>)>);
    impl ApiClient for FlakyErr {
        fn stream(&mut self, request: ApiRequest) -> Result<StreamOutcome, RuntimeError> {
            self.stream_live(request, &mut NoLiveSink)
        }
        fn stream_live(
            &mut self,
            _request: ApiRequest,
            sink: &mut dyn LiveSink,
        ) -> Result<StreamOutcome, RuntimeError> {
            let (text, error) = self.0.remove(0);
            sink.delta(text);
            match error {
                Some(error) => Err(error),
                None => Ok(StreamOutcome {
                    events: Vec::new(),
                    provider_finished: true,
                }),
            }
        }
    }

    /// One `stream_live` over `script`; the sink and the sleeper write one ordered log.
    fn live_retry_log(
        script: Vec<(&'static str, Option<RuntimeError>)>,
        auth_backoff: Vec<u64>,
    ) -> Vec<String> {
        struct Shared(Arc<Mutex<Vec<String>>>);
        impl LiveSink for Shared {
            fn delta(&mut self, text: &str) {
                self.0.lock().unwrap().push(format!("d:{text}"));
            }
            fn discard(&mut self) {
                self.0.lock().unwrap().push("discard".to_string());
            }
        }
        struct LogSleeper(Arc<Mutex<Vec<String>>>);
        impl Sleeper for LogSleeper {
            fn sleep(&self, millis: u64) {
                self.0.lock().unwrap().push(format!("sleep {millis}"));
            }
        }
        let log = Arc::new(Mutex::new(Vec::new()));
        let mut fb = FallbackApiClient::new(
            "zai".to_string(),
            Box::new(FlakyErr(script)),
            "glm-5.3".to_string(),
        )
        .with_sleeper(Box::new(LogSleeper(log.clone())))
        .with_auth_backoff(auth_backoff);
        let ok = fb.stream_live(request(), &mut Shared(log.clone())).is_ok();
        assert!(ok, "the retry must succeed: {:?}", log.lock().unwrap());
        let seen = log.lock().unwrap().clone();
        seen
    }

    /// chela#1209 M3 / #1201 comment 2: the auth ladder discards before its wait.
    #[test]
    fn live_auth_retry_discards_before_the_wait() {
        let seen = live_retry_log(
            vec![
                (
                    "a",
                    Some(RuntimeError::auth("zai returned 401 Unauthorized")),
                ),
                ("b", None),
            ],
            vec![1],
        );
        assert_eq!(seen, ["d:a", "discard", "sleep 1000", "d:b"]);
    }

    /// chela#1209 M3 / #1201 comment 2: a rate-limit retry discards before its wait.
    #[test]
    fn live_rate_limit_retry_discards_before_the_wait() {
        let seen = live_retry_log(
            vec![
                (
                    "a",
                    Some(RuntimeError::rate_limited(
                        "429 slow down",
                        Some(Duration::from_secs(2)),
                    )),
                ),
                ("b", None),
            ],
            vec![1],
        );
        assert_eq!(seen, ["d:a", "discard", "sleep 2000", "d:b"]);
    }

    fn flaky_budget(secs: u64, sleeper: RecordingSleeper) -> FallbackApiClient {
        FallbackApiClient::new(
            "anthropic".into(),
            Box::new(Flaky(vec![("a", false), ("b", true)])),
            "claude-opus-5".into(),
        )
        .with_sleeper(Box::new(sleeper))
        .with_provider_call_budget(secs)
    }

    /// chela#1239 T4: a delta then a model error discards before the budget decision.
    #[test]
    fn live_discard_precedes_a_budget_refusal() {
        let sleeper = RecordingSleeper::default();
        let mut fits = flaky_budget(1, sleeper.clone());
        let mut sink = RecSink::default();
        assert!(fits.stream_live(request(), &mut sink).is_ok());
        assert_eq!(sink.0, ["d:a", "discard", "d:b"]);
        assert_eq!(*sleeper.slept.lock().unwrap(), vec![200]);
        let mut refused = flaky_budget(0, RecordingSleeper::default());
        let mut sink = RecSink::default();
        let error = refused
            .stream_live(request(), &mut sink)
            .expect_err("budget");
        assert!(error.is_provider_budget_exhausted(), "{error}");
        assert_eq!(sink.0, ["d:a", "discard"]);
    }

    /// chela#1192 K1 B26/B27: a retry after an attempt handed text out calls `discard` once,
    /// between the attempts' deltas; a retry before any text calls none.
    #[test]
    fn live_retry_after_text_discards_once_between_attempts() {
        let (ok, seen) = live(&mut flaky_fb(vec![("first ", false), ("second", true)]));
        assert!(ok);
        assert_eq!(seen, ["d:first ", "discard", "d:second"]);
        let (ok, seen) = live(&mut flaky_fb(vec![("", false), ("second", true)]));
        assert!(ok);
        assert_eq!(
            seen,
            ["d:second"],
            "B27: no text before the retry, no discard"
        );
        let (ok, seen) = live(&mut flaky_fb(vec![("a", false), ("", false), ("b", true)]));
        assert!(ok);
        assert_eq!(
            seen,
            ["d:a", "discard", "d:b"],
            "a second retry with no text of its own discards nothing more"
        );
    }

    /// chela#1192 K1 (R1 Medium): a client that retracts its own attempt (the Anthropic client
    /// does, before its non-streaming retry) and then fails retryably: exactly one discard.
    #[test]
    fn live_abandon_then_a_retryable_failure_discards_once() {
        struct SelfDiscard(u32);
        impl ApiClient for SelfDiscard {
            fn stream(&mut self, request: ApiRequest) -> Result<StreamOutcome, RuntimeError> {
                self.stream_live(request, &mut NoLiveSink)
            }
            fn stream_live(
                &mut self,
                _request: ApiRequest,
                sink: &mut dyn LiveSink,
            ) -> Result<StreamOutcome, RuntimeError> {
                self.0 += 1;
                if self.0 == 1 {
                    sink.delta("a");
                    sink.discard();
                    return Err(err("status: 429 too many requests"));
                }
                sink.delta("b");
                Ok(StreamOutcome {
                    events: Vec::new(),
                    provider_finished: true,
                })
            }
        }
        let mut fb = FallbackApiClient::new(
            "anthropic".to_string(),
            Box::new(SelfDiscard(0)),
            "claude-opus-5".to_string(),
        )
        .with_sleeper(Box::new(RecordingSleeper::default()));
        let (ok, seen) = live(&mut fb);
        assert!(ok);
        assert_eq!(seen, ["d:a", "discard", "d:b"], "one discard, not two");
    }

    /// chela#1192 K1 (R1 Medium): a non-retryable error after a delta returns the error and the
    /// fallback sends NO discard of its own; the kernel's `on_text_stream_end(false)` retracts
    /// the preview of a call that ends in error.
    #[test]
    fn live_terminal_error_after_text_is_left_to_the_kernel() {
        struct Terminal;
        impl ApiClient for Terminal {
            fn stream(&mut self, request: ApiRequest) -> Result<StreamOutcome, RuntimeError> {
                self.stream_live(request, &mut NoLiveSink)
            }
            fn stream_live(
                &mut self,
                _request: ApiRequest,
                sink: &mut dyn LiveSink,
            ) -> Result<StreamOutcome, RuntimeError> {
                sink.delta("x");
                Err(err("status: 400 bad request"))
            }
        }
        let mut fb = FallbackApiClient::new(
            "anthropic".to_string(),
            Box::new(Terminal),
            "claude-opus-5".to_string(),
        )
        .with_sleeper(Box::new(RecordingSleeper::default()));
        let (ok, seen) = live(&mut fb);
        assert!(!ok);
        assert_eq!(seen, ["d:x"]);
    }

    /// chela#1192 K1 B29: text, then retries exhausted: each abandoned attempt is discarded; the
    /// last attempt's text is left for the kernel's `on_text_stream_end(false)` to retract.
    #[test]
    fn live_retries_exhausted_after_text_ends_in_error() {
        let (ok, seen) = live(&mut flaky_fb(vec![
            ("a", false),
            ("b", false),
            ("c", false),
        ]));
        assert!(!ok);
        assert_eq!(seen, ["d:a", "discard", "d:b", "discard", "d:c"]);
    }

    /// chela#1192 K1 B25/B30: nothing about live text outlives its call: a non-live `stream()`
    /// that retried after text, and an earlier retried `stream_live`, leave the next call clean.
    #[test]
    fn live_state_does_not_outlive_the_call() {
        let mut fb = flaky_fb(vec![
            ("x", false),
            ("x", true), // stream(): retried after text, no sink
            ("p", false),
            ("p", true),     // stream_live #1: retried
            ("clean", true), // stream_live #2
        ]);
        assert!(fb.stream(request()).is_ok());
        let (_, first) = live(&mut fb);
        assert_eq!(first, ["d:p", "discard", "d:p"]);
        let (ok, second) = live(&mut fb);
        assert!(ok);
        assert_eq!(second, ["d:clean"], "no discard, nothing truncated");
    }

    #[test]
    fn custom_auth_backoff_schedule_is_used() {
        let sleeper = RecordingSleeper::default();
        let glm = ScriptedClient::new("glm", vec![auth_err()]);
        let mut fb =
            wrapper(vec![glm.clone()], vec![1], sleeper.clone()).with_auth_backoff(vec![0, 0]);
        assert!(fb.stream(request()).expect_err("auth").is_auth_failure());
        assert_eq!(*sleeper.slept.lock().unwrap(), vec![0, 0]);
        assert_eq!(glm.attempts(), 3);
        let glm = ScriptedClient::new("glm", vec![auth_err()]);
        let mut fb = wrapper(vec![glm.clone()], vec![1], RecordingSleeper::default())
            .with_auth_backoff(Vec::new());
        assert!(fb.stream(request()).is_err());
        assert_eq!(glm.attempts(), 1, "empty schedule = no auth retry");
    }

    #[test]
    fn auth_backoff_override_applies_or_keeps_default() {
        let run = |raw: Option<&str>| {
            let sleeper = RecordingSleeper::default();
            let glm = ScriptedClient::new("glm", vec![auth_err()]);
            let mut fb = wrapper(vec![glm], vec![1], sleeper.clone())
                .with_auth_backoff_override(raw.map(str::to_string));
            let _ = fb.stream(request());
            let slept = sleeper.slept.lock().unwrap().clone();
            slept
        };
        assert_eq!(run(None), vec![30_000, 60_000, 120_000]);
        assert_eq!(run(Some("0,0")), vec![0, 0]);
        assert_eq!(
            run(Some("bogus")),
            vec![30_000, 60_000, 120_000],
            "invalid keeps default"
        );
    }

    // ── chela#927: token_expired fails fast when a reload cannot help ──

    fn expired_err() -> Result<StreamOutcome, RuntimeError> {
        Err(RuntimeError::auth_token_expired(
            "codex returned 401 Unauthorized (token_expired)",
        ))
    }

    /// B1 + B5: the server says `token_expired` (whatever the stored expiry
    /// claims) and the reload hands back the SAME credential — one wait,
    /// one reload, then the auth error, instead of 30+60+120 s.
    #[test]
    fn token_expired_with_unchanged_credential_fails_after_first_wait() {
        let sleeper = RecordingSleeper::default();
        let codex = ScriptedClient::new("chatgpt-codex/gpt-5.5", vec![expired_err()])
            .with_credential("fp-a", None);
        let mut fb = wrapper(vec![codex.clone()], vec![1], sleeper.clone());
        let error = fb.stream(request()).expect_err("cannot recover");
        assert!(
            error.is_auth_failure() && error.is_auth_token_expired(),
            "{error}"
        );
        assert_eq!(error.kind(), "provider");
        // AC5: the returned error (not stderr) says why and what to run.
        let text = error.to_string();
        assert!(text.contains("reloaded credential is unchanged"), "{text}");
        assert!(text.contains("run `chela login codex`"), "{text}");
        assert_eq!(*sleeper.slept.lock().unwrap(), vec![30_000]);
        assert_eq!((codex.attempts(), codex.reloads()), (1, 1));
    }

    /// chela#1110: the remediation names the login that fits the provider, so an Anthropic
    /// subscription is not told to run the Codex login.
    #[test]
    fn unchanged_credential_hint_names_the_providers_own_login() {
        for (model, wanted, unwanted) in [
            ("claude-sonnet-5", "run `chela login`", "chela login codex"),
            (
                "chatgpt-codex/gpt-5.5",
                "run `chela login codex`",
                "run `chela login`",
            ),
            (
                "grok-sub/grok-4.7",
                "run `chela login grok`",
                "run `chela login codex`",
            ),
        ] {
            let client =
                ScriptedClient::new(model, vec![expired_err()]).with_credential("fp-a", None);
            let mut fb = wrapper(vec![client], vec![1], RecordingSleeper::default());
            let text = fb
                .stream(request())
                .expect_err("cannot recover")
                .to_string();
            assert!(text.contains(wanted), "{model}: {text}");
            assert!(!text.contains(unwanted), "{model}: {text}");
        }
    }

    /// Pin: expired → reload changes → retry → expired → reload unchanged → fail fast.
    #[test]
    fn token_expired_fails_fast_once_a_later_reload_is_unchanged() {
        let sleeper = RecordingSleeper::default();
        let codex =
            ScriptedClient::new("chatgpt-codex/gpt-5.5", vec![expired_err(), expired_err()])
                .with_credential("fp-a", Some("fp-b"));
        let mut fb = wrapper(vec![codex.clone()], vec![1], sleeper.clone());
        let error = fb.stream(request()).expect_err("cannot recover");
        assert!(
            error.to_string().contains("run `chela login codex`"),
            "{error}"
        );
        assert_eq!(*sleeper.slept.lock().unwrap(), vec![30_000, 60_000]);
        assert_eq!((codex.attempts(), codex.reloads()), (2, 2));
    }

    /// B2: another process refreshed the token during the wait — the reload
    /// changes the fingerprint, so the retry happens and succeeds.
    #[test]
    fn token_expired_recovers_when_reload_changes_the_credential() {
        let sleeper = RecordingSleeper::default();
        let codex = ScriptedClient::new("codex", vec![expired_err(), Ok(ok_outcome())])
            .with_credential("fp-a", Some("fp-b"));
        let mut fb = wrapper(vec![codex.clone()], vec![1], sleeper.clone());
        assert!(fb.stream(request()).is_ok());
        assert_eq!(*sleeper.slept.lock().unwrap(), vec![30_000]);
        assert_eq!(codex.attempts(), 2);
    }

    /// B3: a 401 that is NOT `token_expired` keeps the full backoff, even
    /// with an unchanged fingerprint. A failed reload also keeps it.
    #[test]
    fn non_token_expired_auth_keeps_full_backoff() {
        let sleeper = RecordingSleeper::default();
        let codex = ScriptedClient::new("codex", vec![auth_err()]).with_credential("fp-a", None);
        let mut fb = wrapper(vec![codex.clone()], vec![1], sleeper.clone());
        assert!(fb.stream(request()).expect_err("auth").is_auth_failure());
        assert_eq!(
            *sleeper.slept.lock().unwrap(),
            vec![30_000, 60_000, 120_000]
        );
        assert_eq!(codex.attempts(), 4);

        let sleeper = RecordingSleeper::default();
        let codex = ScriptedClient::new("chatgpt-codex/gpt-5.5", vec![expired_err()])
            .with_credential("fp-a", None);
        codex.fail_reload("store unreadable");
        let mut fb = wrapper(vec![codex.clone()], vec![1], sleeper.clone());
        assert!(fb.stream(request()).is_err());
        assert_eq!(
            sleeper.slept.lock().unwrap().len(),
            3,
            "failed reload ≠ unchanged"
        );
    }

    /// B4: the `CHELA_AUTH_BACKOFF_SECS` override sets the one wait.
    #[test]
    fn token_expired_honours_backoff_override() {
        let sleeper = RecordingSleeper::default();
        let codex = ScriptedClient::new("chatgpt-codex/gpt-5.5", vec![expired_err()])
            .with_credential("fp-a", None);
        let mut fb = wrapper(vec![codex.clone()], vec![1], sleeper.clone())
            .with_auth_backoff_override(Some("0,0".to_string()));
        assert!(fb
            .stream(request())
            .expect_err("auth")
            .is_auth_token_expired());
        assert_eq!(*sleeper.slept.lock().unwrap(), vec![0]);
        assert_eq!(codex.attempts(), 1);
    }

    /// B6: no fingerprint (a client that does not report one) — unchanged
    /// behaviour, the full schedule runs.
    #[test]
    fn token_expired_without_fingerprint_keeps_full_backoff() {
        let sleeper = RecordingSleeper::default();
        let codex = ScriptedClient::new("codex", vec![expired_err()]);
        let mut fb = wrapper(vec![codex.clone()], vec![1], sleeper.clone());
        assert!(fb.stream(request()).is_err());
        assert_eq!(
            *sleeper.slept.lock().unwrap(),
            vec![30_000, 60_000, 120_000]
        );
        assert_eq!(codex.attempts(), 4);
    }

    #[test]
    fn parse_auth_backoff_accepts_and_rejects() {
        assert_eq!(parse_auth_backoff("0,0,0"), Ok(vec![0, 0, 0]));
        assert_eq!(parse_auth_backoff(" 1, 2 "), Ok(vec![1, 2]));
        assert_eq!(parse_auth_backoff("0"), Ok(vec![0]));
        // chela#639 review r2: blank values never silently disable retries.
        for bad in [
            "",
            " ",
            "30,,60",
            "1,",
            "x",
            "1,-2",
            "601",
            "1,1,1,1,1,1",
            "1.5",
        ] {
            assert!(parse_auth_backoff(bad).is_err(), "{bad} must be rejected");
        }
    }

    #[test]
    fn fallback_task_state_update_flows_back_from_active_client() {
        // The bridge's mutation must survive the wrapper: `take` on the
        // wrapper must reach the ACTIVE client's pending update, exactly once.
        let opus = ScriptedClient::new("opus", vec![Ok(ok_outcome())]);
        let mut fb = wrapper(vec![opus.clone()], vec![1], RecordingSleeper::default());
        opus.stage_update("mutated in bridge");
        assert!(fb.stream(request()).is_ok());
        let update = fb.take_task_state_update().expect("update must flow back");
        assert_eq!(update.goal, "mutated in bridge");
        // Take is destructive — a second take must not resurrect it.
        assert!(fb.take_task_state_update().is_none());
    }

    #[test]
    fn fallback_forwards_bridge_replies_once_even_on_error() {
        struct Bridge(Vec<String>);
        impl ApiClient for Bridge {
            fn stream(&mut self, _: ApiRequest) -> Result<StreamOutcome, RuntimeError> {
                self.0.extend(["first".to_string(), "second".to_string()]);
                Err(RuntimeError::new("provider failed after reading mail"))
            }

            fn take_awaited_replies(&mut self) -> Vec<String> {
                std::mem::take(&mut self.0)
            }
        }
        let mut fallback = FallbackApiClient::new(
            "agent".into(),
            Box::new(Bridge(Vec::new())),
            "agent/test".into(),
        );
        assert!(fallback.stream(request()).is_err());
        fallback.add_model_runtime(Box::new(Bridge(Vec::new())), "another/model".into());
        let active = fallback.groups.len() - 1;
        fallback.set_active(active, 0).unwrap();
        assert_eq!(fallback.take_awaited_replies(), ["first", "second"]);
        assert!(fallback.take_awaited_replies().is_empty());
    }

    #[test]
    fn fallback_task_state_update_returns_none_when_no_bridge_mutated() {
        // The default (pre-fix) behaviour for direct-API clients: None.
        let opus = ScriptedClient::new("opus", vec![Ok(ok_outcome())]);
        let mut fb = wrapper(vec![opus], vec![1], RecordingSleeper::default());
        assert!(fb.stream(request()).is_ok());
        assert!(fb.take_task_state_update().is_none());
    }

    #[test]
    fn fallback_reset_clears_task_state_context() {
        // reset_conversation must drop the stored task state with the ping
        // context — stale state must not survive into a new conversation.
        let opus = ScriptedClient::new("opus", vec![Ok(ok_outcome())]);
        let mut fb = wrapper(vec![opus.clone()], vec![1], RecordingSleeper::default());
        fb.set_task_state_context(Some(TaskState::new("old goal")));
        fb.reset_conversation().expect("reset");
        fb.set_task_state_context(None);
        assert!(fb.stream(request()).is_ok());
        assert_eq!(opus.recorded_task_goals(), vec!["<none>".to_string()]);
    }

    #[test]
    fn fallback_clear_ping_context_reaches_inner_clients() {
        // Turn-boundary clear must not leave stale routing on any candidate.
        let opus = ScriptedClient::new("opus", vec![Ok(ok_outcome())]);
        let sonnet = ScriptedClient::new("sonnet", vec![Ok(ok_outcome())]);
        let mut fb = wrapper(
            vec![opus.clone(), sonnet.clone()],
            vec![2],
            RecordingSleeper::default(),
        );
        fb.set_ping_context(PingContext {
            caller: "a".to_string(),
            tmux_target: None,
            reply_path: "/tmp/a".to_string(),
        });
        fb.clear_ping_context();
        assert!(opus.ping_callers().is_empty());
        assert!(sonnet.ping_callers().is_empty());
    }

    // ── classification table (R6 #28, F16) ──

    fn class_of(message: &str) -> &'static str {
        let error = err(message);
        if !is_retryable_error(&error) {
            "non-retryable"
        } else if is_provider_error(&error) {
            "provider"
        } else {
            "model"
        }
    }

    #[test]
    fn provider_error_classification_table() {
        let provider = [
            "status: 500",
            "status: 502",
            "status: 503",
            "status: 504",
            "status: 520",
            "status: 522",
            "status: 524",
            "status: 529",
            "anthropic api returned 502 Bad Gateway: upstream",
            "http error: error sending request for url (https://x)",
            "http error: error sending request for url (https://x): untrusted TLS certificate (UnknownIssuer) \u{2014} a network proxy may be intercepting TLS; trust its root CA in the system store or set CHELA_CA_BUNDLE to a PEM file",
            "http error: error sending request for url (https://x): client error (Connect): tcp connect error: Connection refused (os error 61)",
            "connection refused",
            "connection reset by peer",
            "broken pipe",
            "dns error: resolve failed",
            "bad gateway",
            "service unavailable",
        ];
        let model = [
            "status: 429",
            "status: 408",
            "rate limit exceeded",
            "too many requests",
            "overloaded_error",
            "at capacity",
        ];
        let non_retryable = [
            "status: 400",
            "status: 401",
            "status: 403",
            "status: 404",
            "content policy violation",
            "model refusal",
            "json error: expected value",
            "assistant stream produced no content",
        ];
        for case in provider {
            assert_eq!(class_of(case), "provider", "case: {case}");
        }
        for case in model {
            assert_eq!(class_of(case), "model", "case: {case}");
        }
        for case in non_retryable {
            assert_eq!(class_of(case), "non-retryable", "case: {case}");
        }
    }

    #[test]
    fn retryable_network_errors() {
        for case in [
            "http error: error sending request for url",
            "http error: error sending request for url (https://x): untrusted TLS certificate (UnknownIssuer) \u{2014} a network proxy may be intercepting TLS; trust its root CA in the system store or set CHELA_CA_BUNDLE to a PEM file",
            "connection refused (os error 111)",
            "dns resolution failure",
            "operation timed out",
        ] {
            assert!(is_retryable_error(&err(case)), "case: {case}");
        }
    }

    #[test]
    fn retryable_5xx_429() {
        for code in ["500", "502", "503", "504", "429", "408"] {
            assert!(
                is_retryable_error(&err(&format!("status: {code}"))),
                "status {code} must be retryable"
            );
        }
    }

    #[test]
    fn non_retryable_4xx() {
        for code in ["400", "401", "403", "404"] {
            assert!(
                !is_retryable_error(&err(&format!("status: {code}"))),
                "status {code} must not retry"
            );
        }
        // The auth-flagged variant is non-retryable whatever the message.
        assert!(!is_retryable_error(&RuntimeError::auth("token rejected")));
    }

    #[test]
    fn non_retryable_content_refusal() {
        for case in ["content policy", "request was refused", "json parse error"] {
            assert!(!is_retryable_error(&err(case)), "case: {case}");
        }
    }

    #[test]
    fn non_retryable_context_length_exceeded_despite_502_wrapper() {
        // chela#472: the Responses API wraps context_length_exceeded in a 502
        // "bad gateway". Without the REQUEST_ERROR_PHRASES check, "bad gateway"
        // matches PROVIDER_PHRASES and the error is treated as provider-down.
        let error_msg = "anthropic api returned 502 Bad Gateway \
            (responses_stream_error): error (context_length_exceeded): \
            Your input exceeds the context window of this model.";
        assert!(
            !is_retryable_error(&err(error_msg)),
            "context_length_exceeded must be NonRetryable, not Provider"
        );
        assert!(
            !is_provider_error(&err(error_msg)),
            "context_length_exceeded must not be classified as provider-wide"
        );
    }

    #[test]
    fn non_retryable_context_length_variants() {
        for case in [
            "context_length_exceeded",
            "error: context length exceeded",
            "Your input exceeds the context window of this model",
            "maximum context length is 1000000 tokens",
        ] {
            assert!(
                !is_retryable_error(&err(case)),
                "case must be NonRetryable: {case}"
            );
        }
    }

    #[test]
    fn non_retryable_text_containing_502() {
        // R4 #17: a bare number in body text is not a status context.
        assert!(!is_retryable_error(&err(
            "parse error: token 502 in body is not a status"
        )));
        assert!(!is_provider_error(&err("parse error: token 502 in body")));
    }

    // ── group planning (R6 #29) ──

    #[test]
    fn primary_merged_into_provider_group() {
        let specs = vec![
            ("anthropic".to_string(), vec!["sonnet".to_string()]),
            ("zai".to_string(), vec!["glm-5.2".to_string()]),
            ("codex".to_string(), vec!["gpt-5.5".to_string()]),
        ];
        let groups = plan_provider_groups("claude-opus-4-6", &specs);
        assert_eq!(
            groups,
            vec![
                (
                    "anthropic".to_string(),
                    vec!["claude-opus-4-6".to_string(), "claude-sonnet-5".to_string(),]
                ),
                ("zai".to_string(), vec!["glm-5.2".to_string()]),
                ("codex".to_string(), vec!["gpt-5.5".to_string()]),
            ]
        );
    }

    #[test]
    fn duplicate_models_dedup_across_primary_and_specs() {
        let specs = vec![(
            "anthropic".to_string(),
            vec![
                "opus".to_string(), // == primary after normalization
                "sonnet".to_string(),
                "sonnet".to_string(), // literal duplicate
            ],
        )];
        let groups = plan_provider_groups("claude-opus-5", &specs);
        assert_eq!(
            groups,
            vec![(
                "anthropic".to_string(),
                vec!["claude-opus-5".to_string(), "claude-sonnet-5".to_string(),]
            )]
        );
    }

    #[test]
    fn repeated_provider_specs_merge_into_one_group() {
        let specs = vec![
            ("zai".to_string(), vec!["glm-5.2".to_string()]),
            ("zai".to_string(), vec!["glm-5.5".to_string()]),
        ];
        let groups = plan_provider_groups("claude-sonnet-5", &specs);
        assert_eq!(
            groups,
            vec![
                ("anthropic".to_string(), vec!["claude-sonnet-5".to_string()]),
                (
                    "zai".to_string(),
                    vec!["glm-5.2".to_string(), "glm-5.5".to_string()]
                ),
            ]
        );
    }

    #[test]
    fn normalize_model_name_maps_short_aliases() {
        // Pinned to the current generation: an alias must never resolve to a stale id
        // (a subagent asked for "opus" and got claude-opus-4-6).
        assert_eq!(normalize_model_name("opus"), "claude-opus-5");
        assert_eq!(normalize_model_name(" opus "), "claude-opus-5");
        assert_eq!(normalize_model_name("sonnet"), "claude-sonnet-5");
        assert_eq!(normalize_model_name("haiku"), "claude-haiku-4-5");
        assert_eq!(normalize_model_name("glm-5.2"), "glm-5.2");
    }

    #[test]
    fn reload_credentials_reaches_all_clients_best_effort() {
        let a = ScriptedClient::new("a", vec![Ok(ok_outcome())]);
        let b = ScriptedClient::new("b", vec![Ok(ok_outcome())]);
        b.fail_reload("expired");
        let c = ScriptedClient::new("c", vec![Ok(ok_outcome())]);
        let mut fb = wrapper(
            vec![a.clone(), b.clone(), c.clone()],
            vec![1, 1, 1],
            RecordingSleeper::default(),
        );

        fb.reload_credentials()
            .expect("one successful reload is enough");

        assert_eq!(a.reloads(), 1);
        assert_eq!(b.reloads(), 1);
        assert_eq!(c.reloads(), 1);
    }

    #[test]
    fn warm_up_credentials_reloads_only_codex_candidates() {
        let codex = ScriptedClient::new("chatgpt-codex/gpt-5.5", vec![Ok(ok_outcome())]);
        let anthropic = ScriptedClient::new("claude-sonnet-5", vec![Ok(ok_outcome())]);
        let glm = ScriptedClient::new("glm-5.3", vec![Ok(ok_outcome())]);
        let mut fb = wrapper(
            vec![codex.clone(), anthropic.clone(), glm.clone()],
            vec![1, 1, 1],
            RecordingSleeper::default(),
        );

        fb.warm_up_credentials();

        assert_eq!(codex.reloads(), 1);
        // chela#544 review: an env-only Anthropic reload would swap the
        // `--auth subscription` OAuth token for an env key.
        assert_eq!(anthropic.reloads(), 0);
        assert_eq!(glm.reloads(), 0);
    }

    #[test]
    fn warm_up_credentials_reloads_grok_independently_of_codex() {
        let codex = ScriptedClient::new("chatgpt-codex/gpt-5.5", vec![Ok(ok_outcome())]);
        let grok = ScriptedClient::new("grok-sub/grok-4.7", vec![Ok(ok_outcome())]);
        codex.fail_reload("codex expired");
        let mut fb = wrapper(
            vec![codex.clone(), grok.clone()],
            vec![1, 1],
            RecordingSleeper::default(),
        );
        fb.warm_up_credentials();
        assert_eq!(codex.reloads(), 1);
        assert_eq!(grok.reloads(), 1, "a Codex failure does not skip Grok");
    }

    #[test]
    fn warm_up_credentials_is_not_fatal_when_codex_reload_fails() {
        let codex = ScriptedClient::new("chatgpt-codex/gpt-5.5", vec![Ok(ok_outcome())]);
        let anthropic = ScriptedClient::new("claude-sonnet-5", vec![Ok(ok_outcome())]);
        codex.fail_reload("codex expired");
        let mut fb = wrapper(
            vec![codex.clone(), anthropic.clone()],
            vec![1, 1],
            RecordingSleeper::default(),
        );

        let before = fb.active_model_name();

        fb.warm_up_credentials();

        assert_eq!(codex.reloads(), 1);
        assert_eq!(anthropic.reloads(), 0);
        assert_eq!(fb.active_model_name(), before);
    }

    /// chela#544 review: every Codex candidate shares the one profile, so
    /// after the first failure the rest are skipped (one bounded wait, not one
    /// per candidate).
    #[test]
    fn warm_up_credentials_stops_after_first_codex_failure() {
        let first = ScriptedClient::new("chatgpt-codex/gpt-5.5", vec![Ok(ok_outcome())]);
        let second = ScriptedClient::new("chatgpt-codex/gpt-5.4", vec![Ok(ok_outcome())]);
        first.fail_reload("expired");
        second.fail_reload("expired");
        let mut fb = wrapper(
            vec![first.clone(), second.clone()],
            vec![2],
            RecordingSleeper::default(),
        );

        fb.warm_up_credentials();

        assert_eq!(first.reloads(), 1);
        assert_eq!(second.reloads(), 0);
    }

    #[test]
    fn warm_up_credentials_keeps_active_position() {
        let a = ScriptedClient::new("claude-sonnet-5", vec![Ok(ok_outcome())]);
        let b = ScriptedClient::new("chatgpt-codex/gpt-5.5", vec![Ok(ok_outcome())]);
        let mut fb = wrapper(vec![a, b], vec![1, 1], RecordingSleeper::default());
        let before = fb.active_model_name();

        fb.warm_up_credentials();

        assert_eq!(fb.active_model_name(), before);
    }

    #[test]
    fn reload_credentials_fails_when_all_candidates_fail() {
        let a = ScriptedClient::new("a", vec![Ok(ok_outcome())]);
        let b = ScriptedClient::new("b", vec![Ok(ok_outcome())]);
        a.fail_reload("a expired");
        b.fail_reload("b expired");
        let mut fb = wrapper(vec![a, b], vec![1, 1], RecordingSleeper::default());

        let error = fb
            .reload_credentials()
            .expect_err("all failed means reload fails");
        assert!(error.is_auth_failure());
    }

    #[test]
    fn provider_name_for_model_covers_all_kinds() {
        assert_eq!(provider_name_for_model("claude-opus-4-6"), "anthropic");
        assert_eq!(provider_name_for_model("glm-5.2"), "zai");
        assert_eq!(provider_name_for_model("deepseek-flash"), "deepseek");
        assert_eq!(provider_name_for_model("opencode/glm-5.2"), "opencode");
        assert_eq!(provider_name_for_model("chatgpt-codex/gpt-5.5"), "codex");
        assert_eq!(provider_name_for_model("grok-sub/grok-4.7"), "grok");
        assert_eq!(provider_name_for_model("gpt-5.5"), "openai");
    }

    #[test]
    fn paid_budget_refusal_does_not_retry_or_visit_another_candidate() {
        for kind in [
            "paid_budget_exhausted",
            "task_budget_exhausted",
            "paid_budget_unavailable",
        ] {
            // Diagnostics may contain provider-like text, e.g. from a ledger path.
            // If the typed early return is removed, the legacy 408 classifier retries.
            let first = ScriptedClient::new(
                "first",
                vec![
                    Err(RuntimeError::of_known_kind(
                        "ledger path: status: 408",
                        kind,
                    )),
                    Ok(ok_outcome()),
                ],
            );
            let second = ScriptedClient::new("second", vec![Ok(ok_outcome())]);
            let mut fb = wrapper(
                vec![first.clone(), second.clone()],
                vec![1, 1],
                RecordingSleeper::default(),
            );
            let Err(error) = fb.stream(request()) else {
                panic!("{kind} was retried")
            };
            assert_eq!(error.kind(), kind);
            assert_eq!(*first.attempts.lock().unwrap(), 1);
            assert_eq!(*second.attempts.lock().unwrap(), 0);
        }
    }

    // ---- chela#378: transient flag outranks string sniffing ----

    /// Plan validation: a transient-flagged body-decode error classifies as
    /// Provider — the string "error decoding response body" matches NO
    /// transport phrase, so without the structural check fallback would
    /// treat it as NonRetryable (terminal) despite the flag.
    #[test]
    fn transient_flag_classifies_as_provider() {
        let error = RuntimeError::transient("http error: error decoding response body");
        assert!(matches!(classify(&error), Class::Provider));
        assert!(is_retryable_error(&error));
    }

    /// chela#882 PR-A review R1 regression: `RuntimeError::rate_limited()`
    /// sets `transient: false` (deliberately — see its doc comment), so
    /// without the `is_rate_limited()` check in `classify()` this message
    /// (which matches `STATUS_CONTEXTS`/`MODEL_STATUSES`'s "429") fell
    /// through to `Class::Model` and got a model-level retry here — the
    /// opposite of this PR's invariant that no layer retries a rate-limited
    /// response until PR-B lands. Must classify as `Class::Provider`
    /// (returned at once, no retry here) exactly like a `transient()` error.
    #[test]
    fn rate_limited_flag_classifies_as_provider_not_model() {
        let error = RuntimeError::rate_limited("zai returned 429", None);
        assert!(error.is_rate_limited());
        assert!(matches!(classify(&error), Class::Provider));
        assert!(is_provider_error(&error));
        assert!(is_retryable_error(&error));
    }

    /// A plain, untyped 429 (no `rate_limited()` flag) keeps the pre-PR-A
    /// model-level retry behaviour — the flag is additive, not a change to
    /// how an ordinary 429 classifies.
    #[test]
    fn unflagged_429_still_classifies_as_model() {
        let error = RuntimeError::new("zai returned 429");
        assert!(!error.is_rate_limited());
        assert!(matches!(classify(&error), Class::Model));
    }

    /// Legacy errors WITHOUT the flag keep their old classification — the
    /// flag is additive, not a behaviour change for unflagged errors.
    #[test]
    fn unflagged_body_decode_phrase_stays_non_retryable() {
        let error = RuntimeError::new("http error: error decoding response body");
        assert!(!is_retryable_error(&error));
    }

    /// Auth still outranks transient (and auth() never sets the flag anyway).
    #[test]
    fn auth_outranks_transient_in_classify() {
        let error = RuntimeError::auth("expired token");
        assert!(matches!(classify(&error), Class::NonRetryable));
    }

    /// Plan test #5b: FallbackApiClient::rollback_failed_turn reaches EVERY
    /// candidate — stateless no-ops are harmless, and any subprocess that
    /// streamed part of the failed turn must be dropped.
    #[test]
    fn rollback_failed_turn_reaches_all_clients() {
        let a = ScriptedClient::new("a", vec![Err(err("status: 403 forbidden"))]);
        let b = ScriptedClient::new(
            "b",
            vec![Err(err("anthropic api returned 502 Bad Gateway"))],
        );
        let c = ScriptedClient::new("c", vec![Err(err("connection refused"))]);
        let clients = vec![a.clone(), b.clone(), c.clone()];
        let mut fb = wrapper(clients, vec![1, 1, 1], RecordingSleeper::default());

        // The active client fails at once (non-retryable: no in-loop rollback).
        let result = fb.stream(ApiRequest {
            system_prompt: Vec::new(),
            task_state: None,
            ledger_block: None,
            turn_skill: None,
            messages: Vec::new(),
        });
        assert!(result.is_err(), "fixture: the active client must fail");

        fb.rollback_failed_turn();
        for (client, name) in [(a.clone(), "a"), (b.clone(), "b"), (c.clone(), "c")] {
            assert_eq!(
                *client.rollbacks.lock().unwrap(),
                1,
                "rollback must reach client {name}"
            );
        }
        // And it must NOT touch the active position or reset anything —
        // reset_conversation is the conversation-ENDING call; rollback is not.
        assert_eq!(*a.resets.lock().unwrap(), 0);
    }

    // ── chela#486: provider-labeled errors must classify correctly ──

    #[test]
    fn provider_labeled_errors_classify_as_provider() {
        for provider in [
            "zai",
            "anthropic",
            "codex",
            "grok",
            "openai",
            "deepseek",
            "opencode",
            "api",
        ] {
            for code in ["500", "502", "503", "504", "520", "522", "524", "529"] {
                let msg = format!("{provider} returned {code} (error_type): message");
                assert_eq!(
                    class_of(&msg),
                    "provider",
                    "'{provider} returned {code}' must classify as provider"
                );
            }
        }
    }

    #[test]
    fn provider_labeled_errors_classify_as_model() {
        for provider in [
            "zai",
            "anthropic",
            "codex",
            "grok",
            "openai",
            "deepseek",
            "opencode",
            "api",
        ] {
            for code in ["429", "408"] {
                let msg = format!("{provider} returned {code} Too Many Requests");
                assert_eq!(
                    class_of(&msg),
                    "model",
                    "'{provider} returned {code}' must classify as model"
                );
            }
        }
    }

    #[test]
    fn body_text_with_status_code_does_not_false_positive_via_status_contexts() {
        // The body mentions "returned 502" but no known provider label
        // prefixes it — STATUS_CONTEXTS must NOT match "upstream returned 502".
        let msg = "zai returned 400 (bad_request): upstream returned 502 in response";
        assert!(
            !has_status_context(&msg.to_lowercase(), "502"),
            "body text 'upstream returned 502' must not match STATUS_CONTEXTS"
        );
        // The actual status 400 IS found via the label prefix.
        assert!(
            has_status_context(&msg.to_lowercase(), "400"),
            "'zai returned 400' must match STATUS_CONTEXTS"
        );
    }

    // ── chela#518: runtime model switching (/model) ──

    #[test]
    fn set_active_moves_active_position() {
        // /model <name> among the candidates: the active position moves and
        // persists across turns until the next /model (chela#627).
        let opus = ScriptedClient::new("opus", ScriptedClient::exhausted_429());
        let glm = ScriptedClient::new("glm", vec![Ok(ok_outcome())]);
        let mut fb = wrapper(
            vec![opus, glm.clone()],
            vec![1, 1],
            RecordingSleeper::default(),
        );
        assert_eq!(fb.active_model(), Some("opus"));
        fb.set_active(1, 0).expect("valid indices");
        assert_eq!(fb.active_model(), Some("glm"));
        assert!(fb.stream(request()).is_ok());
        assert_eq!(
            glm.attempts(),
            1,
            "next turn must start on the switched model"
        );
    }

    #[test]
    fn set_active_rejects_out_of_range() {
        let opus = ScriptedClient::new("opus", vec![Ok(ok_outcome())]);
        let mut fb = wrapper(vec![opus], vec![1], RecordingSleeper::default());
        assert!(fb.set_active(0, 1).is_err());
        assert!(fb.set_active(5, 0).is_err());
        assert_eq!(
            fb.active_model(),
            Some("opus"),
            "failed switch keeps the active model"
        );
    }

    // chela#518
    #[test]
    fn find_model_returns_position() {
        let opus = ScriptedClient::new("opus", vec![Ok(ok_outcome())]);
        let glm = ScriptedClient::new("glm", vec![Ok(ok_outcome())]);
        let fb = wrapper(vec![opus, glm], vec![1, 1], RecordingSleeper::default());
        assert_eq!(fb.find_model("opus"), Some((0, 0)));
        assert_eq!(fb.find_model("glm"), Some((1, 0)));
        assert_eq!(fb.find_model("missing"), None);
        // Case-insensitive (chela#518 review): a differently-cased spelling
        // must find the canonical entry, not duplicate it on a later add.
        assert_eq!(fb.find_model("GLM"), Some((1, 0)));
    }

    fn fb_with(provider: &str, model: &str) -> FallbackApiClient {
        FallbackApiClient::new(
            provider.to_string(),
            Box::new(ScriptedClient::new(model, vec![Ok(ok_outcome())])),
            model.to_string(),
        )
        .with_sleeper(Box::new(RecordingSleeper::default()))
    }

    // chela#518 review: runtime adds route by provider, matching startup
    // plan_provider_groups — same-provider models share a group,
    // only a new provider opens one.
    #[test]
    fn add_model_runtime_routes_to_matching_provider_group() {
        let mut fb = fb_with("anthropic", "opus");
        let sonnet = ScriptedClient::new("claude-sonnet-5", vec![Ok(ok_outcome())]);
        fb.add_model_runtime(Box::new(sonnet), "claude-sonnet-5".to_string());
        assert_eq!(
            fb.find_model("claude-sonnet-5"),
            Some((0, 1)),
            "same-provider model joins the existing group"
        );
        let models = fb.available_models();
        assert_eq!(models.len(), 2);
        assert!(models.iter().all(|(p, _, _)| p == "anthropic"));
    }

    #[test]
    fn add_model_runtime_creates_group_for_new_provider() {
        let mut fb = fb_with("anthropic", "opus");
        let glm = ScriptedClient::new("glm-5.2", vec![Ok(ok_outcome())]);
        fb.add_model_runtime(Box::new(glm), "glm-5.2".to_string());
        assert_eq!(
            fb.find_model("glm-5.2"),
            Some((1, 0)),
            "new provider opens a new group"
        );
        let models = fb.available_models();
        assert_eq!(models.len(), 2);
        assert_eq!(models[1].0, "zai");
    }

    // chela#518 review: production reaches the switching surface through
    // Box<dyn ApiClient> — a missing forwarding arm would silently no-op
    // through the kernel trait defaults, so pin every method through the box.
    #[test]
    fn box_forwards_model_switching() {
        let opus = ScriptedClient::new("opus", vec![Ok(ok_outcome())]);
        let glm = ScriptedClient::new("glm-5.2", vec![Ok(ok_outcome())]);
        let fb =
            FallbackApiClient::new("anthropic".to_string(), Box::new(opus), "opus".to_string())
                .add_provider("zai".to_string(), Box::new(glm), "glm-5.2".to_string());
        let mut boxed: Box<dyn ApiClient> = Box::new(fb);
        assert_eq!(boxed.find_model("glm-5.2"), Some((1, 0)));
        assert_eq!(boxed.available_models().len(), 2);
        // Contract: the returned name is the model NOW active after switching.
        let switched = boxed.switch_model(1, 0).expect("valid indices");
        assert_eq!(switched, "glm-5.2");
        assert_eq!(boxed.active_model(), Some("glm-5.2"));
        let added = boxed.add_model_runtime(
            Box::new(ScriptedClient::new(
                "claude-sonnet-5",
                vec![Ok(ok_outcome())],
            )),
            "claude-sonnet-5".to_string(),
        );
        assert!(added.is_ok());
        assert_eq!(
            boxed.find_model("claude-sonnet-5"),
            Some((0, 1)),
            "routed into the anthropic group even though zai is last"
        );
    }

    #[test]
    fn available_models_marks_active() {
        let opus = ScriptedClient::new("opus", vec![Ok(ok_outcome())]);
        let glm = ScriptedClient::new("glm", vec![Ok(ok_outcome())]);
        let fb = wrapper(vec![opus, glm], vec![1, 1], RecordingSleeper::default());
        let models = fb.available_models();
        assert_eq!(models.len(), 2);
        assert!(models[0].2, "primary is active at start");
        assert!(!models[1].2);
    }
}
