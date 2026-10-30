//! chela#313/#627/#665 — model candidates for manual `/model` switching,
//! with automatic fallback on quota exhaustion.
//!
//! `FallbackApiClient` wraps pre-built [`ApiClient`]s behind the same trait.
//! Candidates live in **provider groups** ([`ProviderGroup`]) of models
//! ([`ModelEntry`]). chela#627: there is no *general* automatic failover —
//! only the active model is ever called, and only `/model` (`set_active`)
//! moves it. **Exception** (chela#665): a 429 whose body signals quota
//! exhaustion ("usage limit", "quota exceeded") marks the active model
//! exhausted for the session and advances to the next fallback candidate.
//!
//! Retries stay on the active model, per `stream()` call (F4): model-level
//! errors (429, overloaded) get 3 attempts with 200/400 ms backoff (F15,
//! injectable [`Sleeper`]); provider-down and non-retryable errors surface at
//! once, flags intact (the kernel retries transient ones); auth failures get
//! [`AUTH_BACKOFF_SECS`] waits with a credential reload before each retry.
//!
//! ## Error strings
//!
//! Classification matches the strings chela's own providers render —
//! `{provider} returned 502 …` (`ApiError::Api`, where `{provider}` is
//! `"anthropic"`, `"zai"`, `"codex"`, `"openai"`, or `"api"` for unlabeled
//! errors — chela#486), `http error: error sending request …` (reqwest
//! transport, the 2026-08-16 ZAI incident) — plus explicit `status:`/`http`
//! contexts. Bare numbers never match (R4: a body containing "502" is not a
//! status). `STATUS_CONTEXTS` lists one `"<label> returned "` context per known
//! provider label (a label-agnostic `" returned "` matched body text — chela#486).

use std::io::Write;

use chela_kernel::{ApiClient, ApiRequest, PingContext, RuntimeError, StreamOutcome, TaskState};

use crate::provider::ProviderKind;

/// Total attempts per model per `stream()` call: 3 attempts = 2 sleeps.
const DEFAULT_MAX_ATTEMPTS: usize = 3;
/// First backoff between attempts of one model; doubles per attempt.
const BASE_BACKOFF_MILLIS: u64 = 200;
/// chela#627: auth retries on the SAME model; credentials reloaded before each.
pub const AUTH_BACKOFF_SECS: [u64; 3] = [30, 60, 120];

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

/// One provider: a name plus the models reachable through its endpoint/auth.
struct ProviderGroup {
    _provider_name: String,
    models: Vec<ModelEntry>,
}

/// One candidate: a pre-built client bound to a model name (for callbacks).
struct ModelEntry {
    client: Box<dyn ApiClient>,
    model_name: String,
    /// chela#665: set when this model returns a quota-exhaustion 429. Later
    /// turns skip it while an unmarked candidate exists; cleared by `/model`
    /// (`set_active`) and, for every model, when no unmarked candidate is left.
    quota_exhausted: bool,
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
    /// chela#627 review F1: same pattern for delegation, so a bridge-mode
    /// `ping_reply` still credits the callback AC (chela#346).
    current_delegation: Option<chela_context::DelegationInfo>,
    /// chela#397: mirrors the kernel's budget snapshot so BudgetPolicy fires
    /// in bridge mode even when wrapped by FallbackApiClient.
    current_budget_spent: u64,
}

impl FallbackApiClient {
    /// Start with the primary model as a single-model group.
    pub fn new(provider_name: String, client: Box<dyn ApiClient>, model_name: String) -> Self {
        Self {
            groups: vec![ProviderGroup {
                _provider_name: provider_name,
                models: vec![ModelEntry {
                    client,
                    model_name,
                    quota_exhausted: false,
                }],
            }],
            active_group: 0,
            active_model: 0,
            max_attempts: DEFAULT_MAX_ATTEMPTS,
            auth_backoff_secs: AUTH_BACKOFF_SECS.to_vec(),
            sleeper: Box::new(RealSleeper),
            current_ping: None,
            current_task_state: None,
            current_delegation: None,
            current_budget_spent: 0,
        }
    }

    /// Append a model to the LAST provider group (same provider, next model).
    pub fn add_model(mut self, client: Box<dyn ApiClient>, model_name: String) -> Self {
        self.groups
            .last_mut()
            .expect("constructor guarantees one group")
            .models
            .push(ModelEntry {
                client,
                model_name,
                quota_exhausted: false,
            });
        self
    }

    /// Append a NEW provider group (different endpoint/auth).
    pub fn add_provider(mut self, name: String, client: Box<dyn ApiClient>, model: String) -> Self {
        self.groups.push(ProviderGroup {
            _provider_name: name,
            models: vec![ModelEntry {
                client,
                model_name: model,
                quota_exhausted: false,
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
                    std::io::stderr(),
                    "[chela] NOTE: CHELA_AUTH_BACKOFF_SECS override active: {secs:?}s"
                );
                self.with_auth_backoff(secs)
            }
            Err(error) => {
                let _ = writeln!(
                    std::io::stderr(),
                    "[chela] WARNING: ignoring CHELA_AUTH_BACKOFF_SECS: {error}"
                );
                self
            }
        }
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
        // chela#665: a manual `/model` switch clears the exhaustion flag so the
        // operator's choice is honoured. If the model is still exhausted the
        // next turn will re-flag it after probing.
        self.groups[group].models[model].quota_exhausted = false;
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
            Some(group) => group.models.push(ModelEntry {
                client,
                model_name,
                quota_exhausted: false,
            }),
            None => self.groups.push(ProviderGroup {
                _provider_name: provider.to_string(),
                models: vec![ModelEntry {
                    client,
                    model_name,
                    quota_exhausted: false,
                }],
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
    /// `is_auth_failure()` for exit code 3. Every retry first rolls the client
    /// back (chela#639 review): a stateful agent/ client that streamed part
    /// of the failed attempt must not be reused dirty.
    fn try_active(&mut self, request: &ApiRequest) -> Result<StreamOutcome, RuntimeError> {
        let name = self.active_model_name();
        let (ping, state) = (self.current_ping.clone(), self.current_task_state.clone());
        let (delegation, spent) = (self.current_delegation.clone(), self.current_budget_spent);
        let client = &mut self.groups[self.active_group].models[self.active_model].client;
        if let Some(ping) = ping {
            client.set_ping_context(ping);
        }
        client.set_task_state_context(state);
        client.set_delegation_context(delegation);
        client.set_budget_spent(spent);
        let (mut attempt, mut auth_retry) = (0, 0);
        loop {
            let error = match client.stream(request.clone()) {
                Ok(outcome) => return Ok(outcome),
                Err(error) => error,
            };
            if error.is_auth_failure() {
                let Some(&secs) = self.auth_backoff_secs.get(auth_retry) else {
                    return Err(error);
                };
                auth_retry += 1;
                let _ = writeln!(
                    std::io::stderr(),
                    "[chela] auth failed on {name} ({error}) — retrying same model in {secs}s \
                     ({auth_retry}/{})",
                    self.auth_backoff_secs.len()
                );
                client.rollback_failed_turn();
                self.sleeper.sleep(secs * 1000);
                if let Err(reload) = client.reload_credentials() {
                    let _ = writeln!(
                        std::io::stderr(),
                        "[chela] WARNING: credential reload failed for {name}: {reload}"
                    );
                }
                continue;
            }
            attempt += 1;
            if !is_retryable_error(&error)
                || is_provider_error(&error)
                || attempt >= self.max_attempts
            {
                return Err(error);
            }
            client.rollback_failed_turn();
            self.sleeper
                .sleep(BASE_BACKOFF_MILLIS * (1 << (attempt - 1)));
        }
    }

    fn active_model_name(&self) -> String {
        self.groups[self.active_group].models[self.active_model]
            .model_name
            .clone()
    }

    /// chela#665: find the next non-exhausted model after the current active.
    /// Returns None when every candidate (or the only candidate) is exhausted.
    fn next_non_exhausted(&self) -> Option<(usize, usize)> {
        let total: usize = self.groups.iter().map(|g| g.models.len()).sum();
        if total <= 1 {
            return None;
        }
        let (mut gi, mut mi) = (self.active_group, self.active_model);
        for _ in 0..total - 1 {
            mi += 1;
            if mi >= self.groups[gi].models.len() {
                gi = (gi + 1) % self.groups.len();
                mi = 0;
            }
            if !self.groups[gi].models[mi].quota_exhausted {
                return Some((gi, mi));
            }
        }
        None
    }
}

impl ApiClient for FallbackApiClient {
    fn stream(&mut self, request: ApiRequest) -> Result<StreamOutcome, RuntimeError> {
        // chela#665: if the active model was marked exhausted on a previous
        // turn, skip it and go directly to the next fallback. Invariant: a
        // quota mark never stops a provider call — when no unmarked candidate
        // is left (single model, or every model marked), the marks are cleared
        // and the active model is probed again, since quota windows reset.
        // Every automatic change of the active model is announced on stderr.
        if self.groups[self.active_group].models[self.active_model].quota_exhausted {
            let exhausted_name = self.active_model_name();
            match self.next_non_exhausted() {
                Some((gi, mi)) => {
                    let fallback_name = self.groups[gi].models[mi].model_name.clone();
                    let _ = writeln!(
                        std::io::stderr(),
                        "[chela] {exhausted_name} quota exhausted earlier this session — \
                         using {fallback_name}"
                    );
                    self.active_group = gi;
                    self.active_model = mi;
                }
                None => {
                    let _ = writeln!(
                        std::io::stderr(),
                        "[chela] every model was quota-exhausted — re-probing {exhausted_name}"
                    );
                    for group in &mut self.groups {
                        for model in &mut group.models {
                            model.quota_exhausted = false;
                        }
                    }
                }
            }
        }

        let mut error = match self.try_active(&request) {
            Ok(outcome) => return Ok(outcome),
            Err(e) => e,
        };

        // chela#665: quota exhaustion on the active model → mark it, advance
        // to the next fallback, and retry. Loops through all candidates so
        // that a chain of exhausted models marks each one and stops when one
        // succeeds or none remain.
        while is_quota_exhaustion(&error) {
            let exhausted_name = self.active_model_name();
            self.groups[self.active_group].models[self.active_model].quota_exhausted = true;

            match self.next_non_exhausted() {
                Some((gi, mi)) => {
                    let fallback_name = self.groups[gi].models[mi].model_name.clone();
                    let _ = writeln!(
                        std::io::stderr(),
                        "[chela] {exhausted_name} quota exhausted — falling back to {fallback_name}"
                    );
                    self.active_group = gi;
                    self.active_model = mi;
                    match self.try_active(&request) {
                        Ok(outcome) => return Ok(outcome),
                        Err(e) => error = e,
                    }
                }
                None => break,
            }
        }

        Err(error)
    }

    fn reset_conversation(&mut self) -> Result<(), RuntimeError> {
        for group in &mut self.groups {
            for model in &mut group.models {
                model.client.reset_conversation()?;
            }
        }
        // chela#627: the active position is the operator's choice — kept.
        self.current_ping = None;
        self.current_task_state = None;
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
                                std::io::stderr(),
                                "[chela] WARNING: credential reload failed for ACTIVE model {}: {error}",
                                model.model_name
                            );
                        } else {
                            let _ = writeln!(
                                std::io::stderr(),
                                "[chela] WARNING: credential reload failed for {}: {error}",
                                model.model_name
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

    /// Pull a bridge-mode mutation from the ACTIVE candidate — the only one
    /// that received this turn's state push. `take` is destructive, so
    /// polling other candidates could only steal or invent updates.
    fn take_task_state_update(&mut self) -> Option<TaskState> {
        self.groups[self.active_group].models[self.active_model]
            .client
            .take_task_state_update()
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
                std::io::stderr(),
                "[chela] WARNING: credential refresh on switch to {name} failed: {error}"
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

/// chela#665: phrases in the error body that mean "this model's quota is gone
/// for this session, not just a momentary spike." A 429 that matches one of
/// these marks the model exhausted instead of retrying it next turn.
const QUOTA_EXHAUSTION_PHRASES: &[&str] = &["usage limit", "quota exceeded", "insufficient_quota"];

/// chela#665: true when the error is a 429 AND the body signals a quota
/// exhaustion, not just a transient spike. The model should be marked
/// exhausted so subsequent turns skip it.
fn is_quota_exhaustion(error: &RuntimeError) -> bool {
    let lower = error.to_string().to_lowercase();
    MODEL_STATUSES.iter().any(|s| has_status_context(&lower, s))
        && QUOTA_EXHAUSTION_PHRASES.iter().any(|p| lower.contains(p))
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
    "openai returned ",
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
    // Auth gets its own backoff in `try_active`, before classify is consulted.
    if error.is_auth_failure() {
        return Class::NonRetryable;
    }
    // chela#472: context_length_exceeded is a REQUEST error (conversation too
    // large), not a provider outage. Checked before BOTH is_transient() and
    // PROVIDER_PHRASES: the Responses API wraps it in a 502 "bad gateway"
    // that triggers the transient flag via is_server_error(), and "bad gateway"
    // matches PROVIDER_PHRASES. Both would mask a permanent request condition.
    let lower = error.to_string().to_lowercase();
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
    match ProviderKind::detect(model) {
        ProviderKind::Anthropic => "anthropic",
        ProviderKind::GLM => "zai",
        ProviderKind::ChatGptCodex => "codex",
        ProviderKind::OpenAI => "openai",
    }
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
    use std::sync::{Arc, Mutex};

    fn ok_outcome() -> StreamOutcome {
        StreamOutcome {
            events: Vec::new(),
            provider_finished: true,
        }
    }

    fn err(message: &str) -> RuntimeError {
        RuntimeError::new(message)
    }

    /// Scripted stand-in: pops one outcome per attempt, repeating the last
    /// when the script runs dry. Records attempts, ping contexts, resets.
    #[derive(Clone)]
    struct ScriptedClient {
        name: String,
        outcomes: Arc<Mutex<VecDeque<Result<StreamOutcome, RuntimeError>>>>,
        attempts: Arc<Mutex<usize>>,
        pings: Arc<Mutex<Vec<String>>>,
        resets: Arc<Mutex<usize>>,
        reloads: Arc<Mutex<usize>>,
        reload_error: Arc<Mutex<Option<String>>>,
        /// chela#378: how many times rollback_failed_turn reached this client.
        rollbacks: Arc<Mutex<usize>>,
        /// Recorded goals from `set_task_state_context` pushes (None → "<none>").
        task_goals: Arc<Mutex<Vec<String>>>,
        /// A pending update `take_task_state_update` hands out once.
        pending_update: Arc<Mutex<Option<TaskState>>>,
        /// chela#627 F1: recorded `set_delegation_context` callers (None → "<none>").
        delegations: Arc<Mutex<Vec<String>>>,
        /// Recorded `set_budget_spent` values.
        budgets: Arc<Mutex<Vec<u64>>>,
        /// Shared event log (stream/reload/rollback); share with a
        /// `RecordingSleeper::log` to assert cross-object ordering.
        log: Arc<Mutex<Vec<String>>>,
    }

    impl ScriptedClient {
        fn new(name: &str, outcomes: Vec<Result<StreamOutcome, RuntimeError>>) -> Self {
            Self {
                name: name.to_string(),
                outcomes: Arc::new(Mutex::new(outcomes.into_iter().collect())),
                attempts: Arc::new(Mutex::new(0)),
                pings: Arc::new(Mutex::new(Vec::new())),
                resets: Arc::new(Mutex::new(0)),
                reloads: Arc::new(Mutex::new(0)),
                reload_error: Arc::new(Mutex::new(None)),
                rollbacks: Arc::new(Mutex::new(0)),
                task_goals: Arc::new(Mutex::new(Vec::new())),
                pending_update: Arc::new(Mutex::new(None)),
                delegations: Arc::new(Mutex::new(Vec::new())),
                budgets: Arc::new(Mutex::new(Vec::new())),
                log: Arc::new(Mutex::new(Vec::new())),
            }
        }

        fn exhausted_429() -> Vec<Result<StreamOutcome, RuntimeError>> {
            vec![Err(err("status: 429 too many requests"))]
        }

        fn provider_down_502() -> Vec<Result<StreamOutcome, RuntimeError>> {
            vec![Err(err("anthropic api returned 502 Bad Gateway: upstream"))]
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
        fn stream(&mut self, _request: ApiRequest) -> Result<StreamOutcome, RuntimeError> {
            *self.attempts.lock().unwrap() += 1;
            self.log.lock().unwrap().push("stream".to_string());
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
            match self.reload_error.lock().unwrap().clone() {
                Some(error) => Err(RuntimeError::auth(error)),
                None => Ok(()),
            }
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
        fb.with_sleeper(Box::new(sleeper))
    }

    fn request() -> ApiRequest {
        ApiRequest {
            system_prompt: Vec::new(),
            messages: Vec::new(),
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
        assert_eq!(provider_name_for_model("chatgpt-codex/gpt-5.5"), "codex");
        assert_eq!(provider_name_for_model("gpt-5.5"), "openai");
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
        for provider in ["zai", "anthropic", "codex", "openai", "api"] {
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
        for provider in ["zai", "anthropic", "codex", "openai", "api"] {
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

    // ── chela#665: quota-exhaustion auto-fallback ──────────────────────────

    const QUOTA_429: &str = "openai returned 429 Too Many Requests: \
         {\"error\":{\"code\":\"1308\",\"message\":\"Usage limit reached for 5 hour\"}}";

    fn quota_exhausted_429() -> Vec<Result<StreamOutcome, RuntimeError>> {
        vec![Err(err(QUOTA_429))]
    }

    #[test]
    fn quota_exhaustion_advances_to_fallback() {
        let glm = ScriptedClient::new("glm", quota_exhausted_429());
        let sonnet = ScriptedClient::new("sonnet", vec![Ok(ok_outcome())]);
        let mut fb = wrapper(
            vec![glm.clone(), sonnet.clone()],
            vec![1, 1],
            RecordingSleeper::default(),
        );
        let result = fb.stream(request());
        assert!(result.is_ok(), "turn must complete on the fallback");
        assert_eq!(glm.attempts(), 3, "primary retried 3 times");
        assert_eq!(sonnet.attempts(), 1, "fallback used once");
    }

    #[test]
    fn quota_exhaustion_marks_model_for_session() {
        let glm = ScriptedClient::new("glm", quota_exhausted_429());
        let sonnet = ScriptedClient::new("sonnet", vec![Ok(ok_outcome())]);
        let mut fb = wrapper(
            vec![glm.clone(), sonnet.clone()],
            vec![1, 1],
            RecordingSleeper::default(),
        );

        // Turn 1: primary exhausted → falls back to sonnet.
        assert!(fb.stream(request()).is_ok());
        assert_eq!(glm.attempts(), 3);

        // Turn 2: primary is still marked exhausted → skips directly to sonnet.
        assert!(fb.stream(request()).is_ok());
        assert_eq!(glm.attempts(), 3, "primary not re-probed");
        assert_eq!(sonnet.attempts(), 2, "sonnet used directly");
    }

    #[test]
    fn quota_exhaustion_all_models_surfaces_error() {
        let glm = ScriptedClient::new("glm", quota_exhausted_429());
        let sonnet = ScriptedClient::new("sonnet", quota_exhausted_429());
        let mut fb = wrapper(
            vec![glm.clone(), sonnet.clone()],
            vec![1, 1],
            RecordingSleeper::default(),
        );
        let result = fb.stream(request());
        assert!(result.is_err(), "all exhausted → error surfaces");
        assert_eq!(glm.attempts(), 3, "primary retried");
        assert_eq!(sonnet.attempts(), 3, "fallback also retried");
    }

    #[test]
    fn quota_exhaustion_all_models_second_turn_reprobes() {
        // Both exhaust on turn 1; on turn 2 the quota has reset. The marks
        // must not lock the session out: the active model is probed again.
        let glm = ScriptedClient::new("glm", quota_exhausted_429());
        let sonnet = ScriptedClient::new(
            "sonnet",
            vec![
                Err(err(QUOTA_429)),
                Err(err(QUOTA_429)),
                Err(err(QUOTA_429)),
                Ok(ok_outcome()),
            ],
        );
        let mut fb = wrapper(
            vec![glm.clone(), sonnet.clone()],
            vec![1, 1],
            RecordingSleeper::default(),
        );

        // Turn 1: both exhaust; the session stays on the last model tried.
        assert!(fb.stream(request()).is_err());
        assert_eq!((glm.attempts(), sonnet.attempts()), (3, 3));
        assert_eq!(fb.active_model(), Some("sonnet"));

        // Turn 2: marks cleared, sonnet re-probed and succeeds.
        assert!(fb.stream(request()).is_ok(), "reset quota is used again");
        assert_eq!(sonnet.attempts(), 4, "active model re-probed once");
        assert_eq!(glm.attempts(), 3, "glm not touched on turn 2");
    }

    #[test]
    fn quota_exhaustion_single_model_reprobes_next_turn() {
        // No --fallback: a quota 429 surfaces, and the next turn still calls
        // the provider (pre-PR behaviour), so a reset quota recovers.
        let glm = ScriptedClient::new(
            "glm",
            vec![
                Err(err(QUOTA_429)),
                Err(err(QUOTA_429)),
                Err(err(QUOTA_429)),
                Ok(ok_outcome()),
            ],
        );
        let mut fb = wrapper(vec![glm.clone()], vec![1], RecordingSleeper::default());
        let first = fb.stream(request()).expect_err("quota 429 surfaces");
        assert!(
            first.to_string().contains("Usage limit"),
            "real error kept: {first}"
        );
        assert!(
            fb.stream(request()).is_ok(),
            "turn 2 re-probes the provider"
        );
        assert_eq!(glm.attempts(), 4);
    }

    #[test]
    fn quota_exhausted_active_skips_to_fresh_runtime_model() {
        // Pre-check skip arm: the active model is marked and a fresh model was
        // added with /model since — the next turn goes straight to it.
        let glm = ScriptedClient::new("glm", quota_exhausted_429());
        let mut fb = wrapper(vec![glm.clone()], vec![1], RecordingSleeper::default());
        assert!(fb.stream(request()).is_err());
        let opus = ScriptedClient::new("opus", vec![Ok(ok_outcome())]);
        fb.add_model_runtime(Box::new(opus.clone()), "opus".to_string());
        assert!(fb.stream(request()).is_ok());
        assert_eq!(glm.attempts(), 3, "marked model skipped");
        assert_eq!(opus.attempts(), 1);
        assert_eq!(fb.active_model(), Some("opus"));
    }

    #[test]
    fn regular_429_does_not_trigger_quota_fallback() {
        // A plain 429 without quota phrases stays on the active model.
        let glm = ScriptedClient::new("glm", ScriptedClient::exhausted_429());
        let sonnet = ScriptedClient::new("sonnet", vec![Ok(ok_outcome())]);
        let mut fb = wrapper(
            vec![glm.clone(), sonnet.clone()],
            vec![1, 1],
            RecordingSleeper::default(),
        );
        let result = fb.stream(request());
        assert!(result.is_err(), "plain 429 surfaces as error (no fallback)");
        assert_eq!(sonnet.attempts(), 0, "fallback NOT used");
    }

    #[test]
    fn set_active_clears_quota_exhaustion() {
        let glm = ScriptedClient::new("glm", quota_exhausted_429());
        let sonnet = ScriptedClient::new("sonnet", vec![Ok(ok_outcome()), Ok(ok_outcome())]);
        let mut fb = wrapper(
            vec![glm.clone(), sonnet.clone()],
            vec![1, 1],
            RecordingSleeper::default(),
        );

        // Turn 1: glm exhausted → falls back to sonnet.
        assert!(fb.stream(request()).is_ok());

        // Manual /model switch back to glm re-enables it.
        fb.set_active(0, 0).unwrap();

        // Turn 2: glm is probed again (not skipped).
        let _ = fb.stream(request());
        assert!(glm.attempts() > 3, "glm re-probed after set_active");
    }

    #[test]
    fn transient_rate_limit_does_not_trigger_quota_fallback() {
        // "rate limit exceeded" is a transient spike, not quota exhaustion.
        let glm = ScriptedClient::new(
            "glm",
            vec![Err(err(
                "openai returned 429 Too Many Requests: rate limit exceeded, retry in 20s",
            ))],
        );
        let sonnet = ScriptedClient::new("sonnet", vec![Ok(ok_outcome())]);
        let mut fb = wrapper(
            vec![glm.clone(), sonnet.clone()],
            vec![1, 1],
            RecordingSleeper::default(),
        );
        let result = fb.stream(request());
        assert!(result.is_err(), "transient 429 surfaces as error");
        assert_eq!(
            sonnet.attempts(),
            0,
            "fallback NOT used for transient spike"
        );
    }
}
