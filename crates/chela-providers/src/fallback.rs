//! chela#313 — automatic model fallback chain.
//!
//! `FallbackApiClient` wraps several pre-built [`ApiClient`]s behind the same
//! trait, so the kernel retries a failing turn on the next candidate without
//! knowing a wrapper is present (F1).
//!
//! ## Two levels (R6)
//!
//! Candidates live in **provider groups** ([`ProviderGroup`]), each holding a
//! list of models ([`ModelEntry`]). Errors are classified three ways:
//!
//! - **Provider-down** (502, connection refused, DNS…) — skip the whole group,
//!   next provider. Another model on the same endpoint would hit the same
//!   failure (F3).
//! - **Model-level** (429, rate limit, overloaded) — try the next model in the
//!   SAME provider group first (F2).
//! - **Non-retryable** (400/401/403/404, content policy, parse errors, and
//!   everything not explicitly listed) — stop immediately (F13). The default
//!   is deliberate: an unknown error retried onto another provider is cost
//!   spent on a failure mode nobody has classified.
//!
//! Both levels are CIRCULAR from the sticky position: models wrap within their
//! group (active → end → 0 → active-1), providers form a ring tried at most
//! one full cycle per `stream()` (F9).
//!
//! ## Sticky semantics
//!
//! `active_group`/`active_model` persist across turns after a success (F5) and
//! reset to the primary on [`ApiClient::reset_conversation`] (F11) — or when
//! the sticky model itself reports it is GONE (404 / model not found; F17,
//! chela#442): a fallback model removed upstream must not lock the session, so
//! the next turn re-probes the primary. Other non-retryable errors (content
//! policy, 400, parse) say nothing about model health and keep the position.
//! Retry counts are local to each `stream()` call (F4): 3 attempts per model
//! with 200/400 ms backoff (F15, injectable [`Sleeper`]).
//!
//! ## Error strings
//!
//! Classification matches the strings chela's own providers render —
//! `{provider} returned 502 …` (`ApiError::Api`, where `{provider}` is
//! `"anthropic"`, `"zai"`, `"codex"`, `"openai"`, or `"api"` for unlabeled
//! errors — chela#486), `http error: error sending request …` (reqwest
//! transport, the 2026-08-16 ZAI incident) — plus explicit `status:`/`http`
//! contexts. Bare numbers never match (R4: a body containing "502" is not a
//! status). `STATUS_CONTEXTS` uses `" returned "` (label-agnostic) so
//! classification works regardless of which provider label prefixes it.

use std::io::Write;

use chela_kernel::{ApiClient, ApiRequest, PingContext, RuntimeError, StreamOutcome, TaskState};

use crate::provider::ProviderKind;

/// Total attempts per model per `stream()` call: 3 attempts = 2 sleeps.
const DEFAULT_MAX_ATTEMPTS: usize = 3;
/// First backoff between attempts of one model; doubles per attempt.
const BASE_BACKOFF_MILLIS: u64 = 200;

/// Injectable sleep so tests observe backoff without waiting (F15).
pub trait Sleeper: Send {
    fn sleep(&self, millis: u64);
}

/// The production [`Sleeper`] — really sleeps the calling thread.
pub struct RealSleeper;

impl Sleeper for RealSleeper {
    fn sleep(&self, millis: u64) {
        std::thread::sleep(std::time::Duration::from_millis(millis));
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
}

/// How a model's attempts ended — decides the next move in `stream()`.
enum ModelFailure {
    /// Model-specific exhaustion (e.g. 429 × 3) → next model, same provider.
    ModelExhausted(RuntimeError),
    /// Provider-wide failure (502, conn refused) → skip the whole group.
    ProviderDown(RuntimeError),
    /// Non-retryable → stop everything, surface the error.
    NonRetryable(RuntimeError),
}

/// Two-level fallback wrapper: provider groups × model lists, behind
/// [`ApiClient`] (F1). Built via [`Self::new`] + [`Self::add_model`] /
/// [`Self::add_provider`] so the CLI can merge the primary into its group
/// before appending other providers.
pub struct FallbackApiClient {
    groups: Vec<ProviderGroup>,
    /// Sticky position after the last success (F5).
    active_group: usize,
    active_model: usize,
    max_attempts: usize,
    /// Invoked before EVERY candidate switch, with model names (F7).
    #[allow(clippy::type_complexity)]
    on_fallback: Option<Box<dyn Fn(&str, &str) + Send>>,
    sleeper: Box<dyn Sleeper>,
    /// Stored in the wrapper and applied inside `try_model`, so a same-turn
    /// fallback model still receives the turn's ping routing (F12).
    current_ping: Option<PingContext>,
    /// Stored in the wrapper and applied inside `try_model`, mirroring the
    /// ping pattern (F12): the kernel pushes task state EVERY turn, before
    /// any candidate may fail over, so every candidate — including one a
    /// mid-turn failover lands on — must receive it. Without this, an
    /// agent/ primary under `--fallback` never sees the live task state:
    /// its bridge's task tools still execute (the model sees them "work")
    /// but every mutation dies in the wrapper and nothing persists —
    /// chela#285 review H1.
    current_task_state: Option<TaskState>,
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
                models: vec![ModelEntry { client, model_name }],
            }],
            active_group: 0,
            active_model: 0,
            max_attempts: DEFAULT_MAX_ATTEMPTS,
            on_fallback: None,
            sleeper: Box::new(RealSleeper),
            current_ping: None,
            current_task_state: None,
            current_budget_spent: 0,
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

    /// Set the fallback callback (`fn(from_model, to_model)`), rendered by the
    /// CLI as a stderr banner.
    #[must_use]
    pub fn on_fallback(mut self, cb: impl Fn(&str, &str) + Send + 'static) -> Self {
        self.on_fallback = Some(Box::new(cb));
        self
    }

    /// Replace the sleeper (tests inject a recorder).
    #[must_use]
    pub fn with_sleeper(mut self, sleeper: Box<dyn Sleeper>) -> Self {
        self.sleeper = sleeper;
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

    /// Move the sticky position to a known candidate. The position is
    /// user-chosen, so it persists across turns exactly like a success-side
    /// fallback move (F5).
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
    /// joins the group of its own provider when one exists (so same-provider
    /// models keep F2 model-level failover between them), and only a genuinely
    /// new provider opens a new group.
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

    /// One model: `max_attempts` tries with 200/400 ms backoff. A
    /// provider-level error returns immediately — the remaining attempts on
    /// THIS model cannot help if the endpoint is down, and neither can the
    /// sibling models the caller will now skip (F3).
    fn try_model(
        &mut self,
        group_idx: usize,
        model_idx: usize,
        request: &ApiRequest,
    ) -> Result<StreamOutcome, ModelFailure> {
        if let Some(ref ping) = self.current_ping {
            self.groups[group_idx].models[model_idx]
                .client
                .set_ping_context(ping.clone());
        }
        if let Some(ref state) = self.current_task_state {
            self.groups[group_idx].models[model_idx]
                .client
                .set_task_state_context(Some(state.clone()));
        } else {
            self.groups[group_idx].models[model_idx]
                .client
                .set_task_state_context(None);
        }
        self.groups[group_idx].models[model_idx]
            .client
            .set_budget_spent(self.current_budget_spent);
        // chela#511: proactive credential refresh for non-active candidates.
        // When the primary is GLM, fallback Anthropic tokens may have expired
        // since startup. reload_credentials() is a no-op when fresh (~0ms).
        if group_idx != self.active_group || model_idx != self.active_model {
            if let Err(error) = self.groups[group_idx].models[model_idx]
                .client
                .reload_credentials()
            {
                let name = &self.groups[group_idx].models[model_idx].model_name;
                let _ = writeln!(
                    std::io::stderr(),
                    "[chela] WARNING: pre-fallback credential refresh failed for {name}: {error}"
                );
            }
        }
        let mut last_error = None;
        for attempt in 0..self.max_attempts {
            let outcome = self.groups[group_idx].models[model_idx]
                .client
                .stream(request.clone());
            match outcome {
                Ok(outcome) => return Ok(outcome),
                Err(error) => {
                    if !is_retryable_error(&error) {
                        return Err(ModelFailure::NonRetryable(error));
                    }
                    if is_provider_error(&error) {
                        return Err(ModelFailure::ProviderDown(error));
                    }
                    last_error = Some(error);
                    if attempt + 1 < self.max_attempts {
                        self.sleeper.sleep(BASE_BACKOFF_MILLIS * (1 << attempt));
                    }
                }
            }
        }
        Err(ModelFailure::ModelExhausted(
            last_error.expect("the loop only ends after an Err"),
        ))
    }

    fn active_model_name(&self) -> String {
        self.groups[self.active_group].models[self.active_model]
            .model_name
            .clone()
    }

    fn notify_fallback(&self, from: &str, to: &str) {
        if let Some(ref cb) = self.on_fallback {
            cb(from, to);
        }
    }
}

impl ApiClient for FallbackApiClient {
    #[allow(unused_assignments)]
    fn stream(&mut self, request: ApiRequest) -> Result<StreamOutcome, RuntimeError> {
        let num_groups = self.groups.len();
        let start_group = self.active_group;
        let start_model = self.active_model;
        let mut last_error: Option<RuntimeError> = None;
        let mut last_from = self.active_model_name();

        // 1. Sticky model, 3 attempts.
        match self.try_model(start_group, start_model, &request) {
            Ok(outcome) => return Ok(outcome),
            Err(ModelFailure::NonRetryable(error)) => {
                // chela#442 (F17): only a GONE sticky model resets the position —
                // retrying it next turn can never succeed. Request-shaped errors
                // (content policy, 400, parse) keep sticky: resetting on those
                // would re-probe a down primary (3 attempts + backoff) every turn.
                if is_model_gone(&error) {
                    let gone = self.active_model_name();
                    self.active_group = 0;
                    self.active_model = 0;
                    let primary = self.active_model_name();
                    eprintln!(
                        "[chela] fallback: sticky model {gone} is gone ({error}) — \
                         next turn starts at primary {primary}"
                    );
                }
                return Err(error);
            }
            Err(ModelFailure::ProviderDown(error)) => last_error = Some(error),
            Err(ModelFailure::ModelExhausted(error)) => {
                last_error = Some(error);
                // 2. Next models in the SAME group, circular from start_model.
                let len = self.groups[start_group].models.len();
                for offset in 1..len {
                    let mi = (start_model + offset) % len;
                    let to = self.groups[start_group].models[mi].model_name.clone();
                    self.notify_fallback(&last_from, &to);
                    match self.try_model(start_group, mi, &request) {
                        Ok(outcome) => {
                            self.active_model = mi;
                            return Ok(outcome);
                        }
                        Err(ModelFailure::NonRetryable(error)) => return Err(error),
                        Err(ModelFailure::ProviderDown(error)) => {
                            last_error = Some(error);
                            last_from = to;
                            break; // whole group is down → provider ring
                        }
                        Err(ModelFailure::ModelExhausted(error)) => {
                            last_error = Some(error);
                            last_from = to;
                        }
                    }
                }
            }
        }

        // 3. Provider ring: every other group once, circular from start_group.
        for offset in 1..num_groups {
            let gi = (start_group + offset) % num_groups;
            let first = self.groups[gi].models[0].model_name.clone();
            self.notify_fallback(&last_from, &first);
            for mi in 0..self.groups[gi].models.len() {
                if mi > 0 {
                    let from = self.groups[gi].models[mi - 1].model_name.clone();
                    let to = self.groups[gi].models[mi].model_name.clone();
                    self.notify_fallback(&from, &to);
                }
                match self.try_model(gi, mi, &request) {
                    Ok(outcome) => {
                        self.active_group = gi;
                        self.active_model = mi;
                        return Ok(outcome);
                    }
                    Err(ModelFailure::NonRetryable(error)) => return Err(error),
                    Err(ModelFailure::ProviderDown(error)) => {
                        last_error = Some(error);
                        break; // skip the rest of this group
                    }
                    Err(ModelFailure::ModelExhausted(error)) => {
                        last_error = Some(error);
                        last_from = self.groups[gi].models[mi].model_name.clone();
                    }
                }
            }
        }

        // 4. Ring exhausted → the last ACTUAL error, never a synthetic one (F6).
        // chela#518 Phase 2: tagged `all_exhausted` so the interactive REPL can
        // offer `/model` + `/retry` recovery. The message keeps the original
        // error for display; auth/transient flags are NOT carried over — this
        // classifies the whole chain, not the last model.
        Err(RuntimeError::of_known_kind(
            last_error
                .expect("step 1 always runs and records an error")
                .to_string(),
            "all_exhausted",
        ))
    }

    fn reset_conversation(&mut self) -> Result<(), RuntimeError> {
        for group in &mut self.groups {
            for model in &mut group.models {
                model.client.reset_conversation()?;
            }
        }
        self.active_group = 0;
        self.active_model = 0;
        self.current_ping = None;
        self.current_task_state = None;
        Ok(())
    }

    /// chela#378: roll back EVERY candidate, not just the one that failed.
    /// The fallback loop may have attempted several clients before returning
    /// the error, and tracking exactly which were attempted is an
    /// accident-prone second model of `stream()`'s control flow. Rolling
    /// back all is safe by construction: stateless clients no-op, and any
    /// subprocess that streamed part of a failed turn is dirty and MUST be
    /// dropped. Unlike [`Self::reset_conversation`], this never moves the
    /// sticky group/model position — the conversation continues. (The one
    /// cross-turn reset is the model-gone case inside `stream()`, F17 /
    /// chela#442, which has already run by the time the kernel calls this.)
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

    /// Pull a bridge-mode mutation from the ACTIVE candidate. Polling every
    /// candidate would be wrong twice over: `take` is destructive, so it
    /// would steal an update belonging to the active client, and a failed-
    /// over client's bridge was never sent this turn's context (its
    /// subprocess is dead anyway).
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
        Ok(self.active_model_name())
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
/// chela#472: request-level errors that no fallback can fix — the conversation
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

/// chela#442 (F17): the model itself no longer exists at the provider — the
/// one NonRetryable class where staying sticky can never recover. Matches the
/// strings the providers render for a removed/unknown model plus a contextual
/// 404 (a bare "404" in a body never matches, same rule as the status table).
const MODEL_GONE_PHRASES: &[&str] = &[
    "model_not_found",
    "model not found",
    "does not exist or you do not have access",
    "no such model",
    "unknown model",
];

fn is_model_gone(error: &RuntimeError) -> bool {
    let lower = error.to_string().to_lowercase();
    has_status_context(&lower, "404") || MODEL_GONE_PHRASES.iter().any(|p| lower.contains(p))
}

/// Whether the error is worth retrying at all (model OR provider level).
/// Conservative: anything unclassified is `false` (R2 decision, F13).
#[must_use]
pub fn is_retryable_error(error: &RuntimeError) -> bool {
    !matches!(classify(error), Class::NonRetryable)
}

/// Whether the error is provider-WIDE: skip the remaining models of the
/// group and move to the next provider (F16).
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
    // without this check fallback would treat a retryable body-decode fault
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

/// Short Claude model aliases → full ids. Unknown strings pass through.
#[must_use]
pub fn normalize_model_name(short: &str) -> String {
    match short.trim() {
        "opus" => "claude-opus-4-6".to_string(),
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
        }

        fn reload_credentials(&mut self) -> Result<(), RuntimeError> {
            *self.reloads.lock().unwrap() += 1;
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
    }

    #[derive(Clone, Default)]
    struct RecordingSleeper {
        slept: Arc<Mutex<Vec<u64>>>,
    }

    impl Sleeper for RecordingSleeper {
        fn sleep(&self, millis: u64) {
            self.slept.lock().unwrap().push(millis);
        }
    }

    /// Shared capture of fallback notifications, from→to.
    #[derive(Clone, Default)]
    struct Notifications {
        switches: Arc<Mutex<Vec<(String, String)>>>,
    }

    fn wrapper(
        clients: Vec<ScriptedClient>,
        group_layout: Vec<usize>,
        sleeper: RecordingSleeper,
        notes: Notifications,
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
        let notes_for_cb = notes.clone();
        fb = fb.on_fallback(move |from, to| {
            notes_for_cb
                .switches
                .lock()
                .unwrap()
                .push((from.to_string(), to.to_string()));
        });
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
        // F2/F15: a model-level error gets 3 attempts on the SAME model
        // before anything else is tried.
        let primary = ScriptedClient::new("opus", ScriptedClient::exhausted_429());
        let mut fb = wrapper(
            vec![primary.clone()],
            vec![1],
            RecordingSleeper::default(),
            Notifications::default(),
        );
        assert!(fb.stream(request()).is_err());
        assert_eq!(primary.attempts(), 3);
    }

    #[test]
    fn fallback_backoff_durations() {
        // F15: 3 total attempts = exactly two sleeps, 200 ms then 400 ms.
        let sleeper = RecordingSleeper::default();
        let primary = ScriptedClient::new("opus", ScriptedClient::exhausted_429());
        let mut fb = wrapper(
            vec![primary],
            vec![1],
            sleeper.clone(),
            Notifications::default(),
        );
        assert!(fb.stream(request()).is_err());
        assert_eq!(*sleeper.slept.lock().unwrap(), vec![200, 400]);
    }

    #[test]
    fn wrapper_single_group_retries_models() {
        // F2: 429 on opus → sonnet (SAME provider) is tried and succeeds.
        let notes = Notifications::default();
        let opus = ScriptedClient::new("opus", ScriptedClient::exhausted_429());
        let sonnet = ScriptedClient::new("sonnet", vec![Ok(ok_outcome())]);
        let mut fb = wrapper(
            vec![opus.clone(), sonnet.clone()],
            vec![2],
            RecordingSleeper::default(),
            notes.clone(),
        );
        assert!(fb.stream(request()).is_ok());
        assert_eq!(opus.attempts(), 3);
        assert_eq!(sonnet.attempts(), 1);
        assert_eq!(
            *notes.switches.lock().unwrap(),
            vec![("opus".to_string(), "sonnet".to_string())]
        );
    }

    #[test]
    fn provider_down_skips_remaining_models() {
        // F3: 502 on opus → sonnet (same group) is SKIPPED → glm tried.
        let opus = ScriptedClient::new("opus", ScriptedClient::provider_down_502());
        let sonnet = ScriptedClient::new("sonnet", vec![Ok(ok_outcome())]);
        let glm = ScriptedClient::new("glm", vec![Ok(ok_outcome())]);
        let mut fb = wrapper(
            vec![opus, sonnet.clone(), glm],
            vec![2, 1],
            RecordingSleeper::default(),
            Notifications::default(),
        );
        assert!(fb.stream(request()).is_ok());
        assert_eq!(sonnet.attempts(), 0, "provider-down must skip the group");
    }

    #[test]
    fn fallback_sticky_after_success() {
        // F5: success on glm → the NEXT turn starts at glm, not at opus.
        let opus = ScriptedClient::new("opus", ScriptedClient::exhausted_429());
        let glm = ScriptedClient::new("glm", vec![Err(err("status: 429")), Ok(ok_outcome())]);
        let mut fb = wrapper(
            vec![opus.clone(), glm.clone()],
            vec![1, 1],
            RecordingSleeper::default(),
            Notifications::default(),
        );
        assert!(fb.stream(request()).is_ok());
        let opus_attempts_after_turn1 = opus.attempts();
        assert!(fb.stream(request()).is_ok());
        assert_eq!(
            opus.attempts(),
            opus_attempts_after_turn1,
            "sticky: turn 2 must start at the successful model"
        );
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
        let mut fb = wrapper(
            vec![primary.clone()],
            vec![1],
            RecordingSleeper::default(),
            Notifications::default(),
        );
        assert!(fb.stream(request()).is_err());
        assert_eq!(primary.attempts(), 3);
        assert!(fb.stream(request()).is_ok(), "counts are per-turn");
        assert_eq!(primary.attempts(), 4);
    }

    #[test]
    fn fallback_non_retryable_immediate() {
        // F13: 403 stops everything — no model OR provider fallback, 1 attempt.
        let opus = ScriptedClient::new("opus", vec![Err(err("status: 403 forbidden"))]);
        let sonnet = ScriptedClient::new("sonnet", vec![Ok(ok_outcome())]);
        let glm = ScriptedClient::new("glm", vec![Ok(ok_outcome())]);
        let mut fb = wrapper(
            vec![opus.clone(), sonnet.clone(), glm.clone()],
            vec![2, 1],
            RecordingSleeper::default(),
            Notifications::default(),
        );
        let error = fb.stream(request()).expect_err("403 must surface");
        assert!(error.to_string().contains("403"));
        assert_eq!(opus.attempts(), 1);
        assert_eq!(sonnet.attempts(), 0);
        assert_eq!(glm.attempts(), 0);
    }

    #[test]
    fn fallback_all_exhausted_last_error() {
        // F6: everything exhausted → the LAST model's actual error, verbatim.
        let opus = ScriptedClient::new("opus", ScriptedClient::exhausted_429());
        let glm = ScriptedClient::new("glm", ScriptedClient::exhausted_429());
        let gpt = ScriptedClient::new(
            "gpt",
            vec![Err(err("status: 429 rate limit on the last model"))],
        );
        let mut fb = wrapper(
            vec![opus, glm, gpt],
            vec![1, 1, 1],
            RecordingSleeper::default(),
            Notifications::default(),
        );
        let error = fb.stream(request()).expect_err("all models exhausted");
        assert!(
            error.to_string().contains("last model"),
            "expected the last actual error, got: {error}"
        );
    }

    #[test]
    fn fallback_provider_ring_circular() {
        // F9: glm starts as primary (index 0), succeeds turn 1 → sticky.
        // Turn 2: glm fails → ring continues: opus (next), gpt (wrap). Each 3 attempts.
        let glm = ScriptedClient::new(
            "glm",
            vec![
                Ok(ok_outcome()),                   // turn 1: succeeds → sticky on glm
                Err(err("status: 429 rate limit")), // turn 2: exhausts (3 attempts)
                Err(err("status: 429 rate limit")),
                Err(err("status: 429 rate limit")),
            ],
        );
        let opus = ScriptedClient::new("opus", ScriptedClient::exhausted_429());
        let gpt = ScriptedClient::new("gpt", ScriptedClient::exhausted_429());
        let mut fb = wrapper(
            vec![glm.clone(), opus.clone(), gpt.clone()],
            vec![1, 1, 1],
            RecordingSleeper::default(),
            Notifications::default(),
        );
        assert!(fb.stream(request()).is_ok());
        assert_eq!((opus.attempts(), gpt.attempts()), (0, 0));
        assert!(fb.stream(request()).is_err());
        // Ring order from glm: opus (next), then gpt (wrap). All tried 3x.
        assert_eq!(opus.attempts(), 3);
        assert_eq!(gpt.attempts(), 3);
    }

    #[test]
    fn non_retryable_resets_sticky_to_primary() {
        // chela#442: sticky on gpt (index 2) after GLM outage. gpt returns 404
        // (NonRetryable). Next turn must start at primary (glm, index 0), not
        // retry gpt forever.
        let glm = ScriptedClient::new(
            "glm",
            vec![
                Err(err("status: 429 rate limit")), // turn 1: exhaust
                Err(err("status: 429 rate limit")),
                Err(err("status: 429 rate limit")),
                Ok(ok_outcome()), // turn 3: primary works again
            ],
        );
        let sonnet = ScriptedClient::new(
            "sonnet",
            vec![
                Err(err("status: 429 rate limit")), // turn 1: exhaust
                Err(err("status: 429 rate limit")),
                Err(err("status: 429 rate limit")),
            ],
        );
        let gpt = ScriptedClient::new(
            "gpt",
            vec![
                Ok(ok_outcome()),                             // turn 1: succeeds → sticky
                Err(err("status: 404 model does not exist")), // turn 2: NonRetryable
            ],
        );
        let mut fb = wrapper(
            vec![glm.clone(), sonnet.clone(), gpt.clone()],
            vec![2, 1],
            RecordingSleeper::default(),
            Notifications::default(),
        );
        assert!(
            fb.stream(request()).is_ok(),
            "turn 1: gpt fallback succeeds"
        );
        assert!(fb.stream(request()).is_err(), "turn 2: gpt 404 fails");
        let (glm_t2, sonnet_t2, gpt_t2) = (glm.attempts(), sonnet.attempts(), gpt.attempts());
        // Key assertion: sticky reset to primary, so turn 3 starts AND ends at glm —
        // nothing else is touched, and the dead gpt is never retried.
        assert!(fb.stream(request()).is_ok(), "turn 3: glm primary works");
        assert_eq!(glm.attempts(), glm_t2 + 1, "turn 3 must start at glm");
        assert_eq!(sonnet.attempts(), sonnet_t2, "turn 3 must not reach sonnet");
        assert_eq!(gpt.attempts(), gpt_t2, "turn 3 must not retry the dead gpt");
    }

    #[test]
    fn non_retryable_request_error_keeps_sticky() {
        // chela#442 review: a request-shaped NonRetryable error (content policy)
        // on the sticky model says nothing about the model's health — sticky
        // must NOT reset, or a down primary gets re-probed (3 attempts + backoff)
        // on every subsequent turn.
        let glm = ScriptedClient::new("glm", ScriptedClient::exhausted_429());
        let gpt = ScriptedClient::new(
            "gpt",
            vec![
                Ok(ok_outcome()),           // turn 1: succeeds via ring → sticky
                Err(err("content policy")), // turn 2: NonRetryable, request-shaped
                Ok(ok_outcome()),           // turn 3: still sticky on gpt
            ],
        );
        let mut fb = wrapper(
            vec![glm.clone(), gpt.clone()],
            vec![1, 1],
            RecordingSleeper::default(),
            Notifications::default(),
        );
        assert!(
            fb.stream(request()).is_ok(),
            "turn 1: gpt via ring succeeds"
        );
        let glm_t1 = glm.attempts();
        assert!(
            fb.stream(request()).is_err(),
            "turn 2: content policy fails"
        );
        assert!(fb.stream(request()).is_ok(), "turn 3: gpt still sticky");
        assert_eq!(
            glm.attempts(),
            glm_t1,
            "turn 3 must not re-probe the down primary"
        );
        assert_eq!(gpt.attempts(), 3, "turn 3 starts at the sticky gpt");
    }

    #[test]
    fn is_model_gone_classification() {
        for gone in [
            "status: 404 model does not exist",
            "anthropic api returned 404 Not Found: The model `gpt-5.5` does not exist or you do not have access to it.",
            "model_not_found",
        ] {
            assert!(is_model_gone(&err(gone)), "case: {gone}");
        }
        for kept in [
            "content policy",
            "status: 400 bad request",
            "json parse error",
            "token 404 in body",
        ] {
            assert!(!is_model_gone(&err(kept)), "case: {kept}");
        }
    }

    #[test]
    fn model_circular_within_sticky_group() {
        // R6 #27: sticky on models[1] of a 3-model group; it exhausts →
        // models[2], then WRAPS to models[0]. Earlier siblings are not skipped.
        let opus = ScriptedClient::new(
            "opus",
            vec![
                Err(err("status: 429")), // turn 1: exhausts (attempts 1-3)
                Err(err("status: 429")),
                Err(err("status: 429")),
                Ok(ok_outcome()), // turn 2 wrap: succeeds
            ],
        );
        let sonnet = ScriptedClient::new(
            "sonnet",
            vec![
                Ok(ok_outcome()),                   // turn 1: succeeds → sticky (0,1)
                Err(err("status: 429 rate limit")), // turn 2: exhausts (attempts 2-4)
                Err(err("status: 429")),
                Err(err("status: 429")),
            ],
        );
        let haiku = ScriptedClient::new(
            "haiku",
            vec![Err(err("status: 429 rate limit on haiku"))], // turn 2: exhausts
        );
        let mut fb = wrapper(
            vec![opus.clone(), sonnet.clone(), haiku.clone()],
            vec![3],
            RecordingSleeper::default(),
            Notifications::default(),
        );
        // Turn 1: opus exhausts → sonnet succeeds. Sticky = (group 0, model 1).
        assert!(fb.stream(request()).is_ok());
        assert_eq!(sonnet.attempts(), 1);
        // Turn 2: sonnet exhausts → haiku (model 2) exhausts → WRAP to opus,
        // which now succeeds. The ring within the group covered every model.
        assert!(fb.stream(request()).is_ok());
        assert_eq!(haiku.attempts(), 3);
        assert_eq!(opus.attempts(), 4, "the wrap must retry models[0]");
    }

    #[test]
    fn model_switch_callback_all_groups() {
        // R6 #26/F7: callback fires before EVERY candidate switch — model to
        // model inside the active group, and the first model of a new group.
        let notes = Notifications::default();
        let opus = ScriptedClient::new("opus", ScriptedClient::exhausted_429());
        let sonnet = ScriptedClient::new("sonnet", ScriptedClient::provider_down_502());
        let glm = ScriptedClient::new("glm", vec![Ok(ok_outcome())]);
        let mut fb = wrapper(
            vec![opus, sonnet, glm],
            vec![2, 1],
            RecordingSleeper::default(),
            notes.clone(),
        );
        assert!(fb.stream(request()).is_ok());
        assert_eq!(
            *notes.switches.lock().unwrap(),
            vec![
                ("opus".to_string(), "sonnet".to_string()),
                ("sonnet".to_string(), "glm".to_string()),
            ]
        );
    }

    #[test]
    fn fallback_reset_all_back_to_primary() {
        // F11: sticky on glm → reset_conversation() → back to the primary,
        // every inner client reset, ping context dropped.
        let opus = ScriptedClient::new(
            "opus",
            vec![
                Err(err("status: 429")),
                Err(err("status: 429")),
                Err(err("status: 429")),
                Ok(ok_outcome()),
            ],
        );
        let glm = ScriptedClient::new("glm", vec![Ok(ok_outcome())]);
        let mut fb = wrapper(
            vec![opus.clone(), glm.clone()],
            vec![1, 1],
            RecordingSleeper::default(),
            Notifications::default(),
        );
        assert!(fb.stream(request()).is_ok()); // sticky → glm
        fb.set_ping_context(PingContext {
            caller: "psak".to_string(),
            tmux_target: None,
            reply_path: "/tmp/x".to_string(),
        });
        fb.reset_conversation().expect("reset");
        assert_eq!(*glm.resets.lock().unwrap(), 1);
        assert_eq!(*opus.resets.lock().unwrap(), 1);
        // Turn after reset starts at the primary (opus), which now succeeds.
        assert!(fb.stream(request()).is_ok());
        assert_eq!(opus.attempts(), 4);
    }

    #[test]
    fn fallback_ping_context_applied_to_same_turn_fallback() {
        // F12: the wrapper stores the ping context; the model the SAME turn
        // falls back to receives it.
        let opus = ScriptedClient::new("opus", ScriptedClient::exhausted_429());
        let sonnet = ScriptedClient::new("sonnet", vec![Ok(ok_outcome())]);
        let mut fb = wrapper(
            vec![opus, sonnet.clone()],
            vec![2],
            RecordingSleeper::default(),
            Notifications::default(),
        );
        fb.set_ping_context(PingContext {
            caller: "psak".to_string(),
            tmux_target: Some("cw-1".to_string()),
            reply_path: "/tmp/reply".to_string(),
        });
        assert!(fb.stream(request()).is_ok());
        assert_eq!(sonnet.ping_callers(), vec!["psak".to_string()]);
    }

    #[test]
    fn fallback_task_state_context_reaches_every_candidate() {
        // chela#285 review H1: the kernel pushes task state every turn; the
        // wrapper must forward it so an agent/ primary under --fallback does
        // not run its bridge task tools against `None`.
        let opus = ScriptedClient::new("opus", vec![Ok(ok_outcome())]);
        let mut fb = wrapper(
            vec![opus.clone()],
            vec![1],
            RecordingSleeper::default(),
            Notifications::default(),
        );
        fb.set_task_state_context(Some(TaskState::new("ship it")));
        assert!(fb.stream(request()).is_ok());
        assert_eq!(opus.recorded_task_goals(), vec!["ship it".to_string()]);
    }

    #[test]
    fn fallback_task_state_context_applied_to_same_turn_fallback() {
        // Mirror of F12: the candidate a mid-turn failover lands on must
        // still get the turn's task state.
        let opus = ScriptedClient::new("opus", ScriptedClient::exhausted_429());
        let sonnet = ScriptedClient::new("sonnet", vec![Ok(ok_outcome())]);
        let mut fb = wrapper(
            vec![opus, sonnet.clone()],
            vec![2],
            RecordingSleeper::default(),
            Notifications::default(),
        );
        fb.set_task_state_context(Some(TaskState::new("ship it")));
        assert!(fb.stream(request()).is_ok());
        assert_eq!(sonnet.recorded_task_goals(), vec!["ship it".to_string()]);
    }

    #[test]
    fn fallback_task_state_update_flows_back_from_active_client() {
        // The bridge's mutation must survive the wrapper: `take` on the
        // wrapper must reach the ACTIVE client's pending update, exactly once.
        let opus = ScriptedClient::new("opus", vec![Ok(ok_outcome())]);
        let mut fb = wrapper(
            vec![opus.clone()],
            vec![1],
            RecordingSleeper::default(),
            Notifications::default(),
        );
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
        let mut fb = wrapper(
            vec![opus],
            vec![1],
            RecordingSleeper::default(),
            Notifications::default(),
        );
        assert!(fb.stream(request()).is_ok());
        assert!(fb.take_task_state_update().is_none());
    }

    #[test]
    fn fallback_reset_clears_task_state_context() {
        // reset_conversation must drop the stored task state with the ping
        // context — stale state must not survive into a new conversation.
        let opus = ScriptedClient::new("opus", vec![Ok(ok_outcome())]);
        let mut fb = wrapper(
            vec![opus.clone()],
            vec![1],
            RecordingSleeper::default(),
            Notifications::default(),
        );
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
            Notifications::default(),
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
        // matches PROVIDER_PHRASES and the fallback skips the entire group.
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

    // ── group planning (R6 #29, F17 shape) ──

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
        let groups = plan_provider_groups("claude-opus-4-6", &specs);
        assert_eq!(
            groups,
            vec![(
                "anthropic".to_string(),
                vec!["claude-opus-4-6".to_string(), "claude-sonnet-5".to_string(),]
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
        assert_eq!(normalize_model_name("opus"), "claude-opus-4-6");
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
            Notifications::default(),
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
        let mut fb = wrapper(
            vec![a, b],
            vec![1, 1],
            RecordingSleeper::default(),
            Notifications::default(),
        );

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
        let a = ScriptedClient::new("a", vec![Err(err("status: 429 slow down"))]);
        let b = ScriptedClient::new(
            "b",
            vec![Err(err("anthropic api returned 502 Bad Gateway"))],
        );
        let c = ScriptedClient::new("c", vec![Err(err("connection refused"))]);
        let clients = vec![a.clone(), b.clone(), c.clone()];
        let mut fb = wrapper(
            clients,
            vec![1, 1, 1],
            RecordingSleeper::default(),
            Notifications::default(),
        );

        // Drain the ring so every client is attempted and the call fails.
        let result = fb.stream(ApiRequest {
            system_prompt: Vec::new(),
            messages: Vec::new(),
        });
        assert!(result.is_err(), "fixture: the ring must exhaust");

        fb.rollback_failed_turn();
        for (client, name) in [(a.clone(), "a"), (b.clone(), "b"), (c.clone(), "c")] {
            assert_eq!(
                *client.rollbacks.lock().unwrap(),
                1,
                "rollback must reach client {name}"
            );
        }
        // And it must NOT have reset the sticky position semantics —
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
    fn provider_labeled_model_gone_detection() {
        for provider in ["zai", "anthropic", "codex", "openai", "api"] {
            let msg = format!("{provider} returned 404 Not Found: model not found");
            assert!(
                is_model_gone(&err(&msg)),
                "'{provider} returned 404' with model phrase must be model-gone"
            );
        }
        let contextual_404 = "zai returned 404 Not Found: {}";
        assert!(
            is_model_gone(&err(contextual_404)),
            "contextual 404 from labeled provider must be model-gone"
        );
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
    fn set_active_moves_sticky_position() {
        // /model <name> within the chain: the sticky position moves and the
        // NEXT stream() starts there (same F5 persistence as a fallback move).
        let opus = ScriptedClient::new("opus", ScriptedClient::exhausted_429());
        let glm = ScriptedClient::new("glm", vec![Ok(ok_outcome())]);
        let mut fb = wrapper(
            vec![opus, glm.clone()],
            vec![1, 1],
            RecordingSleeper::default(),
            Notifications::default(),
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
        let mut fb = wrapper(
            vec![opus],
            vec![1],
            RecordingSleeper::default(),
            Notifications::default(),
        );
        assert!(fb.set_active(0, 1).is_err());
        assert!(fb.set_active(5, 0).is_err());
        assert_eq!(
            fb.active_model(),
            Some("opus"),
            "failed switch keeps sticky"
        );
    }

    // chela#518
    #[test]
    fn find_model_returns_position() {
        let opus = ScriptedClient::new("opus", vec![Ok(ok_outcome())]);
        let glm = ScriptedClient::new("glm", vec![Ok(ok_outcome())]);
        let fb = wrapper(
            vec![opus, glm],
            vec![1, 1],
            RecordingSleeper::default(),
            Notifications::default(),
        );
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
    // plan_provider_groups — same-provider models share a group (F2 failover),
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
    fn exhausted_returns_all_exhausted_kind() {
        // Phase 2: ring exhaustion is TAGGED, not just the last raw error —
        // the interactive REPL keys its /model + /retry recovery on this.
        let opus = ScriptedClient::new("opus", ScriptedClient::exhausted_429());
        let glm = ScriptedClient::new("glm", ScriptedClient::exhausted_429());
        let mut fb = wrapper(
            vec![opus, glm],
            vec![1, 1],
            RecordingSleeper::default(),
            Notifications::default(),
        );
        let error = fb.stream(request()).expect_err("all models 429");
        assert!(error.is_all_exhausted(), "ring exhaustion is tagged");
        assert!(
            error.to_string().contains("429"),
            "original message preserved for display"
        );
    }

    #[test]
    fn available_models_marks_active() {
        let opus = ScriptedClient::new("opus", vec![Ok(ok_outcome())]);
        let glm = ScriptedClient::new("glm", vec![Ok(ok_outcome())]);
        let fb = wrapper(
            vec![opus, glm],
            vec![1, 1],
            RecordingSleeper::default(),
            Notifications::default(),
        );
        let models = fb.available_models();
        assert_eq!(models.len(), 2);
        assert!(models[0].2, "primary is active at start");
        assert!(!models[1].2);
    }
}
