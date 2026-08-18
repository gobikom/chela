//! chela#325 — bare client construction and `FallbackApiClient` wiring for
//! the CLI's `--fallback` flag.
//!
//! Lives in this crate rather than the `chela` CLI crate: `chela`'s own
//! `loc-budget.toml` budget holds it to CLI-glue-only (flag parsing,
//! dispatch), the same discipline that already keeps ChatGPT/Codex provider
//! logic in `chela-providers` rather than `main.rs`. This module's first
//! revision lived in `main.rs` and raised that crate's budget instead — a
//! real review finding (chela#325 review), since the crate's tight budget
//! exists precisely to make "does this belong here" visible, not to be
//! raised past when the answer is no. `chela-tools` already holds the
//! per-provider runtime client wrappers ([`crate::AnthropicRuntimeClient`],
//! [`crate::OpenAIRuntimeClient`], [`crate::ChatGptCodexRuntimeClient`]) that
//! this module builds, so it is the natural home for the construction logic
//! around them too — `main.rs` only keeps `--fallback` flag parsing and a
//! single call into [`wrap_with_fallback`].
//!
//! Note this is a crate-boundary move, not an out-of-binary one:
//! `chela-tools` still compiles into the `chela` binary (it is a normal
//! dependency of the `chela` crate, not an MCP server chela's kernel talks
//! to over a process boundary — see `chela-rpc`'s `McpClient` for what that
//! actually looks like), so the workspace's total in-binary LOC is
//! unchanged. What moved is which crate's per-crate budget the logic counts
//! against, and that crate's budget history is the reviewable record of it.

use std::collections::BTreeSet;

use chela_kernel::{ApiClient, ChelaConfig};
use chela_providers::fallback::{
    normalize_model_name, plan_provider_groups, provider_name_for_model, FallbackApiClient,
};
use chela_providers::{
    anthropic_oauth_config, oauth_token_is_expired, resolve_saved_oauth_token,
    resolve_startup_auth, AuthSource, Credential, ProviderKind,
};

use crate::{AnthropicRuntimeClient, ChatGptCodexRuntimeClient, OpenAIRuntimeClient};

/// Resolve the [`AuthSource`] for a fallback `model`.
///
/// `use_subscription_auth` mirrors `build_runtime`'s `--auth subscription`
/// handling (chela#103 M4) for the ONE provider it can apply to: subscription
/// auth is a stored Anthropic OAuth token, so GLM/OpenAI/Codex fallbacks
/// always resolve from environment/file regardless of this flag. Without this
/// check, a subscription-only operator (no `ANTHROPIC_API_KEY` in the
/// environment) would have every Anthropic fallback candidate silently
/// dropped by [`build_bare_client`]'s AC4 warn-and-skip path — 100%
/// reproducible, not an edge case (chela#325 review).
fn resolve_fallback_auth(
    model: &str,
    use_subscription_auth: bool,
    config: &ChelaConfig,
) -> Result<AuthSource, String> {
    if use_subscription_auth && ProviderKind::detect(model) == ProviderKind::Anthropic {
        let oauth_config = config
            .oauth()
            .cloned()
            .unwrap_or_else(anthropic_oauth_config);
        return match resolve_saved_oauth_token(&oauth_config) {
            Ok(Some(tokens)) if !oauth_token_is_expired(&tokens) => Ok(AuthSource::BearerToken(
                Credential::new(tokens.access_token),
            )),
            Ok(Some(_)) => Err(format!(
                "fallback {model}: stored OAuth token is expired — run `chela login` to refresh"
            )),
            Ok(None) => Err(format!(
                "fallback {model}: no stored OAuth token found — run `chela login` first"
            )),
            Err(error) => Err(format!("fallback {model}: OAuth token resolution: {error}")),
        };
    }
    resolve_startup_auth(model).map_err(|error| format!("auth for fallback {model}: {error}"))
}

/// Build a bare API client for `model`: auth resolution + client
/// construction only — NO bridge, extra_tools, or skill_spec wiring
/// (chela#325). Fallback clients only ever need bare streaming capability:
/// the bridge and tool surface live on the primary client and the shared
/// executor, not on each provider connection. Kept deliberately separate
/// from `build_runtime`'s primary construction path (which still needs the
/// full wiring) rather than parameterising one function for both — the
/// primary path's bridge/extra_tools threading is exactly what a fallback
/// client must NOT receive, so a shared function would need a bypass flag on
/// every arm instead of one.
///
/// Errors are returned as a `String` rather than propagated as
/// `ExitCode`/`ApiError`: a fallback that fails to build (auth missing,
/// init error) is AC4 — the caller logs a warning and skips it, startup is
/// not blocked.
pub fn build_bare_client(
    model: &str,
    config: &ChelaConfig,
    allowed: &BTreeSet<String>,
    use_subscription_auth: bool,
) -> Result<Box<dyn ApiClient>, String> {
    let kind = ProviderKind::detect(model);
    let loop_config = config.loop_config().clone();

    match kind {
        ProviderKind::ChatGptCodex => {
            // No `auth`/`resolve_fallback_auth` call here: ChatGptCodex has its
            // own file-based auth (below), so calling it first (as an earlier
            // revision did, unconditionally, for every arm) resolved and threw
            // away a result this arm never reads.
            let runtime = tokio::runtime::Runtime::new()
                .map_err(|error| format!("tokio runtime for {model}: {error}"))?;
            let resolution = runtime
                .block_on(chela_providers::codex_auth_store::resolve_for_profile(
                    "default",
                ))
                .map_err(|error| format!("codex auth for {model}: {error}"))?;
            let codex_auth = resolution.ok_or_else(|| {
                format!(
                    "no ChatGPT/Codex auth found for fallback {model} — run `chela login codex`"
                )
            })?;
            let client = chela_providers::responses_api::ResponsesApiClient::new(
                Credential::new(codex_auth.access_token),
                codex_auth.account_id,
            )
            .with_base_url(ProviderKind::ChatGptCodex.resolve_base_url());
            finish(
                model,
                ChatGptCodexRuntimeClient::new_from_client(
                    client,
                    model,
                    loop_config,
                    allowed.clone(),
                ),
            )
        }
        ProviderKind::OpenAI | ProviderKind::GLM => {
            let auth = resolve_fallback_auth(model, use_subscription_auth, config)?;
            let api_key = match &auth {
                AuthSource::ApiKey(key) => key.clone(),
                _ => {
                    return Err(format!(
                        "{kind:?} requires API key auth for fallback {model}"
                    ))
                }
            };
            let client = chela_providers::openai::OpenAIClient::new(api_key)
                .with_base_url(kind.resolve_base_url());
            finish(
                model,
                OpenAIRuntimeClient::new_from_client(client, model, loop_config, allowed.clone()),
            )
        }
        ProviderKind::Anthropic => {
            let auth = resolve_fallback_auth(model, use_subscription_auth, config)?;
            finish(
                model,
                AnthropicRuntimeClient::with_auth(auth, model, loop_config, allowed.clone()),
            )
        }
    }
}

/// Box a successfully constructed runtime client as `dyn ApiClient`, or
/// format its init error the same way every `build_bare_client` arm did by
/// hand (chela#325 review — the three arms' tails were byte-for-byte
/// identical modulo the concrete client type).
fn finish<C: ApiClient + 'static, E: std::fmt::Display>(
    model: &str,
    result: Result<C, E>,
) -> Result<Box<dyn ApiClient>, String> {
    result
        .map(|client| Box::new(client) as Box<dyn ApiClient>)
        .map_err(|error| format!("init fallback {model}: {error}"))
}

/// Wrap `primary` with [`FallbackApiClient`] when `fallback_models` names any
/// models. No `--fallback` (`fallback_models` empty) → `primary` returned
/// unchanged (AC3).
///
/// `primary_model` is run through [`normalize_model_name`] (chela#325
/// review): `plan_provider_groups` only normalizes the `--fallback` specs, so
/// an un-normalized primary alias (`opus`) next to an already-canonical
/// fallback (`claude-opus-4-6`) failed the group's own dedup check and built
/// a redundant client for the same model under two spellings.
///
/// The add_provider/add_model bookkeeping itself lives in
/// [`fold_fallback_groups`] — see its doc comment for the invariant it
/// maintains.
pub fn wrap_with_fallback(
    primary: Box<dyn ApiClient>,
    primary_model: &str,
    fallback_models: &[String],
    config: &ChelaConfig,
    allowed: &BTreeSet<String>,
    use_subscription_auth: bool,
) -> Box<dyn ApiClient> {
    if fallback_models.is_empty() {
        return primary;
    }

    let primary_model = normalize_model_name(primary_model);
    let specs: Vec<(String, Vec<String>)> = fallback_models
        .iter()
        .map(|raw| {
            let normalized = normalize_model_name(raw);
            (
                provider_name_for_model(&normalized).to_string(),
                vec![normalized],
            )
        })
        .collect();
    let groups = plan_provider_groups(&primary_model, &specs);
    let primary_provider = provider_name_for_model(&primary_model);

    let fb = FallbackApiClient::new(primary_provider.to_string(), primary, primary_model.clone());
    let (fb, added) = fold_fallback_groups(fb, &groups, |fb_model| {
        build_bare_client(fb_model, config, allowed, use_subscription_auth)
    });
    if added == 0 {
        eprintln!(
            "[fallback] WARNING: none of the {} requested --fallback model(s) could be built — \
             running WITHOUT fallback protection. See warnings above for per-model causes.",
            fallback_models.len()
        );
    }

    Box::new(fb.on_fallback(|from, to| {
        eprintln!("═══ FALLBACK: {from} → {to} ═══");
    }))
}

/// Fold `groups` into `fb` via `build`, one model at a time. Split out of
/// [`wrap_with_fallback`] so the add_provider/add_model bookkeeping — the
/// part chela#325 review found broken — is testable with a scripted `build`
/// closure instead of real auth/network.
///
/// The primary's provider/model are read from `groups[0]`, not passed in
/// separately: [`plan_provider_groups`] guarantees the primary's group is
/// always first and starts with the primary model, so `groups` alone is a
/// complete description — a second, independently-passed copy of the same
/// two facts is a value that could drift from the thing it describes.
///
/// Group membership is tracked by whether `provider` equals the primary's
/// provider name, not by a model's POSITION within its planned group: a
/// position-based rule (`i == 0` starts a new provider) breaks if that
/// group's first fallback model fails to build (AC4 skip) and a later one in
/// the same group succeeds — it would misroute the later model into
/// `add_model` on whatever group is currently last in `fb`, corrupting F3
/// provider-down grouping. Tracking "has THIS provider's group been created
/// yet" directly sidesteps the position invariant entirely.
fn fold_fallback_groups(
    mut fb: FallbackApiClient,
    groups: &[(String, Vec<String>)],
    mut build: impl FnMut(&str) -> Result<Box<dyn ApiClient>, String>,
) -> (FallbackApiClient, usize) {
    let primary_provider = groups.first().map_or("", |(provider, _)| provider.as_str());
    let primary_model = groups
        .first()
        .and_then(|(_, models)| models.first())
        .map_or("", String::as_str);

    let mut added = 0usize;
    for (provider, models) in groups {
        let mut group_exists = provider.as_str() == primary_provider;
        for fb_model in models {
            if fb_model == primary_model {
                continue;
            }
            match build(fb_model) {
                Ok(client) => {
                    if group_exists {
                        fb = fb.add_model(client, fb_model.clone());
                    } else {
                        fb = fb.add_provider(provider.clone(), client, fb_model.clone());
                        group_exists = true;
                    }
                    added += 1;
                }
                Err(warning) => {
                    eprintln!("[fallback] skipping {fb_model}: {warning}");
                }
            }
        }
    }
    (fb, added)
}

#[cfg(test)]
mod tests {
    use super::*;
    use chela_kernel::{ApiRequest, PingContext, RuntimeError, StreamOutcome};

    fn ok_outcome() -> StreamOutcome {
        StreamOutcome {
            events: Vec::new(),
            provider_finished: true,
        }
    }

    fn request() -> ApiRequest {
        ApiRequest {
            system_prompt: Vec::new(),
            messages: Vec::new(),
        }
    }

    /// Scripted stand-in for a built provider client: returns one fixed
    /// outcome on every `stream()` call. Enough to drive
    /// `FallbackApiClient`'s provider-down classification without a real
    /// network call.
    struct ScriptedClient(Result<StreamOutcome, RuntimeError>);

    impl ApiClient for ScriptedClient {
        fn stream(&mut self, _request: ApiRequest) -> Result<StreamOutcome, RuntimeError> {
            match &self.0 {
                Ok(outcome) => Ok(outcome.clone()),
                Err(error) => Err(RuntimeError::new(error.to_string())),
            }
        }

        fn reset_conversation(&mut self) -> Result<(), RuntimeError> {
            Ok(())
        }

        fn set_ping_context(&mut self, _ping: PingContext) {}
    }

    fn provider_down() -> Result<StreamOutcome, RuntimeError> {
        // Matches the exact shape FallbackApiClient classifies as
        // provider-down (F3) — see fallback.rs's own `provider_down_502`.
        Err(RuntimeError::new(
            "anthropic api returned 502 Bad Gateway: upstream",
        ))
    }

    /// See [`fold_fallback_groups`]'s doc comment for the invariant this
    /// proves behaviourally: the primary is scripted provider-down, so a
    /// fold that merged `glm-good` into the primary's group (the pre-fix,
    /// position-based bug) would skip `glm-good` right along with the
    /// primary and the whole call would fail; a correct fold gives
    /// `glm-good` its own group, tried next.
    #[test]
    fn a_build_failure_at_the_start_of_a_group_does_not_swallow_a_later_model_into_the_wrong_group()
    {
        let primary = Box::new(ScriptedClient(provider_down())) as Box<dyn ApiClient>;
        let fb = FallbackApiClient::new("anthropic".to_string(), primary, "opus-primary".into());

        let groups = vec![
            ("anthropic".to_string(), vec!["opus-primary".to_string()]),
            (
                "zai".to_string(),
                vec!["glm-bad".to_string(), "glm-good".to_string()],
            ),
        ];
        let (fb, added) = fold_fallback_groups(fb, &groups, |model| {
            if model == "glm-bad" {
                Err("simulated build failure".to_string())
            } else {
                Ok(Box::new(ScriptedClient(Ok(ok_outcome()))) as Box<dyn ApiClient>)
            }
        });
        assert_eq!(added, 1, "one model should have been added successfully");

        let mut fb = fb;
        let outcome = fb.stream(request());
        assert!(
            outcome.is_ok(),
            "glm-good must form its own provider group and be tried after the primary's \
             provider-down skip, not be merged into the primary's group and skipped with it: {outcome:?}"
        );
    }

    /// AC3: no fallback models -> the primary is returned untouched, not
    /// wrapped in `FallbackApiClient`. Proven behaviourally rather than by
    /// pointer identity: `FallbackApiClient` retries a failing model up to 3
    /// times (with backoff) before giving up, so a client that always fails
    /// gets `stream()` called exactly once when unwrapped, and 3 times if it
    /// was (incorrectly) wrapped anyway.
    #[test]
    fn wrap_with_fallback_is_a_no_op_with_no_fallback_models() {
        struct CountingClient(std::sync::Arc<std::sync::atomic::AtomicUsize>);
        impl ApiClient for CountingClient {
            fn stream(&mut self, _request: ApiRequest) -> Result<StreamOutcome, RuntimeError> {
                self.0.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                Err(RuntimeError::new("boom"))
            }
        }
        let calls = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let primary = Box::new(CountingClient(calls.clone())) as Box<dyn ApiClient>;

        let config = ChelaConfig::defaults_in("/tmp/chela-fallback-client-test-home");
        let allowed = BTreeSet::new();
        let mut wrapped =
            wrap_with_fallback(primary, "claude-opus-4-6", &[], &config, &allowed, false);

        let _ = wrapped.stream(request());
        assert_eq!(
            calls.load(std::sync::atomic::Ordering::SeqCst),
            1,
            "empty fallback_models must not wrap the primary in FallbackApiClient's retry loop"
        );
    }
}
