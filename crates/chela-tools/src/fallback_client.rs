//! chela#325 — bare client construction and `FallbackApiClient` wiring for
//! the CLI's `--fallback` flag and the runtime `/model` command. chela#627:
//! these are candidates for manual `/model` switching only — nothing here
//! switches models automatically.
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

/// Shared API-key constructor for the primary and model-switch candidates.
pub fn build_openai_key_client(
    api_key: Credential,
    base_url: String,
    model: &str,
    loop_config: chela_kernel::LoopConfig,
    allowed: BTreeSet<String>,
    extra_tools: Vec<chela_rpc::McpToolDef>,
    redactor: chela_context::redactor::SecretRedactor,
) -> Result<Box<dyn ApiClient>, String> {
    use chela_providers::responses_api::{use_openai_responses, ResponsesApiClient};
    if use_openai_responses(ProviderKind::detect(model), model, &base_url) {
        let client =
            ResponsesApiClient::new_openai(api_key, &base_url, loop_config.max_output_tokens)
                .with_redactor(redactor);
        return Ok(Box::new(
            ChatGptCodexRuntimeClient::new_from_client(client, model, loop_config, allowed)?
                .with_extra_tools(extra_tools),
        ));
    }
    let client = chela_providers::openai::OpenAIClient::new(api_key)
        .with_base_url(base_url)
        .with_redactor(redactor);
    Ok(Box::new(
        OpenAIRuntimeClient::new_from_client(client, model, loop_config, allowed)?
            .with_extra_tools(extra_tools),
    ))
}

/// The OAuth config a `--auth subscription` Anthropic client authenticates and reloads with:
/// `Some` only for that one case (chela#1088). A client built with it remembers the origin of
/// its credential, so a reload never swaps the stored token for an env key.
pub fn subscription_oauth_for(
    model: &str,
    use_subscription_auth: bool,
    config: &ChelaConfig,
) -> Option<chela_kernel::OAuthConfig> {
    (use_subscription_auth && ProviderKind::detect(model) == ProviderKind::Anthropic).then(|| {
        config
            .oauth()
            .cloned()
            .unwrap_or_else(anthropic_oauth_config)
    })
}

/// The warning for a stored subscription token that is not an `sk-ant-oat` token (chela#247):
/// the Claude Code request shape is keyed on that prefix. Never carries the token.
#[must_use]
pub fn subscription_token_warning(auth: &AuthSource) -> Option<&'static str> {
    (!auth.is_subscription_oauth()).then_some(
        "[auth] WARNING: stored OAuth token does not look like an Anthropic subscription \
         token (expected sk-ant-oat…); the request will not get the Claude Code shape and \
         will likely be refused (chela#247)",
    )
}

/// The stored subscription OAuth token as a bearer credential, refreshed if expired. The
/// error text has no model prefix; callers add their own.
pub fn subscription_bearer_auth(
    oauth_config: &chela_kernel::OAuthConfig,
) -> Result<AuthSource, String> {
    match resolve_saved_oauth_token(oauth_config) {
        Ok(Some(tokens)) if !oauth_token_is_expired(&tokens) => {
            let auth = AuthSource::BearerToken(Credential::new(tokens.access_token));
            if let Some(warning) = subscription_token_warning(&auth) {
                chela_transport::feprintln!("{warning}");
            }
            Ok(auth)
        }
        Ok(Some(_)) => {
            Err("stored OAuth token is expired — run `chela login` to refresh".to_string())
        }
        Ok(None) => Err("no stored OAuth token found — run `chela login` first".to_string()),
        Err(error) => Err(format!("OAuth token resolution: {error}")),
    }
}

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
    if let Some(oauth_config) = subscription_oauth_for(model, use_subscription_auth, config) {
        return subscription_bearer_auth(&oauth_config)
            .map_err(|message| format!("candidate {model}: {message}"));
    }
    resolve_startup_auth(model).map_err(|error| format!("auth for candidate {model}: {error}"))
}

/// Build a bare API client for `model`: auth resolution + client
/// construction, plus `extra_tools` (chela#748 — a `/model` switch or
/// `--fallback` candidate must carry the same `skill`/MCP tools as the
/// primary, or they silently vanish on switch) and the session's secret
/// redactor (chela#825 — a candidate that skips it would send conversation
/// content to the candidate provider unredacted). The MCP bridge and
/// skill_spec still live on the primary client and the shared executor
/// (chela#325) — the tool *definitions* are copied onto each candidate here,
/// but bridge-backed tools are not — which is also why `agent/` models are
/// refused here. Kept deliberately separate from `build_runtime`'s primary
/// construction path (which still needs the full wiring) rather than
/// parameterising one function for both.
///
/// Errors are returned as a `String` rather than propagated as
/// `ExitCode`/`ApiError`: a candidate that fails to build (auth missing,
/// init error) is AC4 — `--fallback` logs a warning and skips it, `/model`
/// reports it and stays on the current model.
pub fn build_bare_client(
    model: &str,
    config: &ChelaConfig,
    allowed: &BTreeSet<String>,
    use_subscription_auth: bool,
    extra_tools: &[chela_rpc::McpToolDef],
    redactor: &chela_context::redactor::SecretRedactor,
) -> Result<Box<dyn ApiClient>, String> {
    // chela#639 review: agent/ (and chela/) models are subprocess clients whose
    // policy lives in their bridge; a bare build has none, so refuse them here —
    // the single construction point for both --fallback and /model.
    if model.starts_with(chela_providers::AGENT_MODEL_PREFIX)
        || model.starts_with(chela_providers::CHELA_MODEL_PREFIX)
    {
        return Err(format!(
            "{model}: agent/ models need their bridge — start with --model instead"
        ));
    }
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
                    "no ChatGPT/Codex auth found for candidate {model} — run `chela login codex`"
                )
            })?;
            let client = chela_providers::responses_api::ResponsesApiClient::new(
                Credential::new(codex_auth.access_token),
                codex_auth.account_id,
            )
            .with_base_url(
                ProviderKind::ChatGptCodex
                    .resolve_base_url()
                    .map_err(|error| error.to_string())?,
            )
            // chela#825: the primary always wires the secret redactor — a
            // candidate that skipped it would send conversation content to the
            // candidate provider unredacted.
            .with_redactor(redactor.clone());
            finish(
                model,
                ChatGptCodexRuntimeClient::new_from_client(
                    client,
                    model,
                    loop_config,
                    allowed.clone(),
                )
                .map(|c| {
                    if extra_tools.is_empty() {
                        c
                    } else {
                        c.with_extra_tools(extra_tools.to_vec())
                    }
                }),
            )
        }
        ProviderKind::Grok => {
            let runtime = tokio::runtime::Runtime::new()
                .map_err(|error| format!("tokio runtime for {model}: {error}"))?;
            let resolution = runtime
                .block_on(chela_providers::login_grok::resolve_grok_for_profile(
                    "default",
                ))
                .map_err(|error| format!("grok auth for {model}: {error}"))?;
            let grok_auth = resolution.ok_or_else(|| {
                format!("no Grok auth found for candidate {model} — run `chela login grok`")
            })?;
            let version = runtime.block_on(chela_providers::grok_auth::client_version_for_build());
            let client = chela_providers::responses_api::ResponsesApiClient::new(
                Credential::new(grok_auth.access_token),
                grok_auth.account_id,
            )
            .with_base_url(
                ProviderKind::Grok
                    .resolve_base_url()
                    .map_err(|error| error.to_string())?,
            )
            .with_flavor(chela_providers::responses_api::ResponsesFlavor::Grok { version })
            .with_redactor(redactor.clone());
            finish(
                model,
                ChatGptCodexRuntimeClient::new_from_client(
                    client,
                    model,
                    loop_config,
                    allowed.clone(),
                )
                .map(|c| {
                    if extra_tools.is_empty() {
                        c
                    } else {
                        c.with_extra_tools(extra_tools.to_vec())
                    }
                }),
            )
        }
        ProviderKind::OpenAI
        | ProviderKind::GLM
        | ProviderKind::DeepSeek
        | ProviderKind::OpenCode => {
            let auth = resolve_fallback_auth(model, use_subscription_auth, config)?;
            let api_key = match &auth {
                AuthSource::ApiKey(key) => key.clone(),
                _ => {
                    return Err(format!(
                        "{kind:?} requires API key auth for candidate {model}"
                    ))
                }
            };
            build_openai_key_client(
                api_key,
                kind.resolve_base_url().map_err(|error| error.to_string())?,
                model,
                loop_config,
                allowed.clone(),
                extra_tools.to_vec(),
                redactor.clone(),
            )
            .map_err(|error| format!("init candidate {model}: {error}"))
        }
        ProviderKind::Anthropic => {
            let auth = resolve_fallback_auth(model, use_subscription_auth, config)?;
            let subscription = subscription_oauth_for(model, use_subscription_auth, config);
            finish(
                model,
                AnthropicRuntimeClient::with_auth(auth, model, loop_config, allowed.clone()).map(
                    |c| {
                        // chela#1088: a reload keeps the credential's origin.
                        let c = match subscription {
                            Some(oauth) => c.with_subscription_reload(oauth),
                            None => c,
                        };
                        // chela#825: same redaction guarantee as the primary.
                        let c = c.with_redactor(redactor.clone());
                        if extra_tools.is_empty() {
                            c
                        } else {
                            c.with_extra_tools(extra_tools.to_vec())
                        }
                    },
                ),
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
        .map_err(|error| format!("init candidate {model}: {error}"))
}

/// Wrap `primary` with [`FallbackApiClient`] — always (chela#627), so `/model`
/// can add and switch candidates at runtime. `fallback_models` (`--fallback`)
/// only pre-builds candidates; nothing switches automatically.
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
    redactor: &chela_context::redactor::SecretRedactor,
) -> FallbackApiClient {
    let mut fb = build_fallback_client(
        primary,
        primary_model,
        fallback_models,
        config,
        allowed,
        use_subscription_auth,
        redactor,
    );
    // chela#544: check (and refresh) every candidate's credential once at
    // startup. Sync context only — per-client reloads `block_on` internally.
    fb.warm_up_credentials();
    // chela#639 review: CHELA_AUTH_BACKOFF_SECS overrides the 30/60/120 s auth
    // backoff; a non-UTF-8 value is passed on (lossy) so it is warned, not dropped.
    let raw = std::env::var_os("CHELA_AUTH_BACKOFF_SECS").map(|v| v.to_string_lossy().into_owned());
    fb.with_auth_backoff_override(raw)
}

/// Builds the (unboxed) `FallbackApiClient` behind [`wrap_with_fallback`],
/// with chela#882 PR-C's five rate-limit/concurrency config keys wired in.
/// Split out so tests can attach a test `Sleeper` before the final box
/// (`with_auth_backoff_override` + `Box::new` above hide the concrete type)
/// — see `wrap_with_fallback_applies_config_rate_limit_retries` and
/// `wrap_with_fallback_applies_config_provider_concurrency`.
fn build_fallback_client(
    primary: Box<dyn ApiClient>,
    primary_model: &str,
    fallback_models: &[String],
    config: &ChelaConfig,
    allowed: &BTreeSet<String>,
    use_subscription_auth: bool,
    redactor: &chela_context::redactor::SecretRedactor,
) -> FallbackApiClient {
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

    // chela#748: capture before `primary` moves into `FallbackApiClient::new`
    // below, so every candidate built for this group gets the same tools.
    let extra_tools = primary.extra_tools().to_vec();

    let fb = FallbackApiClient::new(primary_provider.to_string(), primary, primary_model.clone());
    // chela#1378 fix r1 (F4): the auth/rate-limit retry diagnostics echo the provider body.
    // Install the registered-secret display redactor as a plain closure (no new dependency).
    let redact_secrets = redactor.clone();
    let fb = fb.with_display_redactor(std::sync::Arc::new(move |text: &str| {
        redact_secrets.redact_for_display_json(text)
    }));
    let (fb, added) = fold_fallback_groups(fb, &groups, |fb_model| {
        build_bare_client(
            fb_model,
            config,
            allowed,
            use_subscription_auth,
            &extra_tools,
            redactor,
        )
    });
    if added == 0 && !fallback_models.is_empty() {
        chela_transport::feprintln!(
            "[fallback] WARNING: none of the {} --fallback model(s) could be built — \
             /model can still build them on demand. See warnings above.",
            fallback_models.len()
        );
    }
    // chela#882 PR-C: covers the primary, --fallback and /model candidates in
    // one call, since they all live inside this one wrapper. `build_bare_client`
    // (L1 clients) is untouched — L1 never retries rate limits (chela#882 PR-A).
    let loop_config = config.loop_config();
    fb.with_rate_limit_config(
        loop_config.rate_limit_max_retries,
        loop_config.rate_limit_backoff_min_secs,
        loop_config.rate_limit_backoff_max_secs,
        loop_config.retry_after_max_secs,
    )
    .with_provider_concurrency(loop_config.provider_concurrency)
    .with_provider_call_budget(loop_config.provider_call_budget_secs)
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
                    chela_transport::feprintln!(
                        "[fallback] skipping {fb_model}: {}",
                        chela_transport::scrub::scrub_one_line(&warning.to_string())
                    );
                }
            }
        }
    }
    (fb, added)
}

#[cfg(test)]
mod tests {

    /// chela#1088 review / chela#247: a stored token that is not an `sk-ant-oat` token gets
    /// the same warning at reload as at startup, and the warning never carries the token.
    #[test]
    fn a_non_oauth_stored_token_gets_the_startup_warning_and_an_oauth_one_does_not() {
        let odd = AuthSource::BearerToken(Credential::new("not-an-oat-SECRET-VALUE"));
        let warning = subscription_token_warning(&odd).expect("warns");
        assert!(warning.contains("sk-ant-oat") && !warning.contains("SECRET-VALUE"));
        let oauth = AuthSource::BearerToken(Credential::new("sk-ant-oat01-fake"));
        assert!(subscription_token_warning(&oauth).is_none());
    }

    /// chela#1088: only an Anthropic model under `--auth subscription` gets a reload origin.
    #[test]
    fn subscription_oauth_for_applies_to_anthropic_under_the_flag_only() {
        let config = ChelaConfig::defaults_in("/tmp/chela-fallback-client-test-home");
        assert!(subscription_oauth_for("claude-sonnet-5", true, &config).is_some());
        assert!(subscription_oauth_for("claude-sonnet-5", false, &config).is_none());
        assert!(subscription_oauth_for("glm-5", true, &config).is_none());
    }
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
            task_state: None,
            ledger_block: None,
            turn_skill: None,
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

    /// See [`fold_fallback_groups`]'s doc comment for the invariant: a fold
    /// that merged `glm-good` into the primary's group (the pre-fix,
    /// position-based bug) would list it under "anthropic"; a correct fold
    /// gives it its own "zai" group. chela#627: no automatic failover, so the
    /// grouping is asserted directly and the provider-down primary must
    /// surface its error instead of moving to `glm-good`.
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

        assert_eq!(
            fb.available_models(),
            vec![
                ("anthropic".to_string(), "opus-primary".to_string(), true),
                ("zai".to_string(), "glm-good".to_string(), false),
            ]
        );
        let mut fb = fb;
        assert!(
            fb.stream(request()).is_err(),
            "no automatic failover (chela#627)"
        );
    }

    /// Counts `reload_credentials` calls; shared by the warmup wiring tests.
    struct ReloadCounter(std::sync::Arc<std::sync::atomic::AtomicUsize>);
    impl ApiClient for ReloadCounter {
        fn stream(&mut self, _request: ApiRequest) -> Result<StreamOutcome, RuntimeError> {
            Err(RuntimeError::new("boom"))
        }
        fn reload_credentials(&mut self) -> Result<(), RuntimeError> {
            self.0.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            Ok(())
        }
    }

    fn wrap_counting_primary(model: &str, use_subscription_auth: bool) -> usize {
        let reloads = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let primary = Box::new(ReloadCounter(reloads.clone())) as Box<dyn ApiClient>;
        let config = ChelaConfig::defaults_in("/tmp/chela-fallback-client-test-home-warmup");
        let allowed = BTreeSet::new();
        let _wrapped = wrap_with_fallback(
            primary,
            model,
            &[],
            &config,
            &allowed,
            use_subscription_auth,
            &test_redactor(),
        );
        reloads.load(std::sync::atomic::Ordering::SeqCst)
    }

    /// chela#544: a Codex primary is warmed up (reloaded) exactly once.
    #[test]
    fn wrap_with_fallback_warms_up_candidate_credentials_once() {
        assert_eq!(wrap_counting_primary("chatgpt-codex/gpt-5.5", false), 1);
    }

    /// chela#544 review (Critical): an Anthropic primary under `--auth
    /// subscription` must never be reloaded by the warmup — the client reload
    /// is env-only and would swap the OAuth token for an env key.
    #[test]
    fn wrap_with_fallback_warmup_never_reloads_anthropic_subscription_primary() {
        assert_eq!(wrap_counting_primary("claude-opus-4-6", true), 0);
    }

    /// chela#627: no fallback models -> the primary is STILL wrapped, as the
    /// sole candidate, so `/model` can add and switch models at runtime.
    #[test]
    fn wrap_with_fallback_always_wraps_primary_as_sole_candidate() {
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
        let mut wrapped = wrap_with_fallback(
            primary,
            "claude-opus-4-6",
            &[],
            &config,
            &allowed,
            false,
            &test_redactor(),
        );

        // chela#627: wrapped even without --fallback, so /model works.
        assert_eq!(
            wrapped.available_models(),
            vec![("anthropic".to_string(), "claude-opus-4-6".to_string(), true)]
        );
        // "boom" is unclassified (non-retryable): one call, no failover.
        let _ = wrapped.stream(request());
        assert_eq!(calls.load(std::sync::atomic::Ordering::SeqCst), 1);
    }

    /// chela#639 review (security): a bare agent/ client has no bridge, so it
    /// would run Claude Code outside chela's policy — the builder refuses it.
    #[test]
    fn build_bare_client_refuses_agent_and_chela_prefixed_models() {
        let config = ChelaConfig::defaults_in("/tmp/chela-fallback-client-test-home");
        let allowed = BTreeSet::new();
        for model in ["agent/claude-opus-4-6", "chela/agent/claude-opus-4-6"] {
            let error = build_bare_client(model, &config, &allowed, false, &[], &test_redactor())
                .err()
                .unwrap_or_else(|| panic!("{model} must be refused"));
            assert!(error.contains("agent/ models need their bridge"), "{error}");
        }
    }

    /// DeepSeek and OpenCode candidates build through the OpenAI-compatible client, and a
    /// missing key fails with the provider's own variable.
    #[test]
    fn build_bare_client_builds_deepseek_and_opencode() {
        let _guard = crate::test_env_lock();
        let config = ChelaConfig::defaults_in("/tmp/chela-fallback-client-test-home");
        let allowed = BTreeSet::new();
        for (model, var) in [
            ("deepseek-flash", "DEEPSEEK_API_KEY"),
            ("opencode/deepseek-v4.1-flash", "OPENCODE_API_KEY"),
        ] {
            let previous = std::env::var_os(var);
            std::env::set_var(var, "test-key");
            let built = build_bare_client(model, &config, &allowed, false, &[], &test_redactor());
            std::env::remove_var(var);
            let error = build_bare_client(model, &config, &allowed, false, &[], &test_redactor())
                .err()
                .unwrap_or_else(|| panic!("{model} without a key must fail"));
            if let Some(value) = previous {
                std::env::set_var(var, value);
            }
            let client = built.unwrap_or_else(|error| panic!("{model}: {error}"));
            assert!(client.has_redactor(), "{model}");
            assert!(error.contains(var), "{model}: {error}");
        }
    }

    fn skill_tool_def() -> chela_rpc::McpToolDef {
        chela_rpc::McpToolDef {
            name: "skill".to_string(),
            description: "invoke a skill".to_string(),
            input_schema: serde_json::json!({"type": "object"}),
        }
    }

    #[test]
    fn openai_responses_primary_and_candidate_route_agree() {
        let _lock = crate::test_env_lock();
        let home = tempfile::tempdir().unwrap();
        let _key = crate::TestEnvVar::set("OPENAI_API_KEY", "fixture-key");
        let config = ChelaConfig::defaults_in(home.path());
        let official = ProviderKind::OpenAI.default_base_url();
        for (model, base, responses) in [
            ("gpt-5.4-mini", official, true),
            ("gpt-6.1-terra", "https://api.openai.com/v1/", true),
            ("gpt-5.3-x", official, false),
            ("gpt-6.1-terra", "http://127.0.0.1:1/v1", false),
        ] {
            let _base = crate::TestEnvVar::set("OPENAI_BASE_URL", base);
            let primary = build_openai_key_client(
                Credential::new("fixture-key"),
                base.into(),
                model,
                config.loop_config().clone(),
                BTreeSet::new(),
                Vec::new(),
                test_redactor(),
            )
            .unwrap();
            let candidate = build_bare_client(
                model,
                &config,
                &BTreeSet::new(),
                false,
                &[],
                &test_redactor(),
            )
            .unwrap();
            assert_eq!(
                primary.credential_fingerprint(),
                candidate.credential_fingerprint()
            );
            assert_eq!(
                candidate.credential_fingerprint().is_some(),
                responses,
                "{model} at {base}"
            );
        }
    }

    fn test_redactor() -> chela_context::redactor::SecretRedactor {
        let mut secrets = std::collections::HashMap::new();
        secrets.insert(
            "CHELA_TEST_SECRET".to_string(),
            "test-secret-value".to_string(),
        );
        chela_context::redactor::SecretRedactor::new(&secrets)
    }

    /// chela#748 AC1/AC3: a candidate built by `build_bare_client` must carry
    /// whatever `extra_tools` the caller passes — this is the one function
    /// both `/model` and `--fallback` route a candidate through, so fixing it
    /// here fixes both call sites.
    #[test]
    fn build_bare_client_carries_extra_tools_into_the_candidate() {
        let _guard = crate::test_env_lock();
        std::env::set_var("GLM_API_KEY", "test-glm-key");
        let config = ChelaConfig::defaults_in("/tmp/chela-fallback-client-test-home");
        let allowed = BTreeSet::new();
        let tools = vec![skill_tool_def()];

        let client = build_bare_client(
            "glm-5.2",
            &config,
            &allowed,
            false,
            &tools,
            &test_redactor(),
        )
        .unwrap_or_else(|error| panic!("build_bare_client failed: {error}"));
        std::env::remove_var("GLM_API_KEY");

        assert_eq!(client.extra_tools().len(), 1);
        assert_eq!(client.extra_tools()[0].name, "skill");
    }

    /// chela#748 AC2: a candidate built with no `extra_tools` carries none —
    /// the common case (most `--fallback` candidates are built before any
    /// extra_tools exist yet) must not panic or fabricate tools.
    #[test]
    fn build_bare_client_with_no_extra_tools_carries_none() {
        let _guard = crate::test_env_lock();
        std::env::set_var("GLM_API_KEY", "test-glm-key");
        let config = ChelaConfig::defaults_in("/tmp/chela-fallback-client-test-home");
        let allowed = BTreeSet::new();

        let client = build_bare_client("glm-5.2", &config, &allowed, false, &[], &test_redactor())
            .unwrap_or_else(|error| panic!("build_bare_client failed: {error}"));
        std::env::remove_var("GLM_API_KEY");

        assert!(client.extra_tools().is_empty());
    }

    /// chela#825: the primary client is always built with the secret redactor;
    /// a candidate built by `build_bare_client` that skipped it would send
    /// conversation content to the candidate provider unredacted after a
    /// `/model` switch or `--fallback` hop. Every arm must wire the redactor
    /// the caller passes — asserted here through the trait's `has_redactor`
    /// (GLM covers the OpenAI arm and the Anthropic test below covers the
    /// Anthropic arm; the agent/chela refusal test covers the arm ordering
    /// above; the Codex arm needs file-based auth and is structurally
    /// identical to the OpenAI arm it sits beside).
    #[test]
    fn build_bare_client_carries_the_secret_redactor_into_the_candidate() {
        let _guard = crate::test_env_lock();
        std::env::set_var("GLM_API_KEY", "test-glm-key");
        let config = ChelaConfig::defaults_in("/tmp/chela-fallback-client-test-home");
        let allowed = BTreeSet::new();

        let client = build_bare_client("glm-5.2", &config, &allowed, false, &[], &test_redactor())
            .unwrap_or_else(|error| panic!("build_bare_client failed: {error}"));
        std::env::remove_var("GLM_API_KEY");

        assert!(client.has_redactor(), "candidate lost the secret redactor");
    }

    /// chela#825 (pr-test-analyzer): the Anthropic arm is the default provider
    /// family — `/model claude-sonnet-5` is the most common real switch — so
    /// its redactor + extra_tools wiring gets its own carry test instead of
    /// riding on the GLM one. Same env-var pattern the GLM tests use
    /// (`resolve_startup_auth` reads `ANTHROPIC_API_KEY`).
    #[test]
    fn build_bare_client_carries_redactor_and_extra_tools_into_an_anthropic_candidate() {
        let _guard = crate::test_env_lock();
        std::env::set_var("ANTHROPIC_API_KEY", "test-anthropic-key");
        let config = ChelaConfig::defaults_in("/tmp/chela-fallback-client-test-home");
        let allowed = BTreeSet::new();

        let client = build_bare_client(
            "claude-sonnet-5",
            &config,
            &allowed,
            false,
            &[skill_tool_def()],
            &test_redactor(),
        )
        .unwrap_or_else(|error| panic!("build_bare_client failed: {error}"));
        std::env::remove_var("ANTHROPIC_API_KEY");

        assert!(
            client.has_redactor(),
            "anthropic candidate lost the secret redactor"
        );
        assert_eq!(client.extra_tools().len(), 1);
        assert_eq!(client.extra_tools()[0].name, "skill");
    }

    /// chela#748 AC1 end-to-end: before the fix, `wrap_with_fallback` built
    /// every `--fallback` candidate via `build_bare_client` with no
    /// `extra_tools` at all, so switching to one dropped the `skill` tool
    /// silently. This reproduces the exact switch (`find_model` +
    /// `switch_model`, same calls `/model` makes) and asserts the candidate
    /// now reports the primary's tools once active.
    #[test]
    fn wrap_with_fallback_carries_primarys_extra_tools_into_a_fallback_candidate() {
        struct ToolCarryingClient {
            tools: Vec<chela_rpc::McpToolDef>,
        }
        impl ApiClient for ToolCarryingClient {
            fn stream(&mut self, _request: ApiRequest) -> Result<StreamOutcome, RuntimeError> {
                Err(RuntimeError::new("boom"))
            }
            fn extra_tools(&self) -> &[chela_rpc::McpToolDef] {
                &self.tools
            }
        }

        let _guard = crate::test_env_lock();
        std::env::set_var("GLM_API_KEY", "test-glm-key");

        let primary = Box::new(ToolCarryingClient {
            tools: vec![skill_tool_def()],
        }) as Box<dyn ApiClient>;
        let config = ChelaConfig::defaults_in("/tmp/chela-fallback-client-test-home");
        let allowed = BTreeSet::new();
        let mut wrapped = wrap_with_fallback(
            primary,
            "claude-opus-4-6",
            &["glm-5.2".to_string()],
            &config,
            &allowed,
            false,
            &test_redactor(),
        );

        let (gi, mi) = wrapped
            .find_model("glm-5.2")
            .unwrap_or_else(|| panic!("glm-5.2 candidate was not added"));
        wrapped
            .switch_model(gi, mi)
            .unwrap_or_else(|error| panic!("switch to glm-5.2 failed: {error}"));
        // GLM_API_KEY stays set until after the switch on purpose:
        // switch_model refreshes credentials (chela#511), and only a SUCCESSFUL
        // reload exercises the rebuild this guards — a failed best-effort
        // reload would leave the original (redactor-carrying) client in place
        // and prove nothing.
        std::env::remove_var("GLM_API_KEY");

        assert_eq!(
            wrapped.extra_tools().len(),
            1,
            "the fallback candidate must carry the primary's extra_tools after switching to it"
        );
        assert_eq!(wrapped.extra_tools()[0].name, "skill");
        // chela#825: the switch-time credential refresh (chela#511) rebuilds
        // the candidate's inner client — it must carry the redactor forward,
        // or the first /model switch silently unredacts the session.
        assert!(
            wrapped.has_redactor(),
            "the candidate lost the secret redactor across the switch-time credential refresh"
        );
    }

    /// chela#825 (round-3 review, silent-failure-hunter High): the GLM wrap
    /// test above pins the OpenAI arm's switch-time reload carry, but the
    /// Anthropic and Codex `reload_credentials` impls were unpinned — a
    /// mutation removing the Anthropic re-`with_redactor` left all 403
    /// chela-tools tests green. Each arm gets its own switch test: hold the
    /// arm's auth across the switch so `switch_model`'s credential refresh
    /// (chela#511) actually rebuilds the client, then assert the redactor and
    /// the primary's tools survived.
    #[test]
    fn wrap_with_fallback_carries_the_redactor_into_an_anthropic_candidate_across_the_switch() {
        struct ToolCarryingClient {
            tools: Vec<chela_rpc::McpToolDef>,
        }
        impl ApiClient for ToolCarryingClient {
            fn stream(&mut self, _request: ApiRequest) -> Result<StreamOutcome, RuntimeError> {
                Err(RuntimeError::new("boom"))
            }
            fn extra_tools(&self) -> &[chela_rpc::McpToolDef] {
                &self.tools
            }
        }

        let _guard = crate::test_env_lock();
        std::env::set_var("ANTHROPIC_API_KEY", "test-anthropic-key");

        let primary = Box::new(ToolCarryingClient {
            tools: vec![skill_tool_def()],
        }) as Box<dyn ApiClient>;
        let config = ChelaConfig::defaults_in("/tmp/chela-fallback-client-test-home");
        let allowed = BTreeSet::new();
        let mut wrapped = wrap_with_fallback(
            primary,
            "claude-opus-4-6",
            &["claude-sonnet-5".to_string()],
            &config,
            &allowed,
            false,
            &test_redactor(),
        );

        let (gi, mi) = wrapped
            .find_model("claude-sonnet-5")
            .unwrap_or_else(|| panic!("claude-sonnet-5 candidate was not added"));
        wrapped
            .switch_model(gi, mi)
            .unwrap_or_else(|error| panic!("switch to claude-sonnet-5 failed: {error}"));
        // Same reload-or-prove-nothing reasoning as the GLM test: the key
        // stays set until after the switch so the refresh rebuilds the client.
        std::env::remove_var("ANTHROPIC_API_KEY");

        assert_eq!(
            wrapped.extra_tools().len(),
            1,
            "the anthropic candidate must carry the primary's extra_tools after switching to it"
        );
        assert!(
            wrapped.has_redactor(),
            "the anthropic candidate lost the secret redactor across the switch-time credential refresh"
        );
    }

    /// The Codex half of the same High: the ChatGptCodex arm needs file-based
    /// auth, so the test stages a `default` profile in a temp `CHELA_HOME`
    /// (the same pattern `codex_auth_store`'s own tests use) and switches to
    /// `chatgpt-codex/…` — pinning both the arm's `build_bare_client` wiring
    /// and its `reload_credentials` re-`with_redactor`.
    #[test]
    fn wrap_with_fallback_carries_the_redactor_into_a_codex_candidate_across_the_switch() {
        struct ToolCarryingClient {
            tools: Vec<chela_rpc::McpToolDef>,
        }
        impl ApiClient for ToolCarryingClient {
            fn stream(&mut self, _request: ApiRequest) -> Result<StreamOutcome, RuntimeError> {
                Err(RuntimeError::new("boom"))
            }
            fn extra_tools(&self) -> &[chela_rpc::McpToolDef] {
                &self.tools
            }
        }

        let _guard = crate::test_env_lock();
        let tmp =
            std::env::temp_dir().join(format!("chela-fallback-codex-test-{}", std::process::id()));
        std::fs::create_dir_all(&tmp).expect("create temp CHELA_HOME");
        let home = crate::TestEnvVar::set("CHELA_HOME", &tmp);
        let expires_at = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs() as i64
            + 3600;
        chela_providers::save_for_profile(
            "default",
            &chela_providers::CodexAuth {
                access_token: "test-codex-access".to_string(),
                refresh_token: String::new(),
                expires_at,
                account_id: "test-account".to_string(),
            },
        )
        .expect("stage codex auth profile");

        let primary = Box::new(ToolCarryingClient {
            tools: vec![skill_tool_def()],
        }) as Box<dyn ApiClient>;
        let config = ChelaConfig::defaults_in("/tmp/chela-fallback-client-test-home");
        let allowed = BTreeSet::new();
        let mut wrapped = wrap_with_fallback(
            primary,
            "claude-opus-4-6",
            &["chatgpt-codex/gpt-5.5".to_string()],
            &config,
            &allowed,
            false,
            &test_redactor(),
        );

        let (gi, mi) = wrapped
            .find_model("chatgpt-codex/gpt-5.5")
            .unwrap_or_else(|| panic!("chatgpt-codex/gpt-5.5 candidate was not added"));
        wrapped
            .switch_model(gi, mi)
            .unwrap_or_else(|error| panic!("switch to chatgpt-codex/gpt-5.5 failed: {error}"));
        // CHELA_HOME stays set until after the switch: the Codex reload
        // re-resolves the auth store, and a failed reload would leave the
        // original client in place and prove nothing.
        drop(home);

        assert_eq!(
            wrapped.extra_tools().len(),
            1,
            "the codex candidate must carry the primary's extra_tools after switching to it"
        );
        assert!(
            wrapped.has_redactor(),
            "the codex candidate lost the secret redactor across the switch-time credential refresh"
        );
    }

    /// chela#748 AC1, second hop (pr-test-analyzer): the test above proves
    /// tools survive the FIRST switch off the primary — it does not prove
    /// they survive a SECOND switch, which is the repeated-`/model`-use case
    /// the invariant actually has to hold for. This drives the same two
    /// calls `apply_model_switch` makes for a model not already in the
    /// chain (read `extra_tools` off the now-active client, pass them into
    /// `build_bare_client`, then `add_model_runtime` + `switch_model`) and
    /// asserts the tool is still there after landing on a THIRD client.
    #[test]
    fn extra_tools_survive_a_second_hop_built_on_demand_after_the_first_switch() {
        struct ToolCarryingClient {
            tools: Vec<chela_rpc::McpToolDef>,
        }
        impl ApiClient for ToolCarryingClient {
            fn stream(&mut self, _request: ApiRequest) -> Result<StreamOutcome, RuntimeError> {
                Err(RuntimeError::new("boom"))
            }
            fn extra_tools(&self) -> &[chela_rpc::McpToolDef] {
                &self.tools
            }
        }

        let _guard = crate::test_env_lock();
        std::env::set_var("GLM_API_KEY", "test-glm-key");

        let primary = Box::new(ToolCarryingClient {
            tools: vec![skill_tool_def()],
        }) as Box<dyn ApiClient>;
        let config = ChelaConfig::defaults_in("/tmp/chela-fallback-client-test-home");
        let allowed = BTreeSet::new();
        let mut wrapped = wrap_with_fallback(
            primary,
            "claude-opus-4-6",
            &["glm-5.2".to_string()],
            &config,
            &allowed,
            false,
            &test_redactor(),
        );

        // First hop: switch onto the pre-built --fallback candidate, as the
        // test above does.
        let (gi, mi) = wrapped
            .find_model("glm-5.2")
            .unwrap_or_else(|| panic!("glm-5.2 candidate was not added"));
        wrapped
            .switch_model(gi, mi)
            .unwrap_or_else(|error| panic!("switch to glm-5.2 failed: {error}"));
        assert_eq!(wrapped.extra_tools()[0].name, "skill");

        // Second hop: build a candidate on demand, exactly as
        // `apply_model_switch`/`handle_model_command` does for a model NOT
        // already in the chain — read extra_tools off the now-active
        // client, pass them into build_bare_client, add_model_runtime, then
        // switch.
        let extra_tools = wrapped.extra_tools().to_vec();
        let second = build_bare_client(
            "glm-5.3",
            &config,
            &allowed,
            false,
            &extra_tools,
            &test_redactor(),
        )
        .unwrap_or_else(|error| panic!("build_bare_client for glm-5.3 failed: {error}"));
        std::env::remove_var("GLM_API_KEY");

        ApiClient::add_model_runtime(&mut wrapped, second, "glm-5.3".to_string())
            .unwrap_or_else(|error| panic!("add_model_runtime for glm-5.3 failed: {error}"));
        let (gi2, mi2) = wrapped
            .find_model("glm-5.3")
            .unwrap_or_else(|| panic!("glm-5.3 candidate was not added"));
        wrapped
            .switch_model(gi2, mi2)
            .unwrap_or_else(|error| panic!("switch to glm-5.3 failed: {error}"));

        assert_eq!(
            wrapped.extra_tools().len(),
            1,
            "extra_tools must survive a second hop built on demand after the first switch"
        );
        assert_eq!(wrapped.extra_tools()[0].name, "skill");
    }

    /// chela#882 PR-C: a `Sleeper` that never actually sleeps, so a rate-limit
    /// retry test runs in milliseconds instead of real backoff seconds.
    struct NoopSleeper;
    impl chela_providers::fallback::Sleeper for NoopSleeper {
        fn sleep(&self, _millis: u64) {}
    }

    /// chela#882 PR-C C4: `rate_limit_max_retries = 2` from config reaches the
    /// live `FallbackApiClient` built by `wrap_with_fallback`'s inner builder.
    /// Mutation check (per the plan): drop the `.with_rate_limit_config(...)`
    /// chain in `build_fallback_client` and this fails — the client falls
    /// back to the `DEFAULT_RATE_LIMIT_MAX_RETRIES` (6) and the mock is hit
    /// 7 times instead of 3.
    #[test]
    fn wrap_with_fallback_applies_config_rate_limit_retries() {
        struct CountingRateLimitedClient(std::sync::Arc<std::sync::atomic::AtomicUsize>);
        impl ApiClient for CountingRateLimitedClient {
            fn stream(&mut self, _request: ApiRequest) -> Result<StreamOutcome, RuntimeError> {
                self.0.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                Err(RuntimeError::rate_limited("429", None))
            }
        }
        let calls = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let primary = Box::new(CountingRateLimitedClient(calls.clone())) as Box<dyn ApiClient>;

        let mut config = ChelaConfig::defaults_in("/tmp/chela-fallback-client-test-home-c4");
        config
            .apply_file(
                &serde_json::json!({ "rate_limit_max_retries": 2 }),
                &std::path::PathBuf::from("config.json"),
            )
            .unwrap_or_else(|error| panic!("config must accept rate_limit_max_retries: {error}"));
        let allowed = BTreeSet::new();

        let mut fb = build_fallback_client(
            primary,
            "claude-opus-4-6",
            &[],
            &config,
            &allowed,
            false,
            &test_redactor(),
        )
        .with_sleeper(Box::new(NoopSleeper));
        let _ = fb.stream(request());
        assert_eq!(
            calls.load(std::sync::atomic::Ordering::SeqCst),
            3,
            "1 initial call + rate_limit_max_retries(2) retries"
        );
    }

    /// chela#882 PR-C C5: `provider_concurrency` from config reaches the
    /// live `FallbackApiClient` built by `build_fallback_client`. A real
    /// two-thread contention test isn't possible here: `FallbackApiClient`
    /// holds a `Box<dyn ApiClient>`, which is not `Send`, so an instance can
    /// never cross a thread boundary — and `ConcurrencyRegistry::acquire`
    /// (the only way to actually hold a permit) is private to
    /// `chela-providers`. `FallbackApiClient::provider_concurrency()` is the
    /// seam this needs instead: it reads back the cap that was actually set
    /// on the built instance. `ConcurrencyRegistry`'s own cap enforcement
    /// under real contention is already covered by `chela-providers`'
    /// B9 (`rate_limit_b9_concurrency_registry_caps_contention`); this test's
    /// job is only to prove the config value reaches that mechanism.
    /// Mutation check: drop the `.with_provider_concurrency(...)` chain in
    /// `build_fallback_client` and this fails — the built client keeps the
    /// default cap (3), not the configured 1.
    #[test]
    fn wrap_with_fallback_applies_config_provider_concurrency() {
        let primary = Box::new(ScriptedClient(Ok(ok_outcome()))) as Box<dyn ApiClient>;

        let mut config = ChelaConfig::defaults_in("/tmp/chela-fallback-client-test-home-c5");
        config
            .apply_file(
                &serde_json::json!({ "provider_concurrency": 1 }),
                &std::path::PathBuf::from("config.json"),
            )
            .unwrap_or_else(|error| panic!("config must accept provider_concurrency: {error}"));
        let allowed = BTreeSet::new();

        let fb = build_fallback_client(
            primary,
            "claude-opus-4-6",
            &[],
            &config,
            &allowed,
            false,
            &test_redactor(),
        );

        assert_eq!(
            fb.provider_concurrency(),
            1,
            "provider_concurrency = 1 from config must reach the built client"
        );
    }

    /// The built fallback client's display redactor reads a raw provider body with its JSON
    /// encoding, so the rate-limit diagnostic masks an escaped spelling.
    #[test]
    fn built_fallback_redactor_masks_a_json_escaped_provider_body() {
        struct RateLimitClient(String);
        impl ApiClient for RateLimitClient {
            fn stream(&mut self, _request: ApiRequest) -> Result<StreamOutcome, RuntimeError> {
                Err(RuntimeError::rate_limited(self.0.clone(), None))
            }
            fn reset_conversation(&mut self) -> Result<(), RuntimeError> {
                Ok(())
            }
            fn set_ping_context(&mut self, _ping: PingContext) {}
        }
        const SECRET: &str = "Qa7SyNtHeTiCbLuEcEdAr9817";
        let escaped: String = SECRET
            .encode_utf16()
            .map(|u| format!("\\u{u:04x}"))
            .collect();
        let raw = format!(
            r#"codex returned 400 Bad Request: {{"error":{{"message":"bad {escaped} here"}}}}"#
        );
        let redactor = chela_context::redactor::SecretRedactor::new(
            &[("DIAG_KEY".to_string(), SECRET.to_string())].into(),
        );
        let config = ChelaConfig::defaults_in("/tmp/chela-fallback-client-test-home-601");
        let primary = Box::new(RateLimitClient(raw)) as Box<dyn ApiClient>;
        let mut fb = super::build_fallback_client(
            primary,
            "gpt-5.2",
            &[],
            &config,
            &BTreeSet::new(),
            false,
            &redactor,
        )
        .with_rate_limit_config(0, 1, 2, 10);
        let shown = fb
            .stream(request())
            .expect_err("rate limit is exhausted")
            .to_string();
        assert!(
            !shown.contains("\\u0051") && !shown.contains(SECRET) && shown.contains("[REDACTED:"),
            "{shown}"
        );
    }
}
