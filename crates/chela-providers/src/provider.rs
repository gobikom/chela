//! Provider abstraction for multi-model support.
//!
//! Each LLM provider (Anthropic, OpenAI, GLM) implements [`ProviderKind`]
//! detection and auth resolution. The agent loop uses provider-agnostic
//! types; wire-format translation lives inside each provider.

use crate::error::{ApiError, BaseUrlProblem};
use crate::Credential;

/// Known LLM provider families.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProviderKind {
    Anthropic,
    OpenAI,
    GLM,
    ChatGptCodex,
    /// `grok-sub/<model>` — xAI Grok subscription via cli-chat-proxy (chela#1240).
    Grok,
    /// `deepseek-*` — DeepSeek API, OpenAI-compatible Chat Completions.
    DeepSeek,
    /// `opencode/<id>` — OpenCode gateway, OpenAI-compatible Chat Completions.
    OpenCode,
}

/// Prefix that routes a model to [`ProviderKind::OpenCode`].
pub const OPENCODE_PREFIX: &str = "opencode/";

impl ProviderKind {
    /// All known providers in declaration order.
    pub const ALL: [Self; 7] = [
        Self::Anthropic,
        Self::OpenAI,
        Self::GLM,
        Self::ChatGptCodex,
        Self::Grok,
        Self::DeepSeek,
        Self::OpenCode,
    ];

    /// Canonical short name, as in error labels (`"zai returned 502"`) and
    /// [`provider_name_for_model`](crate::provider_name_for_model).
    #[must_use]
    pub fn label(self) -> &'static str {
        match self {
            Self::Anthropic => "anthropic",
            Self::GLM => "zai",
            Self::ChatGptCodex => "codex",
            Self::Grok => "grok",
            Self::OpenAI => "openai",
            Self::DeepSeek => "deepseek",
            Self::OpenCode => "opencode",
        }
    }

    /// Model id as sent on the wire: OpenCode's `opencode/` routing prefix is stripped,
    /// every other model is returned unchanged.
    #[must_use]
    pub fn wire_model(self, model: &str) -> &str {
        match self {
            Self::OpenCode => model.strip_prefix(OPENCODE_PREFIX).unwrap_or(model),
            _ => model,
        }
    }

    /// Detect provider from model string prefix.
    ///
    /// Order matters — most specific first. Patterns follow thClaws conventions
    /// for soul-orchestra compatibility.
    pub fn detect(model: &str) -> Self {
        // Checked BEFORE the gpt- fallback: `chatgpt-codex/gpt-5.5` does not
        // start with `gpt-` today, but the explicit ordering documents the
        // intent and stays correct if the suffix convention ever changes.
        // `grok-sub/` is the same kind of explicit route: a bare `grok-4.7`
        // (no prefix) stays Anthropic.
        // `opencode/` is checked first for the same reason: `opencode/glm-5.2`
        // must not fall through to the `glm-` route.
        if model.starts_with(OPENCODE_PREFIX) {
            Self::OpenCode
        } else if model.starts_with("grok-sub/") {
            Self::Grok
        } else if model.starts_with("chatgpt-codex/") {
            Self::ChatGptCodex
        } else if model.starts_with("gpt-")
            || model.starts_with("o1-")
            || model.starts_with("o3-")
            || model.starts_with("o4-")
        {
            Self::OpenAI
        } else if model.starts_with("glm-") {
            Self::GLM
        } else if model.starts_with("deepseek-") {
            Self::DeepSeek
        } else {
            Self::Anthropic
        }
    }

    /// Whether requests to `wire_model` run with thinking on, so reasoning is echoed back:
    /// DeepSeek itself, or an OpenCode id that is a DeepSeek model (other upstreams get none).
    #[must_use]
    pub fn echoes_reasoning(self, wire_model: &str) -> bool {
        match self {
            Self::DeepSeek => true,
            Self::OpenCode => wire_model.starts_with("deepseek-"),
            Self::Anthropic | Self::OpenAI | Self::GLM | Self::ChatGptCodex | Self::Grok => false,
        }
    }

    /// Environment variable name for this provider's API key.
    pub fn api_key_env(self) -> &'static str {
        match self {
            Self::Anthropic => "ANTHROPIC_API_KEY",
            Self::OpenAI => "OPENAI_API_KEY",
            Self::GLM => "GLM_API_KEY",
            // Placeholder only — ChatGptCodex auth is FILE-based, resolved by
            // `codex_auth_store::resolve_for_profile`, not by this env var.
            Self::ChatGptCodex => "CHATGPT_CODEX_TOKEN",
            // Placeholder only — Grok auth is FILE-based (`login_grok`), not this env var.
            Self::Grok => "GROK_SUB_TOKEN",
            Self::DeepSeek => "DEEPSEEK_API_KEY",
            Self::OpenCode => "OPENCODE_API_KEY",
        }
    }

    /// Secondary auth token env var (if any).
    pub fn auth_token_env(self) -> Option<&'static str> {
        match self {
            Self::Anthropic => Some("ANTHROPIC_AUTH_TOKEN"),
            _ => None,
        }
    }

    /// Base URL env var override (if any).
    ///
    /// GLM is `Some("GLM_BASE_URL")`, not `None`: every call site that
    /// resolves GLM's base URL has always honored that env var (chela's CLI
    /// `--fallback` and primary construction paths both did, by hand,
    /// before [`resolve_base_url`] existed) — this was previously out of
    /// sync with actual behavior rather than a real "no override" case
    /// (chela#325 review).
    pub fn base_url_env(self) -> Option<&'static str> {
        match self {
            Self::Anthropic => Some("ANTHROPIC_BASE_URL"),
            Self::OpenAI => Some("OPENAI_BASE_URL"),
            Self::GLM => Some("GLM_BASE_URL"),
            Self::ChatGptCodex => Some("CHATGPT_CODEX_BASE_URL"),
            Self::Grok => Some("GROK_SUB_BASE_URL"),
            Self::DeepSeek => Some("DEEPSEEK_BASE_URL"),
            Self::OpenCode => Some("OPENCODE_BASE_URL"),
        }
    }

    /// Default base URL for this provider.
    pub fn default_base_url(self) -> &'static str {
        match self {
            Self::Anthropic => "https://api.anthropic.com",
            Self::OpenAI => "https://api.openai.com/v1",
            Self::GLM => "https://open.bigmodel.cn/api/paas/v4",
            // PRIVATE/UNSTABLE ChatGPT backend — the same endpoint the
            // official Codex CLI and thClaws use, NOT the public
            // `api.openai.com/v1/responses` Responses API.
            Self::ChatGptCodex => "https://chatgpt.com/backend-api/codex/responses",
            Self::Grok => "https://cli-chat-proxy.grok.com/v1/responses",
            Self::DeepSeek => "https://api.deepseek.com",
            Self::OpenCode => "https://opencode.ai/inference/openai/v1",
        }
    }

    /// Resolve this provider's base URL: [`base_url_env`](Self::base_url_env)'s
    /// override if set, else [`default_base_url`](Self::default_base_url).
    ///
    /// ChatGPT Codex, Grok, DeepSeek and OpenCode run the override through [`crate::client::validate_base_url`]
    /// (https, or http on loopback, no userinfo). Empty or whitespace is the default.
    /// A non-unicode value is [`ApiError::InvalidBaseUrl`] and is never substituted.
    /// Other providers keep the previous env-or-default string, including an empty one.
    /// Anthropic's own client still uses `read_base_url`.
    ///
    /// # Errors
    /// [`ApiError::InvalidBaseUrl`] for a refused Codex, Grok, DeepSeek or OpenCode override. The error names
    /// the variable and the check, and does not quote the value.
    pub fn resolve_base_url(self) -> Result<String, ApiError> {
        let Some(var) = self.base_url_env() else {
            return Ok(self.default_base_url().to_string());
        };
        if !matches!(
            self,
            Self::ChatGptCodex | Self::Grok | Self::DeepSeek | Self::OpenCode
        ) {
            return Ok(std::env::var(var)
                .ok()
                .unwrap_or_else(|| self.default_base_url().to_string()));
        }
        match std::env::var(var) {
            Err(std::env::VarError::NotPresent) => Ok(self.default_base_url().to_string()),
            // The payload is the raw bytes. Drop them; the error must not carry the value.
            Err(std::env::VarError::NotUnicode(_)) => {
                Err(ApiError::InvalidBaseUrl(var, BaseUrlProblem::Unparseable))
            }
            Ok(value) => {
                let trimmed = value.trim();
                if trimmed.is_empty() {
                    return Ok(self.default_base_url().to_string());
                }
                crate::client::validate_base_url(trimmed)
                    .map_err(|problem| ApiError::InvalidBaseUrl(var, problem))?;
                Ok(trimmed.to_string())
            }
        }
    }
}

/// Grok proxy origin: the validated Grok base URL with a trailing `/responses` removed.
///
/// # Errors
/// [`ApiError::InvalidBaseUrl`] when `GROK_SUB_BASE_URL` is set and refused. A bad override
/// is not replaced with the default.
pub fn grok_proxy_root() -> Result<String, ApiError> {
    let trimmed = ProviderKind::Grok
        .resolve_base_url()?
        .trim_end_matches('/')
        .to_string();
    Ok(trimmed
        .strip_suffix("/responses")
        .unwrap_or(&trimmed)
        .to_string())
}

/// Whether requests to `base_url` are covered by a flat subscription, so no per-token cost
/// applies (OpenCode Go). The one rule behind both the paid guard and the reported cost.
pub fn is_flat_rate(kind: ProviderKind, base_url: &str) -> bool {
    kind == ProviderKind::OpenCode && is_opencode_go(base_url)
}

/// OpenCode Go is a flat subscription at `opencode.ai/inference/go/...`; Zen is pay per token.
fn is_opencode_go(base_url: &str) -> bool {
    reqwest::Url::parse(base_url).is_ok_and(|u| {
        u.scheme() == "https"
            && u.host_str() == Some("opencode.ai")
            && u.path_segments()
                .is_some_and(|mut s| s.next() == Some("inference") && s.next() == Some("go"))
    })
}

/// Auth source resolved for a specific provider.
#[derive(Debug, Clone)]
pub enum ProviderAuth {
    /// No auth needed (e.g., agent/ subprocess handles its own).
    None,
    /// API key from environment.
    ApiKey(Credential),
    /// Bearer token (e.g. ANTHROPIC_AUTH_TOKEN). Metered against the paid ledger
    /// unless it is an Anthropic OAuth token on the default endpoint.
    BearerToken(Credential),
    /// Both API key and bearer token (Anthropic).
    ApiKeyAndBearer {
        api_key: Credential,
        bearer_token: Credential,
    },
}

/// Gateway bearers may bill, including subscription credentials sent to a proxy.
/// Only Anthropic OAuth on the default endpoint is known to be unmetered, and OpenCode Go
/// (flat subscription): it is not metered per token.
pub fn is_paid_api(kind: ProviderKind, auth: &ProviderAuth, base_url: &str) -> bool {
    use crate::client::{is_oauth_access_token, DEFAULT_BASE_URL};
    if is_flat_rate(kind, base_url) {
        return false;
    }
    matches!(
        kind,
        ProviderKind::Anthropic
            | ProviderKind::OpenAI
            | ProviderKind::Grok
            | ProviderKind::DeepSeek
            | ProviderKind::OpenCode
    ) && match auth {
        ProviderAuth::ApiKey(_) | ProviderAuth::ApiKeyAndBearer { .. } => true,
        ProviderAuth::BearerToken(token) => {
            !(kind == ProviderKind::Anthropic
                && is_oauth_access_token(token)
                && base_url.trim_end_matches('/') == DEFAULT_BASE_URL)
        }
        ProviderAuth::None => false,
    }
}

#[cfg(test)]
#[test]
fn bearer_paid_unless_oat_on_default_url() {
    use crate::client::DEFAULT_BASE_URL;
    use ProviderKind::{Anthropic, OpenAI};
    for (kind, token, url, paid) in [
        (Anthropic, "sk-ant-oat01-fixture", DEFAULT_BASE_URL, false),
        (
            Anthropic,
            "sk-ant-oat01-fixture",
            "https://api.anthropic.com/",
            false,
        ),
        (Anthropic, "sk-ant-api-fixture", DEFAULT_BASE_URL, true),
        (Anthropic, "gateway-fixture", DEFAULT_BASE_URL, true),
        (
            Anthropic,
            "sk-ant-oat01-fixture",
            "https://proxy.example",
            true,
        ),
        (OpenAI, "sk-ant-oat01-fixture", DEFAULT_BASE_URL, true),
    ] {
        let auth = ProviderAuth::BearerToken(Credential::new(token));
        assert_eq!(is_paid_api(kind, &auth, url), paid, "{kind:?} at {url}");
    }
    let key = ProviderAuth::ApiKey(Credential::new("fixture"));
    for provider in [Anthropic, OpenAI, ProviderKind::Grok] {
        assert!(is_paid_api(provider, &key, DEFAULT_BASE_URL));
        assert!(!is_paid_api(
            provider,
            &ProviderAuth::None,
            DEFAULT_BASE_URL
        ));
    }
    let combined = ProviderAuth::ApiKeyAndBearer {
        api_key: Credential::new("fixture"),
        bearer_token: Credential::new("sk-ant-oat01-fixture"),
    };
    assert!(is_paid_api(Anthropic, &combined, DEFAULT_BASE_URL));
    assert!(!is_paid_api(
        ProviderKind::ChatGptCodex,
        &key,
        DEFAULT_BASE_URL
    ));
    assert!(!is_paid_api(ProviderKind::GLM, &key, DEFAULT_BASE_URL));
}

/// Resolve auth for a specific provider from environment variables.
///
/// Each provider reads its own env vars — `gpt-*` reads `OPENAI_API_KEY`,
/// not `ANTHROPIC_API_KEY`.
///
/// # Errors
/// [`ApiError::MissingApiKey`] when no credential is found.
pub fn resolve_provider_auth(kind: ProviderKind) -> Result<ProviderAuth, ApiError> {
    // ChatGptCodex and Grok auth are FILE-based (resolved in their build arms).
    // The generic ProviderAuth enum cannot carry the Codex account id, so
    // nothing is resolved here.
    if matches!(kind, ProviderKind::ChatGptCodex | ProviderKind::Grok) {
        return Ok(ProviderAuth::None);
    }

    let api_key = read_env_credential(kind.api_key_env())?;

    if let Some(token_env) = kind.auth_token_env() {
        let auth_token = read_env_credential(token_env)?;
        match (api_key, auth_token) {
            (Some(key), Some(token)) => {
                return Ok(ProviderAuth::ApiKeyAndBearer {
                    api_key: key,
                    bearer_token: token,
                });
            }
            (Some(key), None) => return Ok(ProviderAuth::ApiKey(key)),
            (None, Some(token)) => return Ok(ProviderAuth::BearerToken(token)),
            (None, None) => {}
        }
    } else if let Some(key) = api_key {
        return Ok(ProviderAuth::ApiKey(key));
    }

    let env_hint = match kind.auth_token_env() {
        Some(token_env) => format!("{} or {}", kind.api_key_env(), token_env),
        None => kind.api_key_env().to_string(),
    };
    Err(ApiError::MissingProviderKey { env_hint })
}

/// Read an env var as a credential, returning `None` if unset or empty.
fn read_env_credential(key: &str) -> Result<Option<Credential>, ApiError> {
    match std::env::var(key) {
        Ok(value) if value.trim().is_empty() => Ok(None),
        Ok(value) => Ok(Some(Credential::new(value))),
        Err(std::env::VarError::NotPresent) => Ok(None),
        Err(std::env::VarError::NotUnicode(_)) => Err(ApiError::InvalidApiKeyEnv(
            crate::error::EnvVarProblem::NotUnicode,
        )),
    }
}

/// Structured provider error with classification.
#[derive(Debug)]
pub struct ProviderError {
    pub kind: ProviderErrorKind,
    pub message: String,
    pub status: Option<u16>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProviderErrorKind {
    AuthFailed,
    RateLimited,
    ModelNotFound,
    Transient,
    StreamTimeout,
    Protocol,
}

impl std::fmt::Display for ProviderError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        if let Some(status) = self.status {
            write!(f, "[{:?} {}] {}", self.kind, status, self.message)
        } else {
            write!(f, "[{:?}] {}", self.kind, self.message)
        }
    }
}

impl std::error::Error for ProviderError {}

impl ProviderError {
    pub fn auth(message: impl Into<String>) -> Self {
        Self {
            kind: ProviderErrorKind::AuthFailed,
            message: message.into(),
            status: Some(401),
        }
    }

    pub fn from_status(status: u16, message: impl Into<String>) -> Self {
        let kind = match status {
            401 | 403 => ProviderErrorKind::AuthFailed,
            404 => ProviderErrorKind::ModelNotFound,
            429 => ProviderErrorKind::RateLimited,
            500..=599 => ProviderErrorKind::Transient,
            _ => ProviderErrorKind::Protocol,
        };
        Self {
            kind,
            message: message.into(),
            status: Some(status),
        }
    }
}

#[cfg(test)]
mod tests {
    /// chela#389 drift lock: every provider's key and token env is in the shared child-env scrub
    /// list (or under its `ANTHROPIC_` prefix), so a new `ProviderKind` cannot leak to a child.
    #[test]
    fn provider_credential_envs_are_all_scrubbed() {
        use chela_policy::child_env::{CREDENTIAL_ENV_KEYS, CREDENTIAL_ENV_PREFIXES};
        for provider in super::ProviderKind::ALL {
            let names = [Some(provider.api_key_env()), provider.auth_token_env()];
            for name in names.into_iter().flatten() {
                let listed = CREDENTIAL_ENV_KEYS.contains(&name)
                    || CREDENTIAL_ENV_PREFIXES.iter().any(|p| name.starts_with(p));
                assert!(listed, "{provider:?}: {name} is not scrubbed from children");
            }
        }
    }

    #[test]
    fn provider_inventory_is_exhaustive_and_ordered() {
        use super::ProviderKind;
        assert_eq!(ProviderKind::ALL.len(), 7);
        for (index, provider) in ProviderKind::ALL.into_iter().enumerate() {
            let expected_index = match provider {
                ProviderKind::Anthropic => 0,
                ProviderKind::OpenAI => 1,
                ProviderKind::GLM => 2,
                ProviderKind::ChatGptCodex => 3,
                ProviderKind::Grok => 4,
                ProviderKind::DeepSeek => 5,
                ProviderKind::OpenCode => 6,
            };
            assert_eq!(index, expected_index);
        }
    }
    use super::*;

    #[test]
    fn detect_anthropic_models() {
        assert_eq!(
            ProviderKind::detect("claude-sonnet-5"),
            ProviderKind::Anthropic
        );
        assert_eq!(
            ProviderKind::detect("claude-opus-4-6"),
            ProviderKind::Anthropic
        );
        assert_eq!(
            ProviderKind::detect("claude-haiku-4-5"),
            ProviderKind::Anthropic
        );
    }

    #[test]
    fn detect_openai_models() {
        assert_eq!(ProviderKind::detect("gpt-5.5"), ProviderKind::OpenAI);
        assert_eq!(ProviderKind::detect("gpt-5.4-mini"), ProviderKind::OpenAI);
        assert_eq!(ProviderKind::detect("o1-preview"), ProviderKind::OpenAI);
        assert_eq!(ProviderKind::detect("o3-mini"), ProviderKind::OpenAI);
        assert_eq!(ProviderKind::detect("o4-mini"), ProviderKind::OpenAI);
    }

    #[test]
    fn detect_glm_models() {
        assert_eq!(ProviderKind::detect("glm-5.2"), ProviderKind::GLM);
        assert_eq!(ProviderKind::detect("glm-4.6"), ProviderKind::GLM);
    }

    #[test]
    fn detect_unknown_defaults_to_anthropic() {
        assert_eq!(
            ProviderKind::detect("unknown-model"),
            ProviderKind::Anthropic
        );
    }

    #[test]
    fn api_key_env_per_provider() {
        assert_eq!(ProviderKind::Anthropic.api_key_env(), "ANTHROPIC_API_KEY");
        assert_eq!(ProviderKind::OpenAI.api_key_env(), "OPENAI_API_KEY");
        assert_eq!(ProviderKind::GLM.api_key_env(), "GLM_API_KEY");
    }

    #[test]
    fn resolve_auth_reads_correct_env() {
        // Clear all provider env vars
        let _guard = crate::test_env_lock();
        for var in [
            "ANTHROPIC_API_KEY",
            "ANTHROPIC_AUTH_TOKEN",
            "OPENAI_API_KEY",
            "GLM_API_KEY",
        ] {
            std::env::remove_var(var);
        }

        // OpenAI with only OPENAI_API_KEY set — should NOT require ANTHROPIC_API_KEY
        std::env::set_var("OPENAI_API_KEY", "sk-test-openai");
        let result = resolve_provider_auth(ProviderKind::OpenAI);
        assert!(
            result.is_ok(),
            "OpenAI auth should succeed with OPENAI_API_KEY"
        );
        matches!(result.unwrap(), ProviderAuth::ApiKey(_));

        // Anthropic should fail — no ANTHROPIC_API_KEY set
        let result = resolve_provider_auth(ProviderKind::Anthropic);
        assert!(
            result.is_err(),
            "Anthropic auth should fail without ANTHROPIC_API_KEY"
        );

        // Cleanup
        std::env::remove_var("OPENAI_API_KEY");
    }

    #[test]
    fn resolve_auth_anthropic_with_bearer() {
        let _guard = crate::test_env_lock();
        for var in [
            "ANTHROPIC_API_KEY",
            "ANTHROPIC_AUTH_TOKEN",
            "OPENAI_API_KEY",
            "GLM_API_KEY",
        ] {
            std::env::remove_var(var);
        }

        std::env::set_var("ANTHROPIC_AUTH_TOKEN", "bearer-test");
        let result = resolve_provider_auth(ProviderKind::Anthropic);
        assert!(result.is_ok());
        assert!(matches!(result.unwrap(), ProviderAuth::BearerToken(_)));

        std::env::remove_var("ANTHROPIC_AUTH_TOKEN");
    }

    #[test]
    fn detect_chatgpt_codex_models() {
        assert_eq!(
            ProviderKind::detect("chatgpt-codex/gpt-5.5"),
            ProviderKind::ChatGptCodex
        );
        assert_eq!(
            ProviderKind::detect("chatgpt-codex/gpt-5.5-codex"),
            ProviderKind::ChatGptCodex
        );
        // Bare prefix still routes to the subscription provider — the
        // empty-model rejection happens later, at request build time.
        assert_eq!(
            ProviderKind::detect("chatgpt-codex/"),
            ProviderKind::ChatGptCodex
        );
    }

    #[test]
    fn detect_chatgpt_codex_before_openai() {
        // The subscription prefix must win over any future gpt-* suffix
        // match on the same string.
        let detected = ProviderKind::detect("chatgpt-codex/gpt-5.5");
        assert_eq!(detected, ProviderKind::ChatGptCodex);
        assert_ne!(detected, ProviderKind::OpenAI);
        // Sanity on the neighbours: bare prefixes keep their providers.
        assert_eq!(ProviderKind::detect("gpt-5.5"), ProviderKind::OpenAI);
        assert_eq!(ProviderKind::detect("glm-5.2"), ProviderKind::GLM);
        assert_eq!(
            ProviderKind::detect("claude-sonnet-5"),
            ProviderKind::Anthropic
        );
    }

    #[test]
    fn resolve_provider_auth_none_for_chatgpt_codex() {
        // File-based auth: the env-var resolver must return None without
        // requiring any credential to be present.
        let result = resolve_provider_auth(ProviderKind::ChatGptCodex);
        assert!(matches!(result, Ok(ProviderAuth::None)));
    }

    #[test]
    fn detect_grok_sub_models() {
        assert_eq!(
            ProviderKind::detect("grok-sub/grok-4.7"),
            ProviderKind::Grok
        );
        // A bare `grok-…` id has no routing prefix and stays on the default
        // provider. The subscription route is only `grok-sub/`.
        assert_eq!(ProviderKind::detect("grok-4.7"), ProviderKind::Anthropic);
        // Bare prefix still routes to the subscription provider — the
        // empty-model rejection happens later, at request build time.
        assert_eq!(ProviderKind::detect("grok-sub/"), ProviderKind::Grok);
    }

    #[test]
    fn detect_grok_sub_before_openai() {
        let detected = ProviderKind::detect("grok-sub/gpt-5.5");
        assert_eq!(detected, ProviderKind::Grok);
        assert_ne!(detected, ProviderKind::OpenAI);
        assert_eq!(ProviderKind::Grok.api_key_env(), "GROK_SUB_TOKEN");
        assert_eq!(ProviderKind::Grok.base_url_env(), Some("GROK_SUB_BASE_URL"));
        assert_eq!(
            ProviderKind::Grok.default_base_url(),
            "https://cli-chat-proxy.grok.com/v1/responses"
        );
    }

    #[test]
    fn resolve_provider_auth_none_for_grok() {
        let result = resolve_provider_auth(ProviderKind::Grok);
        assert!(matches!(result, Ok(ProviderAuth::None)));
    }

    #[test]
    fn provider_error_from_status() {
        let err = ProviderError::from_status(429, "rate limited");
        assert_eq!(err.kind, ProviderErrorKind::RateLimited);
        assert_eq!(err.status, Some(429));

        let err = ProviderError::from_status(401, "bad key");
        assert_eq!(err.kind, ProviderErrorKind::AuthFailed);

        let err = ProviderError::from_status(500, "server error");
        assert_eq!(err.kind, ProviderErrorKind::Transient);
    }

    /// Restores one env var, including when an assertion panics. Hold [`crate::test_env_lock`].
    struct EnvRestore(&'static str, Option<std::ffi::OsString>);

    impl EnvRestore {
        fn set(key: &'static str, value: &str) -> Self {
            let previous = std::env::var_os(key);
            std::env::set_var(key, value);
            Self(key, previous)
        }

        fn clear(key: &'static str) -> Self {
            let previous = std::env::var_os(key);
            std::env::remove_var(key);
            Self(key, previous)
        }
    }

    impl Drop for EnvRestore {
        fn drop(&mut self) {
            match self.1.take() {
                Some(value) => std::env::set_var(self.0, value),
                None => std::env::remove_var(self.0),
            }
        }
    }

    fn not_quoted(error: &ApiError, needles: &[&str]) {
        let text = format!("{error} {error:?}");
        for needle in needles {
            assert!(!text.contains(needle), "{needle} in {text}");
        }
    }

    #[test]
    fn grok_proxy_root_strips_responses() {
        let _lock = crate::test_env_lock();
        let _env = EnvRestore::clear("GROK_SUB_BASE_URL");
        assert_eq!(
            grok_proxy_root().expect("default"),
            "https://cli-chat-proxy.grok.com/v1"
        );
        std::env::set_var("GROK_SUB_BASE_URL", "http://127.0.0.1:9/v1/responses");
        assert_eq!(
            grok_proxy_root().expect("loopback"),
            "http://127.0.0.1:9/v1"
        );
        std::env::set_var("GROK_SUB_BASE_URL", "http://127.0.0.1:9/v1/responses/");
        assert_eq!(
            grok_proxy_root().expect("trailing slash"),
            "http://127.0.0.1:9/v1"
        );
    }

    /// B1: an https override is used as given, including a `/responses` suffix.
    #[test]
    fn grok_https_base_url_override_is_used() {
        let _lock = crate::test_env_lock();
        let _env = EnvRestore::set("GROK_SUB_BASE_URL", "https://proxy.example/responses");
        assert_eq!(
            ProviderKind::Grok.resolve_base_url().expect("https"),
            "https://proxy.example/responses"
        );
    }

    /// B2: http is allowed on loopback.
    #[test]
    fn grok_loopback_http_base_url_is_used() {
        let _lock = crate::test_env_lock();
        let _env = EnvRestore::set("GROK_SUB_BASE_URL", "http://127.0.0.1:8080/responses");
        assert_eq!(
            ProviderKind::Grok.resolve_base_url().expect("loopback"),
            "http://127.0.0.1:8080/responses"
        );
    }

    /// B3: cleartext to a non-loopback host is refused, and the value is not quoted.
    #[test]
    fn grok_insecure_non_loopback_base_url_is_refused() {
        let _lock = crate::test_env_lock();
        let _env = EnvRestore::set("GROK_SUB_BASE_URL", "http://proxy.example/");
        let error = ProviderKind::Grok.resolve_base_url().expect_err("refused");
        assert!(matches!(
            error,
            ApiError::InvalidBaseUrl("GROK_SUB_BASE_URL", BaseUrlProblem::InsecureNonLoopback)
        ));
        not_quoted(&error, &["proxy.example", "http://proxy"]);
    }

    /// B4: userinfo is refused, and neither the user nor the password is quoted.
    #[test]
    fn grok_base_url_with_userinfo_is_refused() {
        let _lock = crate::test_env_lock();
        let _env = EnvRestore::set("GROK_SUB_BASE_URL", "https://user:pw@proxy.example/");
        let error = ProviderKind::Grok.resolve_base_url().expect_err("refused");
        assert!(matches!(
            error,
            ApiError::InvalidBaseUrl("GROK_SUB_BASE_URL", BaseUrlProblem::EmbeddedCredentials)
        ));
        not_quoted(&error, &["user:pw", "pw", "proxy.example"]);
    }

    /// B5: unset, empty, and whitespace are the default. Non-unicode is unparseable.
    #[test]
    fn grok_unset_empty_or_blank_base_url_is_the_default() {
        let _lock = crate::test_env_lock();
        let _env = EnvRestore::clear("GROK_SUB_BASE_URL");
        let default = ProviderKind::Grok.default_base_url();
        assert_eq!(
            ProviderKind::Grok.resolve_base_url().expect("unset"),
            default
        );
        std::env::set_var("GROK_SUB_BASE_URL", "");
        assert_eq!(
            ProviderKind::Grok.resolve_base_url().expect("empty"),
            default
        );
        std::env::set_var("GROK_SUB_BASE_URL", "   ");
        assert_eq!(
            ProviderKind::Grok.resolve_base_url().expect("blank"),
            default
        );
        #[cfg(unix)]
        {
            use std::os::unix::ffi::OsStringExt;
            std::env::set_var(
                "GROK_SUB_BASE_URL",
                std::ffi::OsString::from_vec(vec![0xff, 0xfe]),
            );
            let error = ProviderKind::Grok.resolve_base_url().expect_err("bytes");
            assert!(matches!(
                error,
                ApiError::InvalidBaseUrl("GROK_SUB_BASE_URL", BaseUrlProblem::Unparseable)
            ));
            not_quoted(&error, &["proxy.example"]);
        }
    }

    /// B6: Codex uses the same rules, and the same default when the override is blank.
    #[test]
    fn codex_base_url_override_follows_the_same_rules() {
        let _lock = crate::test_env_lock();
        let _env = EnvRestore::clear("CHATGPT_CODEX_BASE_URL");
        let default = ProviderKind::ChatGptCodex.default_base_url();
        let resolve = || ProviderKind::ChatGptCodex.resolve_base_url();
        assert_eq!(resolve().expect("unset"), default);
        std::env::set_var("CHATGPT_CODEX_BASE_URL", "  ");
        assert_eq!(resolve().expect("blank"), default);
        std::env::set_var("CHATGPT_CODEX_BASE_URL", "");
        assert_eq!(resolve().expect("empty"), default);
        std::env::set_var("CHATGPT_CODEX_BASE_URL", "https://proxy.example/responses");
        assert_eq!(resolve().expect("https"), "https://proxy.example/responses");
        std::env::set_var("CHATGPT_CODEX_BASE_URL", "http://127.0.0.1:8080/responses");
        assert_eq!(
            resolve().expect("loopback"),
            "http://127.0.0.1:8080/responses"
        );
        std::env::set_var("CHATGPT_CODEX_BASE_URL", "http://proxy.example/");
        let insecure = resolve().expect_err("insecure");
        assert!(matches!(
            insecure,
            ApiError::InvalidBaseUrl(
                "CHATGPT_CODEX_BASE_URL",
                BaseUrlProblem::InsecureNonLoopback
            )
        ));
        not_quoted(&insecure, &["proxy.example"]);
        std::env::set_var("CHATGPT_CODEX_BASE_URL", "https://user:pw@proxy.example/");
        let embedded = resolve().expect_err("userinfo");
        assert!(matches!(
            embedded,
            ApiError::InvalidBaseUrl(
                "CHATGPT_CODEX_BASE_URL",
                BaseUrlProblem::EmbeddedCredentials
            )
        ));
        not_quoted(&embedded, &["user:pw", "pw", "proxy.example"]);
    }

    /// B5: a refused override names the variable, for Grok, Codex, and Anthropic.
    #[test]
    fn refused_base_url_names_its_variable() {
        let _lock = crate::test_env_lock();
        for (kind, var) in [
            (ProviderKind::Grok, "GROK_SUB_BASE_URL"),
            (ProviderKind::ChatGptCodex, "CHATGPT_CODEX_BASE_URL"),
        ] {
            let _env = EnvRestore::set(var, "http://proxy.example/");
            let text = kind.resolve_base_url().expect_err("refused").to_string();
            assert!(text.starts_with(&format!("{var} rejected:")), "{text}");
            assert!(!text.contains("proxy.example"), "{text}");
            assert!(!text.contains("http://"), "{text}");
        }
        let _env = EnvRestore::set("ANTHROPIC_BASE_URL", "http://proxy.example/");
        let text = crate::read_base_url().expect_err("refused").to_string();
        assert!(text.starts_with("ANTHROPIC_BASE_URL rejected:"), "{text}");
        assert!(!text.contains("proxy.example"), "{text}");
        assert!(!text.contains("http://"), "{text}");
    }

    /// B6: the refused value is absent from Display and Debug.
    #[test]
    fn refused_base_url_never_quotes_the_value() {
        let _lock = crate::test_env_lock();
        let _env = EnvRestore::set(
            "GROK_SUB_BASE_URL",
            "https://user:SECRET-INNER@proxy.example/hidden",
        );
        let error = ProviderKind::Grok.resolve_base_url().expect_err("refused");
        assert!(error.to_string().starts_with("GROK_SUB_BASE_URL rejected:"));
        not_quoted(
            &error,
            &[
                "SECRET-INNER",
                "proxy.example",
                "https://",
                "hidden",
                "user:",
            ],
        );
    }

    /// DeepSeek / OpenCode PR-1 T1: routing. `opencode/` wins over the inner model's prefix.
    #[test]
    fn detect_deepseek_and_opencode_models() {
        for model in ["deepseek-flash", "deepseek-v4-pro", "deepseek-v4-flash"] {
            assert_eq!(
                ProviderKind::detect(model),
                ProviderKind::DeepSeek,
                "{model}"
            );
        }
        for model in [
            "opencode/deepseek-v4.1-flash",
            "opencode/glm-5.2",
            "opencode/gpt-5.5",
        ] {
            assert_eq!(
                ProviderKind::detect(model),
                ProviderKind::OpenCode,
                "{model}"
            );
        }
        assert_eq!(ProviderKind::detect("glm-5.2"), ProviderKind::GLM);
        assert_eq!(ProviderKind::detect("gpt-5.5"), ProviderKind::OpenAI);
        assert_eq!(
            ProviderKind::detect("claude-opus-5"),
            ProviderKind::Anthropic
        );
    }

    /// T2: env names and defaults, and a hostile override is refused without quoting it.
    #[test]
    fn deepseek_and_opencode_env_and_base_url() {
        let _lock = crate::test_env_lock();
        let _clear = (
            EnvRestore::clear("DEEPSEEK_BASE_URL"),
            EnvRestore::clear("OPENCODE_BASE_URL"),
        );
        let (ds, oc) = (ProviderKind::DeepSeek, ProviderKind::OpenCode);
        assert_eq!(ds.api_key_env(), "DEEPSEEK_API_KEY");
        assert_eq!(oc.api_key_env(), "OPENCODE_API_KEY");
        assert_eq!(ds.base_url_env(), Some("DEEPSEEK_BASE_URL"));
        assert_eq!(oc.base_url_env(), Some("OPENCODE_BASE_URL"));
        assert_eq!(ds.default_base_url(), "https://api.deepseek.com");
        assert_eq!(
            oc.default_base_url(),
            "https://opencode.ai/inference/openai/v1"
        );
        assert_eq!(
            ds.resolve_base_url().expect("default"),
            "https://api.deepseek.com"
        );
        std::env::set_var("OPENCODE_BASE_URL", "http://127.0.0.1:9/v1");
        assert_eq!(
            oc.resolve_base_url().expect("loopback"),
            "http://127.0.0.1:9/v1"
        );

        std::env::set_var("DEEPSEEK_BASE_URL", "http://evil.example");
        let error = ds.resolve_base_url().expect_err("refused");
        assert!(matches!(
            error,
            ApiError::InvalidBaseUrl("DEEPSEEK_BASE_URL", BaseUrlProblem::InsecureNonLoopback)
        ));
        not_quoted(&error, &["evil.example", "http://evil"]);
        std::env::set_var("DEEPSEEK_BASE_URL", "https://user:pw@evil.example/");
        let error = ds.resolve_base_url().expect_err("refused");
        assert!(matches!(
            error,
            ApiError::InvalidBaseUrl("DEEPSEEK_BASE_URL", BaseUrlProblem::EmbeddedCredentials)
        ));
        not_quoted(&error, &["user:pw", "pw", "evil.example"]);
        std::env::set_var("OPENCODE_BASE_URL", "http://evil.example");
        let error = oc.resolve_base_url().expect_err("refused");
        assert!(matches!(
            error,
            ApiError::InvalidBaseUrl("OPENCODE_BASE_URL", BaseUrlProblem::InsecureNonLoopback)
        ));
        not_quoted(&error, &["evil.example"]);
    }

    /// T3: both kinds are metered when they carry an API key, not without one.
    #[test]
    fn deepseek_and_opencode_are_paid_with_an_api_key() {
        use crate::client::DEFAULT_BASE_URL;
        let key = ProviderAuth::ApiKey(Credential::new("fixture"));
        for kind in [ProviderKind::DeepSeek, ProviderKind::OpenCode] {
            assert!(is_paid_api(kind, &key, DEFAULT_BASE_URL), "{kind:?}");
            assert!(!is_paid_api(kind, &ProviderAuth::None, DEFAULT_BASE_URL));
        }
    }

    #[test]
    fn opencode_go_is_a_subscription_and_zen_stays_paid() {
        let key = ProviderAuth::ApiKey(Credential::new("fixture"));
        for (url, paid) in [
            ("https://opencode.ai/inference/openai/v1", true),
            ("https://opencode.ai/zen/v1", true),
            ("https://opencode.ai/inference/go/v1", false),
            ("https://opencode.ai/inference/go", false),
            // Not the Go path, or not OpenCode's host: stays metered.
            ("https://opencode.ai/inference/gopher/v1", true),
            ("https://evil.example/inference/go/v1", true),
            ("http://opencode.ai/inference/go/v1", true),
            ("not a url", true),
        ] {
            assert_eq!(
                is_paid_api(ProviderKind::OpenCode, &key, url),
                paid,
                "{url}"
            );
        }
        // The Go path never un-meters another provider.
        let go = "https://opencode.ai/inference/go/v1";
        assert!(is_paid_api(ProviderKind::DeepSeek, &key, go));
        // chela#1288 F1: the cost path reads the same rule.
        assert!(is_flat_rate(ProviderKind::OpenCode, go));
        assert!(!is_flat_rate(
            ProviderKind::OpenCode,
            "https://opencode.ai/zen/v1"
        ));
        assert!(!is_flat_rate(ProviderKind::DeepSeek, go));
    }

    #[test]
    fn echoes_reasoning_for_deepseek_and_opencode_deepseek_ids_only() {
        use ProviderKind::{Anthropic, DeepSeek, OpenAI, OpenCode, GLM};
        assert!(DeepSeek.echoes_reasoning("deepseek-flash"));
        assert!(OpenCode.echoes_reasoning("deepseek-v4.1-flash"));
        assert!(!OpenCode.echoes_reasoning("glm-5.2"));
        for kind in [Anthropic, OpenAI, GLM] {
            assert!(!kind.echoes_reasoning("deepseek-flash"), "{kind:?}");
        }
    }

    /// T4: only the `opencode/` routing prefix is stripped from the wire model.
    #[test]
    fn wire_model_strips_only_the_opencode_prefix() {
        let wire = |model: &str| ProviderKind::detect(model).wire_model(model).to_string();
        assert_eq!(wire("opencode/deepseek-v4.1-flash"), "deepseek-v4.1-flash");
        assert_eq!(wire("opencode/glm-5.2"), "glm-5.2");
        assert_eq!(wire("deepseek-flash"), "deepseek-flash");
        assert_eq!(wire("glm-5.2"), "glm-5.2");
        assert_eq!(ProviderKind::DeepSeek.label(), "deepseek");
        assert_eq!(ProviderKind::GLM.label(), "zai");
    }
}
