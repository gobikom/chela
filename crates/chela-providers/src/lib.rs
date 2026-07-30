//! chela-providers — Anthropic Messages client, SSE decoding, and claude-sub
//! OAuth.
//!
//! `client`/`sse`/`types`/`error` come from claw-code's `api` crate; `oauth`
//! comes from `runtime/oauth.rs`; `anthropic` holds the OAuth bootstrap
//! constants lifted out of its CLI `main.rs`. The one behavioural divergence is
//! the credential store: chela writes to `$CHELA_HOME` at 0600 and treats Claude
//! Code's store as a read-only fallback. See PATCHES.md.

pub mod agent_sdk;
pub mod anthropic;
pub mod client;
pub mod error;
pub mod login;
pub mod oauth;
pub mod sse;
pub mod types;

pub use anthropic::{
    anthropic_oauth_config, ANTHROPIC_AUTHORIZE_URL, ANTHROPIC_OAUTH_CLIENT_ID,
    ANTHROPIC_OAUTH_SCOPES, ANTHROPIC_TOKEN_URL, DEFAULT_OAUTH_CALLBACK_PORT,
};
pub use client::{
    oauth_token_is_expired, read_base_url, resolve_saved_oauth_token, resolve_startup_auth_source,
    AnthropicClient, AuthSource, MessageStream,
};
pub use error::{
    classify_auth_failure, ApiError, BaseUrlProblem, EnvVarProblem, CODE_CREDENTIAL_UNREADABLE,
    CODE_PROVIDER_AUTH, CODE_PROVIDER_UNREACHABLE,
};
pub use login::{
    constant_time_eq, open_browser, run_login, sanitize_for_terminal, wait_for_verified_callback,
    LoginError, CALLBACK_TIMEOUT,
};
pub use oauth::{
    clear_oauth_credentials, code_challenge_s256, credentials_path, generate_pkce_pair,
    generate_state, load_oauth_credentials, load_oauth_credentials_with_source,
    loopback_redirect_uri, parse_oauth_callback_query, parse_oauth_callback_request_target,
    save_oauth_credentials, CredentialSource, CredentialStore, OAuthAuthorizationRequest,
    OAuthCallbackParams, OAuthRefreshRequest, OAuthTokenExchangeRequest, OAuthTokenSet,
    PkceChallengeMethod, PkceCodePair,
};
pub use sse::{parse_frame, SseParser};
pub use types::{
    ContentBlockDelta, ContentBlockDeltaEvent, ContentBlockStartEvent, ContentBlockStopEvent,
    InputContentBlock, InputMessage, MessageDelta, MessageDeltaEvent, MessageRequest,
    MessageResponse, MessageStartEvent, MessageStopEvent, OutputContentBlock, StreamEvent,
    ToolChoice, ToolDefinition, ToolResultContentBlock, Usage,
};

/// Serialises tests that mutate `HOME`/`CHELA_HOME`, which the credential store
/// reads. Copied from claw-code `runtime/lib.rs`.
#[cfg(test)]
pub(crate) fn test_env_lock() -> std::sync::MutexGuard<'static, ()> {
    static LOCK: std::sync::OnceLock<std::sync::Mutex<()>> = std::sync::OnceLock::new();
    LOCK.get_or_init(|| std::sync::Mutex::new(()))
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}
