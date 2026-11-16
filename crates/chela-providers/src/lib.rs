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
pub mod codex_auth;
pub mod codex_auth_store;
pub mod error;
pub mod fallback;
pub mod login;
pub mod login_codex;
pub mod model_registry;
pub mod oauth;
pub mod openai;
pub mod process_group;
pub mod provider;
pub mod responses_api;
pub mod secret;
pub mod sse;
pub mod types;

pub use anthropic::{
    anthropic_oauth_config, ANTHROPIC_AUTHORIZE_URL, ANTHROPIC_OAUTH_CLIENT_ID,
    ANTHROPIC_OAUTH_SCOPES, ANTHROPIC_TOKEN_URL, DEFAULT_OAUTH_CALLBACK_PORT,
};
pub use client::{
    oauth_token_is_expired, read_base_url, resolve_saved_oauth_token, resolve_startup_auth,
    AnthropicClient, AuthSource, MessageStream, AGENT_MODEL_PREFIX, CHELA_MODEL_PREFIX,
};
pub use codex_auth::CodexAuth;
pub use codex_auth_store::{resolve_for_profile, save_for_profile};
pub use error::{
    classify_auth_failure, ApiError, BaseUrlProblem, EnvVarProblem, RateLimitInfo,
    CODE_CREDENTIAL_UNREADABLE, CODE_PROVIDER_AUTH, CODE_PROVIDER_UNREACHABLE,
};
pub use fallback::{
    is_provider_error, is_retryable_error, normalize_model_name, plan_provider_groups,
    provider_name_for_model, FallbackApiClient, RealSleeper, Sleeper,
};
pub use login::{
    constant_time_eq, open_browser, run_login, sanitize_for_terminal, wait_for_verified_callback,
    LoginError, CALLBACK_TIMEOUT,
};
pub use oauth::{
    claude_code_credential_paths, clear_oauth_credentials, code_challenge_s256,
    codex_credential_paths, credentials_path, generate_pkce_pair, generate_state,
    load_oauth_credentials, load_oauth_credentials_with_source, loopback_redirect_uri,
    parse_oauth_callback_query, parse_oauth_callback_request_target, save_oauth_credentials,
    CredentialSource, CredentialStore, OAuthAuthorizationRequest, OAuthCallbackParams,
    OAuthRefreshRequest, OAuthTokenExchangeRequest, OAuthTokenSet, PkceChallengeMethod,
    PkceCodePair,
};
pub use provider::{
    resolve_provider_auth, ProviderAuth, ProviderError, ProviderErrorKind, ProviderKind,
};
pub use secret::Credential;
pub use sse::{parse_frame, SseParser};
pub use types::{
    CacheControl, ContentBlockDelta, ContentBlockDeltaEvent, ContentBlockStartEvent,
    ContentBlockStopEvent, InputContentBlock, InputMessage, MessageDelta, MessageDeltaEvent,
    MessageRequest, MessageResponse, MessageStartEvent, MessageStopEvent, OutputContentBlock,
    StreamEvent, SystemBlock, SystemPrompt, ToolChoice, ToolDefinition, ToolResultContentBlock,
    Usage,
};

/// Runs `body`, which MUST panic, and returns the panic message.
///
/// The default hook is silenced first: the caller is about to inspect a message that may
/// contain a credential, and printing it is the leak these tests exist to detect — so a
/// regression prints nothing either, instead of printing the secret twice.
///
/// # THE CALLER MUST HOLD [`test_env_lock`]
///
/// `take_hook`/`set_hook` are process-global, not thread-local, and `cargo test` runs this
/// crate's tests in parallel. `take_hook` always installs the built-in default and returns
/// whatever was there, so two overlapping windows finishing in the reverse order to their
/// starts leave the wrong hook installed — and the case that matters is the DEFAULT hook being
/// restored inside another window that is still open, which would print a real regression's
/// secret to stderr before that test's assertions ever ran. That is the side channel this
/// silencing exists to close, defeated by the silencing itself (PR #77 review).
///
/// The lock is not taken here: every call site already holds it for the credential env vars,
/// and `std::sync::Mutex` is not reentrant, so acquiring it again would deadlock. It is
/// asserted instead — a `try_lock` that SUCCEEDS proves nobody holds it, so the caller does
/// not either, and the violation becomes a loud failure rather than a silent one.
///
/// RESIDUAL, named rather than implied: this serialises the sites that MUTATE the hook. An
/// unrelated test panicking in another thread during the window still meets the silent hook.
/// That direction is safe — it loses a diagnostic, it does not print a secret.
///
/// `AssertUnwindSafe` because `ApiError` transitively holds a `reqwest::Error`, which is not
/// `UnwindSafe`. Sound here: nothing is observed after the unwind except the payload itself.
#[cfg(test)]
pub(crate) fn capture_panic_message(body: impl FnOnce()) -> String {
    // The precondition, CHECKED rather than only written down. Round 2 built a deterministic
    // two-thread reproduction of the violation and confirmed a body can run under the wrong
    // hook — so "all current call sites hold it" is a fact about today, not a property.
    //
    // `try_lock` succeeding means NOBODY holds the mutex, so the caller certainly does not.
    // It is a one-sided check: another thread holding it also yields `Err`, so a violation can
    // hide behind an unrelated holder. That direction is acceptable — it fails to catch, it
    // does not falsely accuse — and it turns the common case from silent into immediate.
    assert!(
        test_env_mutex().try_lock().is_err(),
        "capture_panic_message requires the caller to hold test_env_lock(): it mutates the \
         PROCESS-GLOBAL panic hook, and an unsynchronised second caller can run its body under \
         the wrong hook — printing a credential the silencing exists to withhold"
    );

    let previous = std::panic::take_hook();
    std::panic::set_hook(Box::new(|_| {}));
    let outcome = std::panic::catch_unwind(std::panic::AssertUnwindSafe(body));
    std::panic::set_hook(previous);

    let payload = outcome.expect_err("the body must panic, or there is no message to inspect");
    payload
        .downcast_ref::<String>()
        .cloned()
        .or_else(|| {
            payload
                .downcast_ref::<&str>()
                .map(std::string::ToString::to_string)
        })
        .expect("panic payload should be a string")
}

/// The crate-wide test mutex itself, so a precondition can be CHECKED and not only documented.
#[cfg(test)]
pub(crate) fn test_env_mutex() -> &'static std::sync::Mutex<()> {
    static LOCK: std::sync::OnceLock<std::sync::Mutex<()>> = std::sync::OnceLock::new();
    LOCK.get_or_init(|| std::sync::Mutex::new(()))
}

/// Serialises tests that mutate `HOME`/`CHELA_HOME`, which the credential store
/// reads. Copied from claw-code `runtime/lib.rs`.
#[cfg(test)]
pub(crate) fn test_env_lock() -> std::sync::MutexGuard<'static, ()> {
    test_env_mutex()
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}
