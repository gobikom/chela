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
pub mod claude_login;
pub mod client;
pub mod codex_auth;
pub mod codex_auth_store;
pub mod error;
pub mod fallback;
pub mod grok_auth;
pub mod grok_usage;
pub mod login;
pub mod login_codex;
pub mod login_grok;
pub mod model_registry;
pub mod oauth;
pub mod openai;
pub mod paid_send;
pub mod process_group;
pub mod provider;
mod request_settings;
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
pub use grok_usage::{fetch_usage, GrokUsageError, UsageReport};
pub use login::{
    constant_time_eq, open_browser, run_login, run_login_with, sanitize_for_terminal,
    wait_for_verified_callback, LoginError, LoginProgress, ManualReason, CALLBACK_TIMEOUT,
};
pub use oauth::{
    claude_code_credential_paths, clear_chela_oauth_credentials, clear_oauth_credentials,
    code_challenge_s256, codex_credential_paths, credentials_path, generate_pkce_pair,
    generate_state, grok_credential_paths, load_oauth_credentials,
    load_oauth_credentials_with_source, loopback_redirect_uri, parse_oauth_callback_query,
    parse_oauth_callback_request_target, peek_oauth_expiry, save_oauth_credentials,
    save_refreshed_oauth_credentials, CredentialSource, CredentialStore, OAuthAuthorizationRequest,
    OAuthCallbackParams, OAuthRefreshRequest, OAuthTokenExchangeRequest, OAuthTokenSet,
    PkceChallengeMethod, PkceCodePair,
};
pub use provider::{
    grok_proxy_root, resolve_provider_auth, ProviderAuth, ProviderError, ProviderErrorKind,
    ProviderKind,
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

/// chela#1003: the model a response says served it, when that is not the model the request
/// named — `None` when the response names nothing, names `<synthetic>`, or names the requested
/// model (ASCII case and a `[1m]` suffix aside), including its dated snapshot (`<requested>`
/// plus `-YYYYMMDD` or `-YYYY-MM-DD`: the id an alias resolves to, which must keep the
/// alias's registry price and tag). The name is provider text: it is used as a pricing key
/// and a tag only, so every character outside the model-id set is replaced and the length is
/// capped before it can reach a log line — such a name matches no price and stays unpriced.
#[must_use]
pub fn serving_model(requested: &str, named: &str) -> Option<String> {
    let named = named.trim();
    let requested = requested.trim().trim_end_matches("[1m]");
    if named.is_empty() || named == "<synthetic>" || named.eq_ignore_ascii_case(requested) {
        return None;
    }
    let dated = named
        .get(..requested.len())
        .filter(|head| head.eq_ignore_ascii_case(requested))
        .and_then(|_| named[requested.len()..].strip_prefix('-'))
        .is_some_and(|date| {
            let digits = date.bytes().filter(u8::is_ascii_digit).count();
            let dashes = date.bytes().filter(|b| *b == b'-').count();
            digits == 8 && ((dashes == 0 && date.len() == 8) || (dashes == 2 && date.len() == 10))
        });
    if dated && !requested.is_empty() {
        return None;
    }
    let keep = |c: char| c.is_ascii_alphanumeric() || "._:/@[]-".contains(c);
    Some(
        named
            .chars()
            .take(128)
            .map(|c| if keep(c) { c } else { '?' })
            .collect(),
    )
}

/// chela#1003: when the response named another model than `requested` ([`serving_model`]),
/// record the call at that model — an [`AssistantEvent::SubprocessCall`] carrying the stream's
/// final usage (`None` when it reported none: usage-missing), placed before the stop. The
/// kernel then reports this one call instead of a call at the active model.
///
/// [`AssistantEvent::SubprocessCall`]: chela_kernel::AssistantEvent::SubprocessCall
pub fn tag_serving_model(
    events: &mut Vec<chela_kernel::AssistantEvent>,
    requested: &str,
    named: Option<&str>,
) {
    use chela_kernel::AssistantEvent;
    let Some(model) = named.and_then(|named| serving_model(requested, named)) else {
        return;
    };
    let usage = events.iter().rev().find_map(|event| match event {
        AssistantEvent::Usage(usage) => Some(*usage),
        _ => None,
    });
    let stop = events
        .iter()
        .rposition(|event| matches!(event, AssistantEvent::MessageStop))
        .unwrap_or(events.len());
    let model = Some(model);
    events.insert(stop, AssistantEvent::SubprocessCall { model, usage });
}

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

/// Serialises tests that touch the process-wide auth warn queue.
/// Separate from [`test_env_mutex`]: that lock is not reentrant, and a slow version
/// lookup must not hold the environment lock.
#[cfg(test)]
pub(crate) fn test_warn_queue_lock() -> std::sync::MutexGuard<'static, ()> {
    test_warn_queue_mutex()
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

#[cfg(test)]
pub(crate) fn test_warn_queue_mutex() -> &'static std::sync::Mutex<()> {
    static LOCK: std::sync::OnceLock<std::sync::Mutex<()>> = std::sync::OnceLock::new();
    LOCK.get_or_init(|| std::sync::Mutex::new(()))
}

#[cfg(test)]
mod serving_model_tests {
    use super::{serving_model, tag_serving_model};
    use chela_kernel::AssistantEvent;

    #[test]
    fn the_requested_model_and_its_dated_snapshot_are_not_another_model() {
        for (requested, named) in [
            ("claude-opus-5", "claude-opus-5"),
            ("claude-opus-5[1m]", "claude-opus-5"),
            ("glm-5.3", "GLM-5.3"),
            ("claude-sonnet-5-5", "claude-sonnet-5-5-20260301"),
            ("gpt-6.1-terra", "gpt-6.1-terra-2026-04-14"),
            ("claude-opus-5", ""),
            ("claude-opus-5", "  "),
            ("claude-opus-5", "<synthetic>"),
        ] {
            assert_eq!(
                serving_model(requested, named),
                None,
                "{requested} / {named}"
            );
        }
    }

    #[test]
    fn another_model_is_named_and_a_version_step_is_not_a_date() {
        for (requested, named) in [
            ("claude-haiku-5-5", "claude-opus-5"),
            ("claude-opus-5", "claude-opus-5-5"),
            ("claude-opus-5", "claude-opus-5-2026030"),
            ("claude-opus-5", "claude-opus-5-2026-0301"),
            ("claude-opus-5", "claude-opus-5-fast"),
            ("", "20260301"),
        ] {
            assert_eq!(
                serving_model(requested, named).as_deref(),
                Some(named),
                "{requested} / {named}"
            );
        }
    }

    #[test]
    fn a_hostile_name_is_made_inert_and_bounded() {
        let named = "evil\u{1b}[31m\r\n::error::x y\u{202e}";
        let tag = serving_model("claude-opus-5", named).expect("another model");
        assert_eq!(tag, "evil?[31m??::error::x?y?");
        let long = serving_model("m", &"a".repeat(500)).expect("another model");
        assert_eq!(long.len(), 128);
    }

    #[test]
    fn the_tag_carries_the_final_usage_and_sits_before_the_stop() {
        let usage = chela_context::TokenUsage {
            input_tokens: 7,
            output_tokens: 3,
            ..Default::default()
        };
        let mut events = vec![
            AssistantEvent::TextDelta("hi".to_string()),
            AssistantEvent::Usage(usage),
            AssistantEvent::MessageStop,
        ];
        tag_serving_model(&mut events, "claude-haiku-5-5", Some("claude-opus-5"));
        assert_eq!(events.len(), 4);
        assert!(matches!(
            &events[2],
            AssistantEvent::SubprocessCall { model: Some(m), usage: Some(u) }
                if m == "claude-opus-5" && *u == usage
        ));
        assert!(matches!(events[3], AssistantEvent::MessageStop));

        // No usage reported: the call is still named, as usage-missing.
        let mut bare = vec![AssistantEvent::MessageStop];
        tag_serving_model(&mut bare, "claude-haiku-5-5", Some("claude-opus-5"));
        assert!(matches!(
            &bare[0],
            AssistantEvent::SubprocessCall {
                model: Some(_),
                usage: None
            }
        ));

        // The requested model, or no name at all: nothing is added.
        let mut same = vec![AssistantEvent::MessageStop];
        tag_serving_model(&mut same, "claude-opus-5", Some("claude-opus-5-20260301"));
        tag_serving_model(&mut same, "claude-opus-5", None);
        assert_eq!(same.len(), 1);
    }
}
