//! Anthropic claude-sub OAuth bootstrap constants.
//!
//! Extracted from claw-code `rusty-claude-cli/src/main.rs` — the
//! `default_oauth_config()` block at line 452 and the callback-port constant.
//! The other ~3.8K LOC of that file (REPL, renderer, command dispatch) is NOT
//! vendored; see vendor/MANIFEST.md.
//!
//! This is the native OAuth path per plan finding F1: thclaws' "claude-sub"
//! shells out to Claude Code, which would make the same-model parity benchmark
//! circular, so v0 takes claw-code's own PKCE flow instead.

use chela_kernel::OAuthConfig;

/// Anthropic's public OAuth client id for the Claude Code device flow.
pub const ANTHROPIC_OAUTH_CLIENT_ID: &str = "9d1c250a-e61b-44d9-88ed-5944d1962f5e";
pub const ANTHROPIC_AUTHORIZE_URL: &str = "https://platform.claude.com/oauth/authorize";
pub const ANTHROPIC_TOKEN_URL: &str = "https://platform.claude.com/v1/oauth/token";

/// Loopback port for the PKCE redirect when config does not pin one.
pub const DEFAULT_OAUTH_CALLBACK_PORT: u16 = 54_545;

pub const ANTHROPIC_OAUTH_SCOPES: [&str; 3] = [
    "user:profile",
    "user:inference",
    "user:sessions:claude_code",
];

/// The built-in claude-sub endpoint set, used when config supplies no `oauth`.
#[must_use]
pub fn anthropic_oauth_config() -> OAuthConfig {
    OAuthConfig {
        client_id: String::from(ANTHROPIC_OAUTH_CLIENT_ID),
        authorize_url: String::from(ANTHROPIC_AUTHORIZE_URL),
        token_url: String::from(ANTHROPIC_TOKEN_URL),
        callback_port: None,
        manual_redirect_url: None,
        scopes: ANTHROPIC_OAUTH_SCOPES
            .iter()
            .map(|scope| (*scope).to_string())
            .collect(),
    }
}

#[cfg(test)]
mod tests {
    use super::{anthropic_oauth_config, DEFAULT_OAUTH_CALLBACK_PORT};

    #[test]
    fn bootstrap_config_matches_the_vendored_constants() {
        let config = anthropic_oauth_config();
        assert_eq!(config.client_id, "9d1c250a-e61b-44d9-88ed-5944d1962f5e");
        assert!(config.authorize_url.starts_with("https://"));
        assert!(config.token_url.starts_with("https://"));
        assert_eq!(config.scopes.len(), 3);
        assert!(config
            .scopes
            .iter()
            .any(|scope| scope == "user:sessions:claude_code"));
        assert_eq!(DEFAULT_OAUTH_CALLBACK_PORT, 54_545);
    }
}
