//! ChatGPT/Codex OAuth token representation (chela#222).
//!
//! Ported from thClaws `crates/core/src/codex_auth.rs` (itself ported from
//! themion). Used by the `chatgpt-codex/` provider to authenticate against
//! `chatgpt.com/backend-api/codex/responses` with a ChatGPT subscription.
//! Persistence lives in [`crate::codex_auth_store`]; the device-code login
//! flow in [`crate::login_codex`].

use serde::{Deserialize, Serialize};

/// OAuth client id shared by the login flow and the refresh path. Public
/// ChatGPT desktop app id — the same one the official Codex CLI uses, which
/// is what lets chela import `~/.codex/auth.json` written by it.
pub const CODEX_CLIENT_ID: &str = "app_EMoamEEZ73f0CkXaXp7hrann";

/// OAuth issuer for the ChatGPT/Codex device flow and token refresh.
pub const CODEX_ISSUER: &str = "https://auth.openai.com";

#[derive(Serialize, Deserialize, Clone)]
pub struct CodexAuth {
    pub access_token: String,
    pub refresh_token: String,
    /// Unix epoch seconds — when the access_token expires.
    pub expires_at: i64,
    /// `chatgpt_account_id` extracted from the access_token JWT. Required on
    /// every API request via the `chatgpt-account-id` header.
    pub account_id: String,
}

/// Hand-written, never derived (chela#42 credential hygiene): a derived
/// `Debug` would print the tokens verbatim. `Serialize`/`Deserialize` stay
/// derived because disk persistence is the point of this type — the on-disk
/// file is 0600 and the redaction concern is the PRINT path, exactly the
/// split `Credential` itself takes.
impl std::fmt::Debug for CodexAuth {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CodexAuth")
            .field("access_token", &"[REDACTED]")
            .field("refresh_token", &"[REDACTED]")
            .field("expires_at", &self.expires_at)
            .field("account_id", &self.account_id)
            .finish()
    }
}

impl CodexAuth {
    /// `true` when the access_token is past its expiry minus `skew_secs`.
    /// Callers pass a non-zero skew (e.g. 60) to refresh slightly early
    /// rather than at the exact deadline.
    #[must_use]
    pub fn is_expired(&self, skew_secs: i64) -> bool {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs() as i64;
        self.expires_at - skew_secs <= now
    }
}

#[cfg(test)]
mod tests {
    use super::CodexAuth;

    fn now() -> i64 {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs() as i64
    }

    #[test]
    fn is_expired_with_skew() {
        let auth = CodexAuth {
            access_token: "a".into(),
            refresh_token: "r".into(),
            expires_at: now() + 120,
            account_id: "acc".into(),
        };
        // 120s out, 60s skew → not yet expired.
        assert!(!auth.is_expired(60));
        // Expires in 30s, skew 60 → the refresh window is already open.
        let soon = CodexAuth {
            expires_at: now() + 30,
            ..auth
        };
        assert!(soon.is_expired(60));
        // Past expiry is expired regardless of skew.
        let past = CodexAuth {
            expires_at: now() - 1,
            ..soon
        };
        assert!(past.is_expired(0));
    }

    #[test]
    fn serialization_roundtrip() {
        let auth = CodexAuth {
            access_token: "at".into(),
            refresh_token: "rt".into(),
            expires_at: 1_800_000_000,
            account_id: "acc-1".into(),
        };
        let json = serde_json::to_string(&auth).expect("serialize");
        let back: CodexAuth = serde_json::from_str(&json).expect("deserialize");
        assert_eq!(back.access_token, "at");
        assert_eq!(back.refresh_token, "rt");
        assert_eq!(back.expires_at, 1_800_000_000);
        assert_eq!(back.account_id, "acc-1");
    }
}
