//! chela#50 part A: `chela logout <claude|codex|grok> [--json]`.
//!
//! Removes only chela's own stored login (codex and grok device-auth profile files, and the
//! `oauth` key of chela's credentials file). Never Claude Code's credential file and never an
//! environment variable, so the state reported afterwards can still be "signed in". Nothing
//! printed carries a token, a store path or an error text: a failure is a fixed code.

use serde_json::{json, Value};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum LogoutTarget {
    Claude,
    Codex,
    Grok,
    /// An API-key provider or an unknown name. The name is never echoed back.
    Unsupported,
}

impl LogoutTarget {
    fn from_name(name: &str) -> Self {
        match name {
            "claude" | "anthropic" | "claude-sub" => Self::Claude,
            "codex" => Self::Codex,
            "grok" => Self::Grok,
            _ => Self::Unsupported,
        }
    }

    /// The `auth status` provider label.
    fn label(self) -> &'static str {
        match self {
            Self::Claude => "anthropic",
            Self::Codex => "codex",
            Self::Grok => "grok",
            Self::Unsupported => "unsupported",
        }
    }

    /// The fixed failure code is the only thing a failed clear returns: no path, no text.
    fn clear(self) -> Result<bool, &'static str> {
        use chela_providers::codex_auth_store::{clear_login_in, AuthStore, ClearError};
        let store = |store| {
            clear_login_in(store, "default").map_err(|error| match error {
                ClearError::Locked => "store_locked",
                ClearError::Unsafe => "store_unsafe",
                ClearError::Failed => "store_clear_failed",
            })
        };
        match self {
            Self::Claude => {
                chela_providers::clear_chela_oauth_credentials().map_err(|e| match e.kind() {
                    std::io::ErrorKind::WouldBlock => "store_locked",
                    std::io::ErrorKind::PermissionDenied => "store_unsafe",
                    _ => "store_clear_failed",
                })
            }
            Self::Codex => store(AuthStore::Codex),
            Self::Grok => store(AuthStore::Grok),
            Self::Unsupported => Err("unsupported_provider"),
        }
    }
}

const LOGOUT_USAGE: &str = "usage: chela logout <claude|codex|grok> [--json]";

/// Parses the words after `logout`: one provider and an optional `--json`, in either order.
pub(crate) fn parse_logout(rest: &[String]) -> Result<(LogoutTarget, bool), String> {
    let json = rest.iter().filter(|a| *a == "--json").count();
    let names: Vec<_> = rest.iter().filter(|a| *a != "--json").collect();
    match (names.as_slice(), json) {
        ([name], 0 | 1) if !name.starts_with('-') => Ok((LogoutTarget::from_name(name), json == 1)),
        _ => Err(LOGOUT_USAGE.to_string()),
    }
}

/// The one JSON document for a finished logout and the exit code. `state` is the
/// `(signed_in, source)` pair `auth status` reports after the clear.
fn logout_document(
    label: &str,
    cleared: Result<bool, &str>,
    state: (Option<bool>, &str),
) -> (Value, i32) {
    match cleared {
        Ok(removed) => (
            json!({
                "schema": 1,
                "provider": label,
                "result": if removed { "signed_out" } else { "already_signed_out" },
                "signed_in": state.0,
                "source": state.1,
            }),
            0,
        ),
        Err(code) => (
            json!({"schema": 1, "provider": label, "result": "failed", "code": code}),
            chela_transport::ExitCode::Internal.code(),
        ),
    }
}

pub(crate) fn run_logout(target: LogoutTarget, json: bool) -> i32 {
    if target == LogoutTarget::Unsupported {
        let code = chela_transport::ExitCode::PolicyBlock.code();
        if json {
            let doc = json!({"schema": 1, "result": "failed", "code": "unsupported_provider"});
            return match super::write_status_json(&doc) {
                0 => code,
                other => other,
            };
        }
        eprintln!(
            "chela: logout supports claude, codex and grok; other providers have no stored login"
        );
        return code;
    }
    let label = target.label();
    let cleared = target.clear();
    let state = super::provider_auth_rows()
        .into_iter()
        .find(|row| row.provider == label)
        .map_or((None, "unknown"), |row| (row.signed_in, row.source));
    let (doc, code) = logout_document(label, cleared, state);
    if json {
        return match super::write_status_json(&doc) {
            0 => code,
            other => other,
        };
    }
    match doc["result"].as_str() {
        Some("signed_out") => println!("{label}: signed out"),
        Some("already_signed_out") => println!("{label}: already signed out"),
        _ => eprintln!(
            "chela: {label}: {}",
            match doc["code"].as_str() {
                Some("store_locked") =>
                    "the store is locked by another process; retry (a stale \
                    lock from a crashed process clears after about 30 s)",
                Some("store_unsafe") => "refusing a symlinked store; the stored login was kept",
                _ => "could not clear the stored login",
            }
        ),
    }
    if code == 0 && state.0 == Some(true) {
        println!("{label}: still signed in (source: {})", state.1);
    }
    code
}

#[cfg(test)]
mod tests {
    use super::*;

    fn words(args: &[&str]) -> Vec<String> {
        args.iter().map(|a| (*a).to_string()).collect()
    }

    #[test]
    fn parse_accepts_names_aliases_and_either_flag_order() {
        for (name, want) in [
            ("claude", LogoutTarget::Claude),
            ("anthropic", LogoutTarget::Claude),
            ("claude-sub", LogoutTarget::Claude),
            ("codex", LogoutTarget::Codex),
            ("grok", LogoutTarget::Grok),
            ("openai", LogoutTarget::Unsupported),
            ("nope", LogoutTarget::Unsupported),
        ] {
            assert_eq!(parse_logout(&words(&[name])), Ok((want, false)), "{name}");
            assert_eq!(parse_logout(&words(&[name, "--json"])), Ok((want, true)));
            assert_eq!(parse_logout(&words(&["--json", name])), Ok((want, true)));
        }
    }

    #[test]
    fn parse_rejects_missing_extra_and_repeated_words() {
        for bad in [
            &[][..],
            &["--json"],
            &["codex", "grok"],
            &["codex", "--json", "--json"],
            &["codex", "--bogus"],
            &["--bogus"],
        ] {
            assert_eq!(
                parse_logout(&words(bad)),
                Err(LOGOUT_USAGE.to_string()),
                "{bad:?}"
            );
        }
    }

    #[test]
    fn document_reports_each_result_with_fixed_fields_only() {
        let (doc, code) = logout_document("codex", Ok(true), (Some(false), "none"));
        assert_eq!(
            doc,
            json!({"schema":1,"provider":"codex","result":"signed_out",
                   "signed_in":false,"source":"none"})
        );
        assert_eq!(code, 0);
        let (doc, code) = logout_document("codex", Ok(false), (Some(false), "none"));
        assert_eq!(doc["result"], "already_signed_out");
        assert_eq!(code, 0);
        let (doc, code) = logout_document("anthropic", Ok(true), (Some(true), "env"));
        assert_eq!(
            (&doc["signed_in"], &doc["source"]),
            (&json!(true), &json!("env"))
        );
        assert_eq!(code, 0);
        let (doc, code) = logout_document(
            "grok",
            Err("store_clear_failed"),
            (Some(true), "device_auth"),
        );
        assert_eq!(
            doc,
            json!({"schema":1,"provider":"grok","result":"failed","code":"store_clear_failed"})
        );
        assert_eq!(code, 10);
    }
}
