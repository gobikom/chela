//! chela-policy — the v1 policy engine substrate. See design doc §4/§7.
//!
//! [`PolicyEngine`] is the seam `chela_kernel::permissions::PermissionPolicy` (v0
//! allow-all stub) was written to be replaced by, without touching the runtime's
//! call sites. M1a ships the trait, [`PolicyContext`], and the only engine that is
//! invariant regardless of the still-pending headless-policy semantics ruling:
//! [`AllowAllPolicy`]. `HeadlessPolicy` and the credential-negative matrix land in
//! M1b once that ruling lands — see chela#103 / chela#24.

use std::collections::HashSet;
use std::path::PathBuf;

use serde_json::Value;

/// What a [`PolicyEngine`] decided about one tool call.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PolicyDecision {
    Allow,
    Deny { reason: String },
}

/// Facts about the run a [`PolicyEngine`] may need to decide, independent of any
/// single tool call.
///
/// Every field is plain data so a test can build one directly — constructing it
/// must never require touching the filesystem or process environment.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct PolicyContext {
    pub has_credentials: bool,
    pub credential_paths: HashSet<PathBuf>,
    pub cwd: PathBuf,
    pub confinement_active: bool,
}

/// Decides whether a tool call is permitted.
///
/// `check` takes already-parsed JSON, not the raw wire string: a policy engine
/// that cannot see the input structurally cannot reason about it. Parsing —
/// and what happens when parsing fails — is the caller's responsibility (see
/// `chela_kernel::conversation`, which treats unparsable input as a `Deny`
/// rather than routing it to an engine that would have to guess).
pub trait PolicyEngine {
    fn check(&self, tool_name: &str, input: &Value, ctx: &PolicyContext) -> PolicyDecision;

    /// Stable identifier carried on the `policy_block` event (design §7),
    /// e.g. `"allow-all"`, `"headless"`.
    fn policy_id(&self) -> &'static str;
}

/// The only engine in M1a: allows every tool call unconditionally.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct AllowAllPolicy;

impl PolicyEngine for AllowAllPolicy {
    fn check(&self, _tool_name: &str, _input: &Value, _ctx: &PolicyContext) -> PolicyDecision {
        PolicyDecision::Allow
    }

    fn policy_id(&self) -> &'static str {
        "allow-all"
    }
}

#[cfg(test)]
mod tests {
    use super::{AllowAllPolicy, PolicyContext, PolicyDecision, PolicyEngine};

    fn ctx() -> PolicyContext {
        PolicyContext::default()
    }

    #[test]
    fn allow_all_allows_every_tool() {
        let policy = AllowAllPolicy;
        for tool in ["read_file", "edit_file", "grep_search", "bash", "done"] {
            assert_eq!(
                policy.check(tool, &serde_json::json!({}), &ctx()),
                PolicyDecision::Allow,
                "AllowAllPolicy must allow {tool}"
            );
        }
    }

    #[test]
    fn allow_all_ignores_context() {
        // Not credential-aware by design — that is exactly what HeadlessPolicy adds in M1b.
        let hostile_ctx = PolicyContext {
            has_credentials: true,
            confinement_active: false,
            ..PolicyContext::default()
        };
        assert_eq!(
            AllowAllPolicy.check(
                "bash",
                &serde_json::json!({"command": "cat secret"}),
                &hostile_ctx
            ),
            PolicyDecision::Allow
        );
    }

    #[test]
    fn policy_id_is_stable() {
        assert_eq!(AllowAllPolicy.policy_id(), "allow-all");
    }

    #[test]
    fn policy_context_is_constructible_without_touching_the_filesystem() {
        let ctx = PolicyContext {
            has_credentials: true,
            credential_paths: [std::path::PathBuf::from("/fake/credentials.json")]
                .into_iter()
                .collect(),
            cwd: std::path::PathBuf::from("/fake/cwd"),
            confinement_active: true,
        };
        assert!(ctx.has_credentials);
        assert!(ctx.confinement_active);
    }
}
