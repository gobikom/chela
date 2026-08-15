//! Permission policy — **v0 STUB: allow-all.**
//!
//! claw-code's `runtime/permissions.rs` (232 LOC) implements mode ordering,
//! per-tool requirements, and interactive escalation prompts. chela v0 is
//! headless with no human to prompt, and bench isolation is external `bwrap`
//! (Phase 0 design, PR#7/#13) — so the policy engine is v1 scope (chela-policy)
//! and this stub authorises everything. See PATCHES.md for the STUB verdict.
//!
//! The `authorize` signature and the `PermissionMode` variants are kept so the
//! v1 engine drops in without touching call sites.
//!
//! # Superseded by `chela-policy`
//! [`crate::conversation::ConversationRuntime`] now holds a `Box<dyn
//! chela_policy::PolicyEngine>`, not a [`PermissionPolicy`]. This type is kept only
//! so existing `ConversationRuntime::new(..., PermissionPolicy::allow_all(),
//! ...)` call sites keep compiling unchanged, via the [`From`] impl below that
//! converts one into [`chela_policy::AllowAllPolicy`].
//!
//! # Safety
//! This grants every tool call, including `bash`. Do not run chela v0 outside a
//! sandbox you already trust — the harness is not the boundary.

/// Retained for spec compatibility with the vendored tool definitions; v0
/// ignores the value when authorising.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum PermissionMode {
    ReadOnly,
    WorkspaceWrite,
    DangerFullAccess,
}

impl PermissionMode {
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::ReadOnly => "read-only",
            Self::WorkspaceWrite => "workspace-write",
            Self::DangerFullAccess => "danger-full-access",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PermissionOutcome {
    Allow,
    Deny { reason: String },
}

/// v0 allow-all policy.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct PermissionPolicy;

impl PermissionPolicy {
    #[must_use]
    pub fn allow_all() -> Self {
        Self
    }

    /// Always [`PermissionOutcome::Allow`] in v0.
    #[must_use]
    #[allow(clippy::unused_self)]
    pub fn authorize(&self, _tool_name: &str, _input: &str) -> PermissionOutcome {
        PermissionOutcome::Allow
    }
}

impl From<PermissionPolicy> for Box<dyn chela_policy::PolicyEngine> {
    fn from(_: PermissionPolicy) -> Self {
        Box::new(chela_policy::AllowAllPolicy)
    }
}

#[cfg(test)]
mod tests {
    use super::{PermissionMode, PermissionOutcome, PermissionPolicy};

    #[test]
    fn stub_allows_every_tool_including_bash() {
        let policy = PermissionPolicy::allow_all();
        for tool in [
            "read_file",
            "edit_file",
            "grep_search",
            "write_file",
            "glob_search",
            "http_fetch",
            "bash",
            "done",
        ] {
            assert_eq!(
                policy.authorize(tool, "{}"),
                PermissionOutcome::Allow,
                "v0 stub must allow {tool}"
            );
        }
    }

    #[test]
    fn permission_modes_stay_ordered_for_the_v1_engine() {
        assert!(PermissionMode::ReadOnly < PermissionMode::WorkspaceWrite);
        assert!(PermissionMode::WorkspaceWrite < PermissionMode::DangerFullAccess);
        assert_eq!(PermissionMode::ReadOnly.as_str(), "read-only");
    }
}
