//! chela#347 Tier 2/3: built-in skills compiled into the binary.
//!
//! Fallback so a fresh chela install can plan/implement/review out of the box
//! even without PRP installed. Resolution order is filesystem skills (PRP)
//! FIRST, then these built-ins — an installed PRP always wins (AC8).
//!
//! Skill bodies live in `skills/*.md` and are embedded via `include_str!`;
//! they are markdown, not Rust, and are not counted by the LOC gate.

/// Names as the model sees them in the skill tool description.
pub const BUILTIN_NAMES: &[&str] = &["plan", "implement", "review-agents", "review-fix"];

pub const PLAN: &str = include_str!("skills/plan.md");
pub const IMPLEMENT: &str = include_str!("skills/implement.md");
pub const REVIEW_AGENTS: &str = include_str!("skills/review-agents.md");
pub const REVIEW_FIX: &str = include_str!("skills/review-fix.md");

/// Whether built-in skills exist. A constant `true` today; the flag exists so
/// `skill_tool_spec` callers state the fallback contract explicitly rather
/// than implying it.
#[must_use]
pub fn has_builtins() -> bool {
    true
}

/// Resolve a built-in skill by any accepted name form (AC12): the short name
/// (`"plan"`), the PRP name (`"prp-plan"`), or the namespaced PRP name
/// (`"prp-core:prp-plan"`). Filesystem skills are checked BEFORE this by the
/// executor — this function is only the fallback tier.
#[must_use]
pub fn resolve_builtin(name: &str) -> Option<&'static str> {
    match name {
        "plan" | "prp-plan" | "prp-core:prp-plan" => Some(PLAN),
        "implement" | "prp-implement" | "prp-core:prp-implement" => Some(IMPLEMENT),
        "review-agents" | "prp-review-agents" | "prp-core:prp-review-agents" => Some(REVIEW_AGENTS),
        "review-fix" | "prp-review-fix" | "prp-core:prp-review-fix" => Some(REVIEW_FIX),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn builtin_skill_resolves_from_empty_registry() {
        // With no filesystem registry at all, every built-in still resolves.
        for name in BUILTIN_NAMES {
            let content = resolve_builtin(name).unwrap_or_else(|| panic!("{name} resolves"));
            assert!(!content.is_empty(), "{name} content non-empty");
        }
    }

    #[test]
    fn alias_resolution_all_forms() {
        let short = resolve_builtin("plan").expect("short name");
        assert_eq!(resolve_builtin("prp-plan"), Some(short));
        assert_eq!(resolve_builtin("prp-core:prp-plan"), Some(short));
        let short_fix = resolve_builtin("review-fix").expect("short name");
        assert_eq!(resolve_builtin("prp-review-fix"), Some(short_fix));
        assert_eq!(resolve_builtin("prp-core:prp-review-fix"), Some(short_fix));
    }

    #[test]
    fn unknown_skill_is_none() {
        assert!(resolve_builtin("not-a-skill").is_none());
        assert!(resolve_builtin("").is_none());
    }

    #[test]
    fn review_agents_documents_parallel_fallback() {
        // AC9: the fallback to single-session review must be documented in
        // the skill markdown itself.
        let content = resolve_builtin("review-agents").expect("resolves");
        assert!(
            content.contains("fallback") || content.contains("Fallback"),
            "review-agents skill must document its fallback path"
        );
    }

    #[test]
    fn has_builtins_is_true() {
        assert!(has_builtins());
    }
}
