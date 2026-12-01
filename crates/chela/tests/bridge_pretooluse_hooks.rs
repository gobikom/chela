//! chela#720: a configured PreToolUse hook must gate tool calls made through the
//! `agent/` bridge, exactly as it gates the direct path.
//!
//! The bug: main.rs's bridge arm (agent/ model + MCP configured) built a policy
//! chain structurally parallel to the direct path's but never wrapped it in
//! `HookPolicyEngine`, so a deny-all PreToolUse hook silently never fired for any
//! bridge tool call. This test pins the composition the fix relies on: the
//! production-shaped chain (GitSafety → Budget → AllowAll, under PhasePolicyLayer)
//! wrapped in `HookPolicyEngine` and driving `PolicyAwareBridge::call_tool`.
//!
//! Checked against the real bridge:
//! - a PreToolUse hook that exits non-zero denies the call with
//!   `policy_id == "hook.pre-tool-use"` and the hook's own output as the reason,
//!   and the command does NOT run (the marker file is never created);
//! - the same chain with a passing hook (exit 0) allows the call and the command
//!   DOES run — the denial above comes from the hook, not the chain.
//!
//! Scope note: this pins the semantics of the wrap itself. The `chela` crate is a
//! binary, so an integration test cannot call main.rs's arm directly; the wrap
//! site in main.rs mirrors the construction below (see the `chela#720` comment
//! there).

// The hook commands are `sh -c` scripts: unix only (chela#1178 T4).
#![cfg(unix)]

use std::path::PathBuf;

use chela_hooks::{HookConfig, HookEngine, HookPolicyEngine, HooksSection};
use chela_kernel::{BridgeCallResult, BridgeToolHandler};
use chela_policy::{
    AllowAllPolicy, BudgetPolicy, GitSafetyPolicy, PhasePolicyLayer, PolicyChain, PolicyEngine,
};
use chela_tools::{ChelaToolExecutor, PolicyAwareBridge};

/// Every fixture lives under a fresh per-test root, so the marker's existence
/// only ever reflects this test's own commands.
struct Sandbox(PathBuf);

impl Sandbox {
    fn new(tag: &str) -> Self {
        let root = std::env::temp_dir().join(format!("chela-720-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).expect("sandbox");
        Self(root)
    }

    fn marker(&self) -> PathBuf {
        self.0.join("marker")
    }

    /// The bridge call whose execution would create the marker file.
    fn touch_input(&self) -> String {
        format!(
            r#"{{"command":"touch {}"}}"#,
            self.marker().to_str().expect("utf-8 temp path")
        )
    }
}

impl Drop for Sandbox {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// The bridge-arm chain from main.rs, minus MCP and per-config overrides: the
/// policies every bridge call passes through, under the phase layer, wrapped in
/// the hook engine when hooks are configured.
fn bridge_with_hooks(pre_tool_use: Vec<HookConfig>) -> PolicyAwareBridge {
    let chain = PolicyChain::new()
        .push(GitSafetyPolicy)
        .push(BudgetPolicy)
        .push_boxed(Box::new(AllowAllPolicy) as Box<dyn PolicyEngine>);
    let policy = Box::new(PhasePolicyLayer::new(Box::new(chain)));
    let hook_engine = HookEngine::new(HooksSection {
        pre_tool_use,
        post_tool_use: vec![],
        ..Default::default()
    });
    let policy = Box::new(HookPolicyEngine::new(policy, hook_engine));
    PolicyAwareBridge::new(ChelaToolExecutor::new(), policy, None)
}

fn hook(command: &str) -> HookConfig {
    HookConfig {
        tool: "bash".to_string(),
        match_pattern: None,
        command: vec!["sh".to_string(), "-c".to_string(), command.to_string()],
        timeout_secs: 5,
        fail_mode: None,
    }
}

#[test]
fn deny_hook_blocks_bridge_call_without_executing() {
    let sandbox = Sandbox::new("deny");
    let mut bridge = bridge_with_hooks(vec![hook("echo deny-720-marker; exit 1")]);

    let result = bridge.call_tool("bash", &sandbox.touch_input());

    match result {
        BridgeCallResult::PolicyDenied { policy_id, reason } => {
            assert_eq!(policy_id, "hook.pre-tool-use");
            assert!(
                reason.contains("deny-720-marker"),
                "the hook's own output must be the denial reason, got: {reason}"
            );
        }
        other => panic!("expected PolicyDenied from the PreToolUse hook, got {other:?}"),
    }
    assert!(
        !sandbox.marker().exists(),
        "a hook-denied bridge call must never execute its command"
    );
}

#[test]
fn passing_hook_allows_bridge_call_and_executes() {
    let sandbox = Sandbox::new("allow");
    let mut bridge = bridge_with_hooks(vec![hook("exit 0")]);

    let result = bridge.call_tool("bash", &sandbox.touch_input());

    assert!(
        matches!(result, BridgeCallResult::Ok(_)),
        "a passing PreToolUse hook must not deny: {result:?}"
    );
    assert!(
        sandbox.marker().exists(),
        "the allowed bridge call must have executed its command"
    );
}

// ---------------------------------------------------------------------------
// chela#859: PostToolUse hooks on the bridge path.
//
// The direct path runs PostToolUse after every tool call that yields a tool
// result (conversation.rs) — Ok, error, and a policy `Deny` (which becomes an
// error tool_result) — and none for `DenyTerminal` (no tool_result is pushed).
// The bridge must do the same, including when ONLY PostToolUse hooks are
// configured (`has_hooks()` is true then, but the `HookPolicyEngine` wrap runs
// PreToolUse only).
// ---------------------------------------------------------------------------

/// A PostToolUse hook that appends its stdin payload (one JSON object) as one
/// line to `log`.
fn post_log_hook(log: &std::path::Path) -> HookConfig {
    hook(&format!(
        "cat >> '{0}'; echo >> '{0}'",
        log.to_str().expect("utf-8 temp path")
    ))
}

fn post_lines(log: &std::path::Path) -> Vec<serde_json::Value> {
    std::fs::read_to_string(log)
        .unwrap_or_default()
        .lines()
        .filter(|l| !l.trim().is_empty())
        .map(|l| serde_json::from_str(l).expect("PostToolUse payload is JSON"))
        .collect()
}

/// The production-shaped bridge (as `bridge_with_hooks`), with both hook
/// lists and the hook engine attached the way main.rs attaches it.
fn bridge_with_pre_and_post(
    base: Box<dyn PolicyEngine>,
    pre_tool_use: Vec<HookConfig>,
    post_tool_use: Vec<HookConfig>,
) -> PolicyAwareBridge {
    let hook_engine = HookEngine::new(HooksSection {
        pre_tool_use,
        post_tool_use,
        ..Default::default()
    });
    assert!(hook_engine.has_hooks());
    let policy = Box::new(PhasePolicyLayer::new(base));
    let policy = Box::new(HookPolicyEngine::new(policy, hook_engine.clone()));
    PolicyAwareBridge::new(ChelaToolExecutor::new(), policy, None).with_hook_engine(hook_engine)
}

fn allow_chain() -> Box<dyn PolicyEngine> {
    Box::new(
        PolicyChain::new()
            .push(GitSafetyPolicy)
            .push(BudgetPolicy)
            .push_boxed(Box::new(AllowAllPolicy) as Box<dyn PolicyEngine>),
    )
}

#[test]
fn post_only_hook_fires_on_ok_bridge_call() {
    let sandbox = Sandbox::new("post-ok");
    let log = sandbox.0.join("post.log");
    let mut bridge = bridge_with_pre_and_post(allow_chain(), vec![], vec![post_log_hook(&log)]);

    let result = bridge.call_tool("bash", &sandbox.touch_input());

    assert!(matches!(result, BridgeCallResult::Ok(_)), "{result:?}");
    assert!(sandbox.marker().exists(), "the call must have run");
    let lines = post_lines(&log);
    assert_eq!(lines.len(), 1, "PostToolUse fires exactly once: {lines:?}");
    assert_eq!(lines[0]["is_error"], false);
    assert!(
        lines[0]["input"]
            .as_str()
            .is_some_and(|i| i.contains("touch")),
        "the payload carries the input that ran: {lines:?}"
    );
}

#[test]
fn post_hook_fires_on_tool_error_and_deny() {
    // ToolError: a readable command (so GitSafety lets it through) with a
    // mistyped `timeout` field, which the executor's input parse rejects.
    let sandbox = Sandbox::new("post-err");
    let log = sandbox.0.join("post.log");
    let mut bridge = bridge_with_pre_and_post(allow_chain(), vec![], vec![post_log_hook(&log)]);
    let result = bridge.call_tool("bash", r#"{"command":"true","timeout":"not-a-number"}"#);
    assert!(
        matches!(result, BridgeCallResult::ToolError(_)),
        "{result:?}"
    );
    let lines = post_lines(&log);
    assert_eq!(lines.len(), 1, "{lines:?}");
    assert_eq!(lines[0]["is_error"], true);

    // Deny: a PreToolUse deny hook → PolicyDenied, and PostToolUse still fires
    // (is_error = true, the denial reason as output), as on the direct path.
    let sandbox = Sandbox::new("post-deny");
    let log = sandbox.0.join("post.log");
    let mut bridge = bridge_with_pre_and_post(
        allow_chain(),
        vec![hook("echo deny-859; exit 1")],
        vec![post_log_hook(&log)],
    );
    let result = bridge.call_tool("bash", &sandbox.touch_input());
    assert!(
        matches!(result, BridgeCallResult::PolicyDenied { .. }),
        "{result:?}"
    );
    assert!(!sandbox.marker().exists(), "a denied call never runs");
    let lines = post_lines(&log);
    assert_eq!(lines.len(), 1, "{lines:?}");
    assert_eq!(lines[0]["is_error"], true);
    assert!(
        lines[0]["output"]
            .as_str()
            .is_some_and(|o| o.contains("deny-859")),
        "{lines:?}"
    );
}

struct TerminalDeny;
impl PolicyEngine for TerminalDeny {
    fn check(
        &self,
        _tool_name: &str,
        _input: &serde_json::Value,
        _ctx: Option<&chela_policy::PolicyContext>,
    ) -> chela_policy::PolicyDecision {
        chela_policy::PolicyDecision::DenyTerminal {
            policy_id: "terminal-859".into(),
            reason: "capability denied".into(),
        }
    }
    fn policy_id(&self) -> &'static str {
        "terminal-859"
    }
}

#[test]
fn post_hook_skipped_on_deny_terminal() {
    let sandbox = Sandbox::new("post-terminal");
    let log = sandbox.0.join("post.log");
    let mut bridge =
        bridge_with_pre_and_post(Box::new(TerminalDeny), vec![], vec![post_log_hook(&log)]);

    let result = bridge.call_tool("bash", &sandbox.touch_input());

    assert!(
        matches!(result, BridgeCallResult::PolicyDeniedTerminal { .. }),
        "{result:?}"
    );
    assert!(!sandbox.marker().exists());
    assert!(
        post_lines(&log).is_empty(),
        "DenyTerminal pushes no tool result, so no PostToolUse (direct-path parity)"
    );
}

#[test]
fn post_hooks_fire_only_when_the_engine_is_attached() {
    // The bridge fires PostToolUse only through `with_hook_engine` — the
    // PreToolUse wrap alone does not. main.rs's build_agent_bridge attaches it
    // whenever `has_hooks()`; this pins why that attach is required.
    let sandbox = Sandbox::new("post-unattached");
    let log = sandbox.0.join("post.log");
    let hook_engine = HookEngine::new(HooksSection {
        post_tool_use: vec![post_log_hook(&log)],
        ..Default::default()
    });
    let policy = Box::new(PhasePolicyLayer::new(allow_chain()));
    let policy = Box::new(HookPolicyEngine::new(policy, hook_engine));
    let mut bridge = PolicyAwareBridge::new(ChelaToolExecutor::new(), policy, None);
    let result = bridge.call_tool("bash", &sandbox.touch_input());
    assert!(matches!(result, BridgeCallResult::Ok(_)), "{result:?}");
    assert!(
        post_lines(&log).is_empty(),
        "without with_hook_engine the bridge has no PostToolUse to fire"
    );
}
