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
