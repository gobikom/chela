//! chela#651: a supervised child's command tools meet the same irreversible-action check on
//! both tool paths: the direct one (`ConversationRuntime`) and the `agent/` bridge
//! (`PolicyAwareBridge`). One table of calls runs through both; a path that skips the check
//! or answers in another way fails here.
//!
//! Nothing runs: the executor enables no tool, so a call that every check allows ends in
//! "not enabled", which is how these tests see that it reached the executor.

use std::cell::RefCell;
use std::collections::BTreeSet;
use std::rc::Rc;
use std::sync::{Arc, Barrier, Mutex, MutexGuard, PoisonError};

use chela_context::redactor::SecretRedactor;
use chela_context::worker_result::IrreversibleRequest;
use chela_context::ContentBlock;
use chela_kernel::conversation::TurnObserver;
use chela_kernel::irreversible::IrreversibleGate;
use chela_kernel::worker::{IrreversibleGrant, IRREVERSIBLE_GRANT_ENV};
use chela_kernel::{
    ApiClient, ApiRequest, AssistantEvent, BridgeCallResult, BridgeToolHandler,
    ConversationRuntime, RuntimeError, Session, StreamOutcome,
};
use chela_policy::{GitSafetyPolicy, PolicyEngine};
use chela_tools::{ChelaToolExecutor, PolicyAwareBridge};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

const PUSH: &str = "git push origin feat";
const CALL_ID: &str = "ledger-1-d";
const PARENT: &str = "CHELA_PARENT_CALL_ID";
const CANARY: &str = "SyntheticRegisteredCanary94";

/// Holds the parent call id for one test and restores the variable, panics included. Every
/// test here takes it, so no other test reads a value it did not set.
struct Parent(
    Option<std::ffi::OsString>,
    #[allow(dead_code)] MutexGuard<'static, ()>,
);

impl Parent {
    fn set(id: Option<&str>) -> Self {
        static LOCK: Mutex<()> = Mutex::new(());
        let guard = LOCK.lock().unwrap_or_else(PoisonError::into_inner);
        let old = std::env::var_os(PARENT);
        match id {
            Some(id) => std::env::set_var(PARENT, id),
            None => std::env::remove_var(PARENT),
        }
        Self(old, guard)
    }
}

impl Drop for Parent {
    fn drop(&mut self) {
        match self.0.take() {
            Some(old) => std::env::set_var(PARENT, old),
            None => std::env::remove_var(PARENT),
        }
    }
}

/// Makes one tool call, then ends the turn.
struct OneCall(Option<(String, String)>);

impl ApiClient for OneCall {
    fn stream(&mut self, _: ApiRequest) -> Result<StreamOutcome, RuntimeError> {
        let first = match self.0.take() {
            Some((name, input)) => AssistantEvent::ToolUse {
                id: "one".into(),
                name,
                input,
            },
            None => AssistantEvent::TextDelta("stop".into()),
        };
        Ok(StreamOutcome {
            events: vec![first, AssistantEvent::MessageStop],
            provider_finished: true,
        })
    }
}

/// The policy blocks a turn reports to its observer.
#[derive(Clone, Default)]
struct Blocks(Rc<RefCell<Vec<(String, String)>>>);

impl TurnObserver for Blocks {
    fn on_policy_block(&mut self, policy_id: &str, reason: &str) {
        self.0.borrow_mut().push((policy_id.into(), reason.into()));
    }
}

/// What one call came to: the text the model reads, and the policy block, if any.
#[derive(Debug, PartialEq)]
struct Outcome {
    text: String,
    block: Option<(String, String)>,
}

impl Outcome {
    fn held(&self) -> bool {
        self.block
            .as_ref()
            .is_some_and(|(id, _)| id == "gate.irreversible")
    }
    fn reached_executor(&self) -> bool {
        self.block.is_none() && self.text.contains("not enabled")
    }
}

fn executor() -> ChelaToolExecutor {
    let secrets = [("TOKEN".to_string(), CANARY.to_string())];
    ChelaToolExecutor::new()
        .with_allowed_tools(BTreeSet::new())
        .with_redactor(SecretRedactor::new(&secrets.into()))
}

type Direct = ConversationRuntime<OneCall, ChelaToolExecutor>;

fn direct(tool: &str, input: &Value) -> (Direct, Blocks) {
    let blocks = Blocks::default();
    let runtime = ConversationRuntime::new(
        Session::new(),
        OneCall(Some((tool.into(), input.to_string()))),
        executor(),
        Box::new(GitSafetyPolicy) as Box<dyn PolicyEngine>,
        vec![],
    )
    .with_observer(Box::new(blocks.clone()));
    (runtime, blocks)
}

fn run_direct((runtime, blocks): &mut (Direct, Blocks)) -> Outcome {
    let turn = runtime.run_turn("go").unwrap();
    let ContentBlock::ToolResult { output, .. } = &turn.tool_results[0].blocks[0] else {
        panic!("no tool result: {:?}", turn.tool_results[0].blocks);
    };
    // The runtime adds one advice line to a failed call; the refusal text has none.
    let text = output.split("\n[chela] Tool failed").next().unwrap();
    Outcome {
        text: text.into(),
        block: blocks.0.borrow_mut().pop(),
    }
}

fn bridge() -> PolicyAwareBridge {
    PolicyAwareBridge::new(executor(), Box::new(GitSafetyPolicy), None)
}

/// The bridge reports a refusal as `SubprocessPolicyBlock`, which the runtime hands to the
/// same observer method with these two values.
fn run_bridge(bridge: &mut PolicyAwareBridge, tool: &str, input: &Value) -> Outcome {
    let (text, block) = match bridge.call_tool(tool, &input.to_string()) {
        BridgeCallResult::Ok(text) | BridgeCallResult::ToolError(text) => (text, None),
        BridgeCallResult::PolicyDenied { policy_id, reason } => {
            (reason.clone(), Some((policy_id, reason)))
        }
        other => panic!("unexpected bridge result: {other:?}"),
    };
    Outcome { text, block }
}

fn input(tool: &str, command: &str) -> Value {
    match tool {
        "monitor_start" => json!({"command": command, "description": "d"}),
        _ => json!({ "command": command }),
    }
}

/// (command, held in a supervised child). A row that is not held is either allowed or
/// refused by the ordinary policy, on both paths alike.
fn table() -> Vec<(String, bool)> {
    vec![
        (PUSH.into(), true),
        (format!("{PUSH} && echo done"), true),
        // Only the session's own redactor knows this value: it has no credential shape.
        (format!("git push origin {CANARY}"), true),
        ("gh release create v1".into(), true),
        ("chela -p x".into(), true),
        // Refused by the ordinary policy first, so never held.
        ("git push origin main".into(), false),
        ("git status".into(), false),
        ("printf ok".into(), false),
    ]
}

#[test]
fn both_paths_make_the_same_decision() {
    for supervised in [true, false] {
        let _parent = Parent::set(supervised.then_some(CALL_ID));
        for tool in ["bash", "monitor_start"] {
            for (command, held) in table() {
                let call = input(tool, &command);
                let on_direct = run_direct(&mut direct(tool, &call));
                let on_bridge = run_bridge(&mut bridge(), tool, &call);
                let label = format!("{tool} `{command}` supervised={supervised}");
                assert_eq!(
                    on_direct.held(),
                    held && supervised,
                    "{label}: {on_direct:?}"
                );
                assert_eq!(on_direct, on_bridge, "{label}");
                assert!(!on_bridge.text.contains(CANARY), "{label}");
            }
        }
    }
}

/// A supervised child's gate, with a grant for `granted` if given.
fn gate(granted: Option<&str>) -> Arc<IrreversibleGate> {
    let grant = granted.map(|command| grant_for(command).render());
    Arc::new(IrreversibleGate::new(
        Some(CALL_ID.as_ref()),
        grant.as_deref(),
    ))
}

fn grant_for(command: &str) -> IrreversibleGrant {
    IrreversibleGrant {
        v: 1,
        call_id: CALL_ID.into(),
        tool: "bash".into(),
        action: "git_push".into(),
        sha256: format!("{:x}", Sha256::digest(command.as_bytes())),
    }
}

/// One call through one path, on a gate shared the way a session shares it.
fn run_on(path: &str, gate: &Arc<IrreversibleGate>, tool: &str, call: &Value) -> Outcome {
    if path == "bridge" {
        let mut bridge = bridge().with_irreversible_gate(gate.clone());
        return run_bridge(&mut bridge, tool, call);
    }
    let (runtime, blocks) = direct(tool, call);
    run_direct(&mut (runtime.with_irreversible_gate(gate.clone()), blocks))
}

#[test]
fn both_paths_record_the_same_redacted_requests() {
    let _parent = Parent::set(None);
    let recorded = |path: &str| -> Vec<IrreversibleRequest> {
        let gate = gate(None);
        for tool in ["bash", "monitor_start"] {
            for (command, _) in table() {
                run_on(path, &gate, tool, &input(tool, &command));
            }
        }
        gate.take_requests()
    };
    let (on_direct, on_bridge) = (recorded("direct"), recorded("bridge"));
    assert_eq!(on_direct.len(), 8, "{on_direct:?}");
    assert_eq!(format!("{on_direct:?}"), format!("{on_bridge:?}"));
    let text = format!("{on_bridge:?}");
    assert!(
        !text.contains(CANARY) && text.contains("REDACTED"),
        "{text}"
    );
    assert!(on_bridge.iter().any(|r| r.approvable && r.command == PUSH));
}

#[test]
fn a_grant_is_spent_once_across_both_paths() {
    let _parent = Parent::set(None);
    let push = input("bash", PUSH);
    for (first, second) in [
        ("bridge", "bridge"),
        ("bridge", "direct"),
        ("direct", "bridge"),
    ] {
        let gate = gate(Some(PUSH));
        // None of these is the granted call, so none spends the grant.
        let mut extra = push.clone();
        extra["other"] = json!(true);
        for (tool, call) in [
            ("monitor_start", &input("monitor_start", PUSH)),
            ("bash", &input("bash", "git push origin other")),
            ("bash", &extra),
        ] {
            assert!(run_on(first, &gate, tool, call).held(), "{first} {tool}");
        }
        let granted = run_on(first, &gate, "bash", &push);
        assert!(granted.reached_executor(), "{first}: {granted:?}");
        let again = run_on(second, &gate, "bash", &push);
        assert!(again.held(), "{first} then {second}: {again:?}");
    }
}

/// A call that another policy denies does not spend the grant, on either path.
#[test]
fn a_denied_call_keeps_the_grant() {
    let _parent = Parent::set(None);
    // Refused by the ordinary policy; the grant is for exactly this command.
    let refused = "git push origin main";
    for path in ["direct", "bridge"] {
        let gate = gate(Some(refused));
        let call = input("bash", refused);
        let outcome = run_on(path, &gate, "bash", &call);
        assert!(outcome.block.is_some() && !outcome.held(), "{outcome:?}");
        assert!(gate.take_requests().is_empty(), "{path}");
        // The grant is still there: without that policy the same call spends it.
        let mut open =
            PolicyAwareBridge::new(executor(), Box::new(chela_policy::AllowAllPolicy), None)
                .with_irreversible_gate(gate);
        assert!(
            run_bridge(&mut open, "bash", &call).reached_executor(),
            "{path}"
        );
        assert!(run_bridge(&mut open, "bash", &call).held(), "{path}");
    }
}

/// Holds each call inside the policy decision until every racing call is there, so all of
/// them reach the irreversible check together.
struct Together(Arc<Barrier>);

impl PolicyEngine for Together {
    fn check(
        &self,
        _: &str,
        _: &Value,
        _: Option<&chela_policy::PolicyContext>,
    ) -> chela_policy::PolicyDecision {
        self.0.wait();
        chela_policy::PolicyDecision::Allow
    }
    fn policy_id(&self) -> &'static str {
        "together"
    }
}

#[test]
fn concurrent_bridge_calls_spend_one_grant_once() {
    const CALLS: usize = 8;
    let _parent = Parent::set(None);
    for round in 0..100 {
        let gate = gate(Some(PUSH));
        let barrier = Arc::new(Barrier::new(CALLS));
        let calls: Vec<_> = (0..CALLS)
            .map(|_| {
                let (gate, barrier) = (gate.clone(), barrier.clone());
                std::thread::spawn(move || {
                    let mut bridge =
                        PolicyAwareBridge::new(executor(), Box::new(Together(barrier)), None)
                            .with_irreversible_gate(gate);
                    run_bridge(&mut bridge, "bash", &input("bash", PUSH))
                })
            })
            .collect();
        let outcomes: Vec<_> = calls.into_iter().map(|c| c.join().unwrap()).collect();
        let ran = outcomes.iter().filter(|o| o.reached_executor()).count();
        let held = outcomes.iter().filter(|o| o.held()).count();
        assert_eq!((ran, held), (1, CALLS - 1), "round {round}: {outcomes:?}");
        assert_eq!(gate.take_requests().len(), 1, "one distinct request");
    }
}

/// A bridge that was given no shared gate still refuses, and never holds the grant that the
/// runtime's gate read from the same environment.
#[test]
fn a_bridge_without_the_shared_gate_refuses_a_granted_call() {
    struct Unset;
    impl Drop for Unset {
        fn drop(&mut self) {
            std::env::remove_var(IRREVERSIBLE_GRANT_ENV);
        }
    }
    let _parent = Parent::set(Some(CALL_ID));
    let _unset = Unset;
    std::env::set_var(IRREVERSIBLE_GRANT_ENV, grant_for(PUSH).render());
    let push = input("bash", PUSH);
    assert!(run_bridge(&mut bridge(), "bash", &push).held());
    let runtime = run_direct(&mut direct("bash", &push));
    assert!(runtime.reached_executor(), "control: {runtime:?}");
}
