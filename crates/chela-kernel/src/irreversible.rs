//! chela#651: the one check that holds irreversible commands of a ledger-supervised child for
//! a human. A model's tool call reaches the executor on two paths, the direct one
//! (`ConversationRuntime`) and the `agent/` bridge (`chela_tools::PolicyAwareBridge`). Both
//! call [`IrreversibleGate::refuse_delegation`] first and [`IrreversibleGate::check`] on the
//! decision their policy chain made, and in a session both hold the same gate, so one approval
//! is spent once whichever path uses it.

use std::ffi::OsStr;
use std::sync::{Mutex, MutexGuard, PoisonError};

use chela_context::redactor::SecretRedactor;
use chela_context::worker_result::IrreversibleRequest;
use chela_policy::PolicyDecision;
use sha2::{Digest, Sha256};

use crate::worker::{IrreversibleGrant, IRREVERSIBLE_GRANT_ENV, LEDGER_CALL_ID_PREFIX};

const PARENT_CALL_ID_ENV: &str = "CHELA_PARENT_CALL_ID";

/// Whether this process is a ledger-supervised child, its one-time grant, and the requests it
/// refused so far.
#[derive(Debug)]
pub struct IrreversibleGate {
    supervised: bool,
    slot: Mutex<Slot>,
}

#[derive(Debug, Default)]
struct Slot {
    grant: Option<IrreversibleGrant>,
    requests: Vec<IrreversibleRequest>,
}

impl IrreversibleGate {
    /// The gate for a process started with this parent call id and encoded grant. A grant that
    /// does not read, or that names another call, is no grant.
    #[must_use]
    pub fn new(parent_call_id: Option<&OsStr>, grant: Option<&str>) -> Self {
        Self {
            supervised: ledger_supervised(parent_call_id),
            slot: Mutex::new(Slot {
                grant: IrreversibleGrant::read(parent_call_id, grant),
                requests: Vec::new(),
            }),
        }
    }

    /// The gate this process's environment describes. Share one per session: a second gate
    /// built from the same environment would hold a second copy of the grant.
    #[must_use]
    pub fn from_env() -> Self {
        let grant = std::env::var(IRREVERSIBLE_GRANT_ENV).ok();
        Self::new(
            std::env::var_os(PARENT_CALL_ID_ENV).as_deref(),
            grant.as_deref(),
        )
    }

    /// [`Self::from_env`] without the grant, for a holder that was given no shared gate: it
    /// still refuses in a supervised child and can never spend a grant a second time.
    #[must_use]
    pub fn from_env_without_grant() -> Self {
        Self::new(std::env::var_os(PARENT_CALL_ID_ENV).as_deref(), None)
    }

    /// The refusal of a delegation tool in a supervised child: work handed to another agent
    /// would leave this gate. Ask before any policy or person; `None` means go on.
    #[must_use]
    pub fn refuse_delegation(&self, tool: &str) -> Option<PolicyDecision> {
        (self.supervised && matches!(tool, "agent" | "agent_send" | "msg_send")).then(|| {
            PolicyDecision::Deny {
                policy_id: "supervised_nested_agent".into(),
                reason: "nested_agent_supervised".into(),
            }
        })
    }

    /// The final decision for a call that every policy and approval has already decided.
    /// `input` is the effective one, after any edit. Only an allowed command tool call of a
    /// supervised child can change: an irreversible command is refused and recorded, unless
    /// the grant is for exactly this call, which spends it. A call that is already denied
    /// never touches the grant.
    pub fn check(
        &self,
        tool: &str,
        input: &str,
        decision: PolicyDecision,
        redactor: impl FnOnce() -> Option<SecretRedactor>,
    ) -> PolicyDecision {
        if !self.supervised
            || !chela_policy::is_command_tool(tool)
            || !matches!(decision, PolicyDecision::Allow)
        {
            return decision;
        }
        let Ok(parsed) = serde_json::from_str::<serde_json::Value>(input) else {
            return decision;
        };
        let Some(action) = chela_policy::irreversible_action(tool, &parsed) else {
            return decision;
        };
        if let Some(command) = parsed.get("command").and_then(serde_json::Value::as_str) {
            let mut request = IrreversibleRequest {
                tool: tool.into(),
                action: action.into(),
                command: command.into(),
                approvable: true,
                unapprovable_reason: None,
            };
            let redactor = redactor().unwrap_or_else(|| SecretRedactor::new(&Default::default()));
            crate::gate::sanitize_irreversible_request(&mut request, &redactor);
            let grantable = request.approvable && only_ordinary_fields(&parsed);
            let sha256 = format!("{:x}", Sha256::digest(command.as_bytes()));
            // Match, take and record under one lock: of two calls racing for one grant,
            // exactly one gets it.
            let mut slot = self.slot();
            if grantable
                && slot.grant.as_ref().is_some_and(|grant| {
                    grant.tool == tool && grant.action == action && grant.sha256 == sha256
                })
            {
                slot.grant = None;
                return decision;
            }
            request.record(&mut slot.requests);
        }
        PolicyDecision::Deny {
            policy_id: "gate.irreversible".into(),
            reason: format!("irreversible_requires_human:{action}"),
        }
    }

    /// Drain the refused requests for the supervised child's result file.
    pub fn take_requests(&self) -> Vec<IrreversibleRequest> {
        std::mem::take(&mut self.slot().requests)
    }

    /// A panic elsewhere cannot leave the slot half-written (each change is one assignment or
    /// push), so a poisoned lock is still good.
    fn slot(&self) -> MutexGuard<'_, Slot> {
        self.slot.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

/// Ordinary Bash input only; null counts as an absent optional field.
fn only_ordinary_fields(input: &serde_json::Value) -> bool {
    input.as_object().is_some_and(|fields| {
        fields.iter().all(|(key, value)| match key.as_str() {
            "command" => value.is_string(),
            "timeout" => value.is_null() || value.is_u64(),
            "description" => value.is_null() || value.is_string(),
            "run_in_background" => value.is_null() || value.is_boolean(),
            _ => false,
        })
    })
}

fn ledger_supervised(call_id: Option<&OsStr>) -> bool {
    call_id.is_some_and(|id| {
        id.as_encoded_bytes()
            .starts_with(LEDGER_CALL_ID_PREFIX.as_bytes())
    })
}

#[cfg(test)]
impl IrreversibleGate {
    pub(crate) fn test_new(supervised: bool, grant: Option<IrreversibleGrant>) -> Self {
        let requests = Vec::new();
        Self {
            supervised,
            slot: Mutex::new(Slot { grant, requests }),
        }
    }

    pub(crate) fn test_set_grant(&self, grant: IrreversibleGrant) {
        self.slot().grant = Some(grant);
    }

    pub(crate) fn test_grant(&self) -> Option<IrreversibleGrant> {
        self.slot().grant.clone()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const PUSH: &str = "git push origin feat";

    fn bash(command: &str) -> String {
        serde_json::json!({ "command": command }).to_string()
    }

    /// The grant for one `git push` command of this ledger call.
    fn grant(call_id: &str, command: &str) -> IrreversibleGrant {
        IrreversibleGrant {
            v: 1,
            call_id: call_id.into(),
            tool: "bash".into(),
            action: "git_push".into(),
            sha256: format!("{:x}", Sha256::digest(command.as_bytes())),
        }
    }

    /// A request that no person can approve does not spend a grant, not even one that names
    /// exactly this call.
    #[test]
    fn an_unapprovable_request_keeps_the_grant() {
        for (command, reason) in [
            ("git push origin \u{e9}", "non_ascii"),
            ("git push origin feat ", "whitespace"),
        ] {
            let granted = grant("ledger-1-d", command);
            let gate = IrreversibleGate::test_new(true, Some(granted.clone()));
            let held = gate.check("bash", &bash(command), PolicyDecision::Allow, || None);
            assert!(matches!(held, PolicyDecision::Deny { .. }), "{reason}");
            assert_eq!(gate.test_grant(), Some(granted), "{reason}");
            let requests = gate.take_requests();
            assert_eq!(requests.len(), 1, "{reason}");
            // The grant names this action, so only the reason keeps it from being used.
            assert_eq!(requests[0].action, "git_push");
            assert_eq!(requests[0].unapprovable_reason.as_deref(), Some(reason));
        }
    }

    /// A gate takes no grant that was issued for another ledger call.
    #[test]
    fn a_grant_for_another_call_is_not_used() {
        for (granted_to, runs) in [("ledger-1-d", true), ("ledger-1-e", false)] {
            let encoded = grant(granted_to, PUSH).render();
            let gate = IrreversibleGate::new(Some("ledger-1-d".as_ref()), Some(&encoded));
            let decision = gate.check("bash", &bash(PUSH), PolicyDecision::Allow, || None);
            let allowed = matches!(decision, PolicyDecision::Allow);
            assert_eq!(allowed, runs, "{granted_to}: {decision:?}");
            assert_eq!(gate.take_requests().len(), usize::from(!runs));
        }
    }

    /// A panic while the slot is locked breaks neither the grant nor the refusals.
    #[test]
    fn a_poisoned_lock_still_spends_the_grant_once() {
        let gate = IrreversibleGate::test_new(true, Some(grant("ledger-1-d", PUSH)));
        std::thread::scope(|scope| {
            let poison = scope.spawn(|| {
                let _slot = gate.slot.lock().unwrap();
                panic!("expected: poisons the lock");
            });
            assert!(poison.join().is_err());
        });
        assert!(gate.slot.is_poisoned());
        let check = || gate.check("bash", &bash(PUSH), PolicyDecision::Allow, || None);
        assert_eq!(check(), PolicyDecision::Allow);
        assert!(matches!(check(), PolicyDecision::Deny { .. }));
        assert_eq!(gate.take_requests().len(), 1);
    }

    /// A call that is already denied, for this call or for the run, comes back unchanged. It
    /// spends no grant and records no request.
    #[test]
    fn a_final_denial_is_returned_untouched() {
        let (policy_id, reason) = (String::from("other"), String::from("no"));
        for denial in [
            PolicyDecision::Deny {
                policy_id: policy_id.clone(),
                reason: reason.clone(),
            },
            PolicyDecision::DenyTerminal { policy_id, reason },
        ] {
            for granted in [Some(grant("ledger-1-d", PUSH)), None] {
                let gate = IrreversibleGate::test_new(true, granted.clone());
                let after = gate.check("bash", &bash(PUSH), denial.clone(), || None);
                assert_eq!(after, denial);
                assert_eq!(gate.test_grant(), granted, "{denial:?}");
                assert!(gate.take_requests().is_empty(), "{denial:?}");
            }
        }
    }

    /// No input panics or overflows the stack: deep, short and pseudo-random UTF-8, each as
    /// the whole tool input and as the command. A plain push is still held after them all.
    ///
    /// The stack is 2 MiB, the default of a spawned thread and the smallest a real caller has:
    /// `--self-test` runs its turn on one, every other caller is chela's main thread
    /// (chela#685). The JSON parser stops at 128 levels, and
    /// this test then needs about 264 KiB in a debug build with the workspace's features.
    /// Recursion without a limit would still overflow here on the 5,000 levels below.
    #[test]
    fn check_never_panics_on_a_spawned_threads_stack() {
        let run = || {
            let gate = IrreversibleGate::test_new(true, None);
            let mut inputs = vec![
                String::new(),
                "{".into(),
                "null".into(),
                "[".repeat(20_000),
                format!("{}1{}", "{\"command\":".repeat(5_000), "}".repeat(5_000)),
                "(".repeat(20_000),
                format!("git {}", "{".repeat(20_000)),
                format!("git push {}", "x".repeat(20_000)),
            ];
            // xorshift: the same inputs on every run.
            let mut state = 0x9e37_79b9_7f4a_7c15_u64;
            for _ in 0..500 {
                let mut text = String::new();
                for _ in 0..(state % 64) {
                    state ^= state << 13;
                    state ^= state >> 7;
                    state ^= state << 17;
                    let code = u32::try_from(state % 0x11_0000).unwrap();
                    text.push(char::from_u32(code).unwrap_or('"'));
                }
                state = state.wrapping_add(0x9e37_79b9);
                inputs.push(text);
            }
            for input in &inputs {
                for tool in ["bash", "monitor_start", "read_file"] {
                    gate.check(tool, input, PolicyDecision::Allow, || None);
                    gate.check(tool, &bash(input), PolicyDecision::Allow, || None);
                }
            }
            let held = gate.check("bash", &bash(PUSH), PolicyDecision::Allow, || None);
            assert!(matches!(held, PolicyDecision::Deny { .. }), "{held:?}");
            assert!(gate.take_requests().len() <= 8);
        };
        std::thread::Builder::new()
            .stack_size(2 * 1024 * 1024)
            .spawn(run)
            .unwrap()
            .join()
            .unwrap();
    }
}
