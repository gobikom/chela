//! chela#651 P1b: pending approval requests and the answers routed to them.
//!
//! Invariant: an answer acts on exactly the request it names. It must carry the
//! pending request's `request_id` AND its `action_hash` (sha256 over the canonical
//! `{tool, input}`), so an answer for one action can never approve another. The first
//! valid answer wins and removes the request; a stale, withdrawn or second answer is
//! `unknown_request`, a wrong hash is `action_mismatch` (the request stays pending),
//! and a bad shape is `malformed`.

use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, Receiver, Sender};
use std::sync::Mutex;

use serde_json::{Map, Value};
use sha2::{Digest, Sha256};

use super::input::{canonical_json, RejectReason};

/// What the human decided about one request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Decision {
    Allow,
    AllowSession,
    /// Run this command instead (command tools only).
    Edit(String),
    Deny,
}

/// The hash an answer must echo: hex sha256 of the canonical `{"input":…,"tool":…}`.
#[must_use]
pub fn action_hash(tool: &str, input: &Value) -> String {
    let canonical = canonical_json(&serde_json::json!({ "tool": tool, "input": input }));
    Sha256::digest(canonical.as_bytes())
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

struct Pending {
    action_hash: String,
    editable: bool,
    answer: Sender<Decision>,
}

/// The pending-request registry, shared by the gate (registers, waits) and the
/// reader (routes `approval_answer` frames).
#[derive(Default)]
pub struct Approvals {
    pending: Mutex<HashMap<String, Pending>>,
    /// Set when the input reader is gone: no answer can ever arrive again.
    closed: AtomicBool,
}

impl Approvals {
    fn lock(&self) -> std::sync::MutexGuard<'_, HashMap<String, Pending>> {
        self.pending
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Register a request BEFORE it is announced, so no answer can race it.
    /// `editable`: the action is a command tool, so `edit` is a valid decision.
    /// After [`Self::close`] the returned receiver is already disconnected, so a
    /// waiting gate learns at once that nobody can answer.
    #[must_use]
    pub fn register(
        &self,
        request_id: &str,
        action_hash: &str,
        editable: bool,
    ) -> Receiver<Decision> {
        let (answer, receiver) = mpsc::channel();
        let mut pending = self.lock();
        if self.closed.load(Ordering::SeqCst) {
            return receiver; // `answer` drops here: disconnected
        }
        pending.insert(
            request_id.to_string(),
            Pending {
                action_hash: action_hash.to_string(),
                editable,
                answer,
            },
        );
        receiver
    }

    /// Remove a request that timed out or was interrupted; a later answer is
    /// `unknown_request`.
    /// Returns `false` when the request was no longer pending: an answer was
    /// accepted (and sent) first, under this same lock, so the gate must act on it
    /// rather than report a timeout.
    #[must_use]
    pub fn withdraw(&self, request_id: &str) -> bool {
        self.lock().remove(request_id).is_some()
    }

    /// The input reader is gone: drop every pending request (each waiting gate's
    /// receiver disconnects) and refuse new ones, so nobody waits for an answer
    /// that cannot arrive.
    pub fn close(&self) {
        let mut pending = self.lock();
        self.closed.store(true, Ordering::SeqCst);
        pending.clear();
    }

    /// How many requests await an answer (a withdrawn or answered one is gone).
    #[must_use]
    pub fn pending(&self) -> usize {
        self.lock().len()
    }

    /// Route one authenticated `approval_answer` frame payload.
    ///
    /// # Errors
    /// The `input_ack` rejection reason.
    pub fn answer(&self, payload: &Map<String, Value>) -> Result<(), RejectReason> {
        let field = |name: &str| payload.get(name).and_then(Value::as_str);
        let (Some(request_id), Some(hash), Some(decision)) =
            (field("request_id"), field("action_hash"), field("decision"))
        else {
            return Err(RejectReason::Malformed);
        };
        let mut pending = self.lock();
        let Some(request) = pending.get(request_id) else {
            return Err(RejectReason::UnknownRequest);
        };
        if request.action_hash != hash {
            return Err(RejectReason::ActionMismatch);
        }
        let decision = match (decision, field("edited_command")) {
            ("allow", None) => Decision::Allow,
            ("allow_session", None) => Decision::AllowSession,
            ("deny", None) => Decision::Deny,
            ("edit", Some(command)) if request.editable && !command.trim().is_empty() => {
                Decision::Edit(command.to_string())
            }
            _ => return Err(RejectReason::Malformed),
        };
        let request = pending.remove(request_id).expect("present: checked above");
        // A gate that already stopped waiting has withdrawn; treat as stale.
        request
            .answer
            .send(decision)
            .map_err(|_| RejectReason::UnknownRequest)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn answer(
        request_id: &str,
        hash: &str,
        decision: &str,
        edit: Option<&str>,
    ) -> Map<String, Value> {
        let mut payload = Map::new();
        payload.insert("request_id".into(), request_id.into());
        payload.insert("action_hash".into(), hash.into());
        payload.insert("decision".into(), decision.into());
        if let Some(command) = edit {
            payload.insert("edited_command".into(), command.into());
        }
        payload
    }

    #[test]
    fn the_hash_binds_tool_and_input_and_ignores_key_order() {
        let a = action_hash("bash", &serde_json::json!({"command": "ls", "timeout": 1}));
        let b = action_hash("bash", &serde_json::json!({"timeout": 1, "command": "ls"}));
        assert_eq!(a, b);
        assert_eq!(a.len(), 64);
        assert_ne!(
            a,
            action_hash(
                "bash",
                &serde_json::json!({"command": "ls -l", "timeout": 1})
            )
        );
        assert_ne!(
            a,
            action_hash(
                "monitor_start",
                &serde_json::json!({"command": "ls", "timeout": 1})
            )
        );
    }

    #[test]
    fn the_first_valid_answer_wins_and_later_ones_are_unknown() {
        let approvals = Approvals::default();
        let receiver = approvals.register("r1", "h1", true);
        assert_eq!(approvals.answer(&answer("r1", "h1", "allow", None)), Ok(()));
        assert_eq!(receiver.try_recv(), Ok(Decision::Allow));
        assert_eq!(
            approvals.answer(&answer("r1", "h1", "deny", None)),
            Err(RejectReason::UnknownRequest)
        );
    }

    #[test]
    fn a_wrong_hash_is_rejected_and_the_request_stays_answerable() {
        let approvals = Approvals::default();
        let receiver = approvals.register("r1", "h1", true);
        assert_eq!(
            approvals.answer(&answer("r1", "other", "allow", None)),
            Err(RejectReason::ActionMismatch)
        );
        assert!(receiver.try_recv().is_err(), "nothing delivered");
        assert_eq!(approvals.answer(&answer("r1", "h1", "deny", None)), Ok(()));
        assert_eq!(receiver.try_recv(), Ok(Decision::Deny));
    }

    #[test]
    fn stale_withdrawn_and_malformed_answers_are_rejected() {
        let approvals = Approvals::default();
        assert_eq!(
            approvals.answer(&answer("nope", "h", "allow", None)),
            Err(RejectReason::UnknownRequest)
        );
        let _receiver = approvals.register("r1", "h1", false);
        for (decision, edit) in [
            ("edit", Some("rm -rf /")),
            ("maybe", None),
            ("allow", Some("x")),
            ("edit", None),
        ] {
            assert_eq!(
                approvals.answer(&answer("r1", "h1", decision, edit)),
                Err(RejectReason::Malformed),
                "{decision} {edit:?}"
            );
        }
        let mut missing = answer("r1", "h1", "allow", None);
        missing.remove("action_hash");
        assert_eq!(approvals.answer(&missing), Err(RejectReason::Malformed));
        assert!(approvals.withdraw("r1"));
        assert_eq!(
            approvals.answer(&answer("r1", "h1", "allow", None)),
            Err(RejectReason::UnknownRequest)
        );
    }

    #[test]
    fn an_edit_carries_the_command_for_an_editable_request() {
        let approvals = Approvals::default();
        let receiver = approvals.register("r1", "h1", true);
        assert_eq!(
            approvals.answer(&answer("r1", "h1", "edit", Some("ls -l"))),
            Ok(())
        );
        assert_eq!(receiver.try_recv(), Ok(Decision::Edit("ls -l".into())));
        let _r2 = approvals.register("r2", "h2", true);
        assert_eq!(
            approvals.answer(&answer("r2", "h2", "edit", Some("   "))),
            Err(RejectReason::Malformed),
            "an empty edit is refused"
        );
    }

    #[test]
    fn an_answer_after_the_gate_stopped_waiting_is_unknown() {
        let approvals = Approvals::default();
        drop(approvals.register("r1", "h1", true));
        assert_eq!(
            approvals.answer(&answer("r1", "h1", "allow", None)),
            Err(RejectReason::UnknownRequest)
        );
    }

    #[test]
    fn withdraw_reports_an_answer_that_arrived_first() {
        let approvals = Approvals::default();
        let receiver = approvals.register("r1", "h1", true);
        assert_eq!(approvals.answer(&answer("r1", "h1", "allow", None)), Ok(()));
        assert!(!approvals.withdraw("r1"), "already answered: not pending");
        assert_eq!(
            receiver.try_recv(),
            Ok(Decision::Allow),
            "the answer is waiting"
        );
    }

    #[test]
    fn close_disconnects_every_waiter_and_refuses_new_requests() {
        let approvals = Approvals::default();
        let waiting = approvals.register("r1", "h1", true);
        approvals.close();
        assert_eq!(approvals.pending(), 0);
        assert!(matches!(
            waiting.recv_timeout(std::time::Duration::from_millis(50)),
            Err(std::sync::mpsc::RecvTimeoutError::Disconnected)
        ));
        let late = approvals.register("r2", "h2", true);
        assert_eq!(approvals.pending(), 0);
        assert!(matches!(
            late.try_recv(),
            Err(std::sync::mpsc::TryRecvError::Disconnected)
        ));
    }
}
