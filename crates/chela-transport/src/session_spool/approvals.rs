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
    /// accepted first, under this same lock. Its decision may not be delivered
    /// yet (the reader acks before [`Accepted::deliver`]), so the gate must wait
    /// for it on its receiver rather than report a timeout.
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

    /// Accept and deliver at once: for callers with no `input_ack` to write. The
    /// input reader uses [`Self::accept`] so its ack goes out before the decision.
    ///
    /// `Ok` means the answer was valid and its request removed, not that a gate
    /// received it: a gate that already dropped its receiver gets nothing.
    ///
    /// # Errors
    /// The `input_ack` rejection reason.
    pub fn answer(&self, payload: &Map<String, Value>) -> Result<(), RejectReason> {
        self.accept(payload).map(Accepted::deliver)
    }

    /// Check one authenticated `approval_answer` frame payload and, when it is
    /// valid, take its request out of the registry. The decision is NOT delivered
    /// yet: the caller acks the frame `accepted` first, then calls
    /// [`Accepted::deliver`], so the ack precedes every event the decision causes
    /// (chela#726).
    ///
    /// # Errors
    /// The `input_ack` rejection reason.
    pub fn accept(&self, payload: &Map<String, Value>) -> Result<Accepted, RejectReason> {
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
        Ok(Accepted {
            decision,
            answer: request.answer,
        })
    }
}

/// A valid answer whose request has left the registry but whose decision has not
/// reached the gate yet (chela#726).
///
/// Once accepted, the request is no longer pending, so a gate that stops waiting
/// finds `withdraw` false and blocks for this decision. Dropping it undelivered
/// disconnects that gate, which then denies: it never waits forever.
#[must_use = "an accepted answer must be delivered"]
pub struct Accepted {
    decision: Decision,
    answer: Sender<Decision>,
}

impl Accepted {
    /// Hand the decision to the waiting gate.
    ///
    /// The send fails only when the gate has already returned. A gate returns
    /// without reading a raced answer only for an interrupt or a lost human
    /// channel, or after its bounded wait for a raced answer (see `SessionGate::ask`
    /// in the `chela` crate), and then it reports that cause itself. So the
    /// decision causes no event, and the `input_ack` (already written) stays first.
    pub fn deliver(self) {
        let _ = self.answer.send(self.decision);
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

    /// chela#726: accepting takes the request out of the registry but delivers
    /// nothing, so the caller can write its ack first; `deliver` then hands over
    /// the decision.
    #[test]
    fn accept_removes_the_request_and_delivers_only_on_deliver() {
        let approvals = Approvals::default();
        let receiver = approvals.register("r1", "h1", true);
        let accepted = approvals
            .accept(&answer("r1", "h1", "allow", None))
            .unwrap_or_else(|reason| panic!("rejected: {reason:?}"));
        assert_eq!(approvals.pending(), 0, "no longer pending");
        assert!(receiver.try_recv().is_err(), "nothing delivered yet");
        assert!(!approvals.withdraw("r1"), "a gate that stops now must wait");
        accepted.deliver();
        assert_eq!(receiver.try_recv(), Ok(Decision::Allow));
    }

    /// An accepted answer that is never delivered disconnects the gate, so a gate
    /// blocked on it (after a failed withdraw) wakes up instead of hanging.
    #[test]
    fn an_undelivered_accepted_answer_disconnects_the_gate() {
        let approvals = Approvals::default();
        let receiver = approvals.register("r1", "h1", true);
        drop(approvals.accept(&answer("r1", "h1", "allow", None)));
        assert_eq!(receiver.recv(), Err(std::sync::mpsc::RecvError));
    }

    /// A gate that already returned leaves nothing to deliver to: the answer was
    /// accepted (and acked) and the decision is dropped without panicking.
    #[test]
    fn delivering_to_a_gate_that_returned_is_harmless() {
        let approvals = Approvals::default();
        let receiver = approvals.register("r1", "h1", true);
        let accepted = approvals.accept(&answer("r1", "h1", "allow", None));
        drop(receiver);
        accepted
            .unwrap_or_else(|reason| panic!("rejected: {reason:?}"))
            .deliver();
        assert_eq!(approvals.pending(), 0);
    }

    /// chela#727: the request_id half of the invariant. Two pending requests share
    /// one action hash (same tool and input); the hash alone must not pick either.
    #[test]
    fn an_answer_must_name_the_request_not_only_its_hash() {
        let approvals = Approvals::default();
        let first = approvals.register("r1", "h", true);
        let second = approvals.register("r2", "h", true);
        assert_eq!(
            approvals.answer(&answer("r3", "h", "allow", None)),
            Err(RejectReason::UnknownRequest)
        );
        assert_eq!(approvals.pending(), 2, "both still pending");
        assert_eq!(approvals.answer(&answer("r2", "h", "deny", None)), Ok(()));
        assert_eq!(second.try_recv(), Ok(Decision::Deny));
        assert!(first.try_recv().is_err(), "r1 got nothing");
        assert_eq!(approvals.pending(), 1, "r1 still pending");
        assert!(approvals.withdraw("r1"));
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
