//! chela#999 PR-5: unattended mode. While nobody is watching, an action the tier rule
//! would ask a human about is not run: it becomes a stored proposal, and the model is
//! told so. Every other decision is the inner chain's, unchanged.
//!
//! Invariant (never wider than attended): an unattended session executes nothing an
//! attended one would have asked about, and denies everything an attended one denies.

use std::sync::{Arc, Mutex, PoisonError};

use serde_json::Value;

use crate::{Approval, PolicyContext, PolicyDecision, PolicyEngine};

/// Is the session unattended right now? Asked on every tool call, never cached.
pub trait Attendance: Send + Sync {
    fn unattended(&self) -> bool;
}

/// Stores one proposal and returns its id.
pub trait ProposalSink: Send + Sync {
    /// # Errors
    /// The text says why the proposal could not be stored.
    fn record(&self, tool: &str, input: &str, rule_id: &str, reason: &str) -> Result<i64, String>;
}

/// chela#999 PR-5 A2: a one-shot approval for exactly one stored call (`/proposals
/// approve`). Only `check_with_approval` (the human path) may consume it, and only for the
/// same tool and the exact stored input text; `check` (every model turn) never does.
#[derive(Default)]
pub struct ApprovalPass(Mutex<Option<(i64, String, String)>>);

impl ApprovalPass {
    /// Allow the next approval-path call of `tool` with exactly `input` (proposal `id`).
    pub fn grant(&self, id: i64, tool: &str, input: &str) {
        *self.0.lock().unwrap_or_else(PoisonError::into_inner) =
            Some((id, tool.to_string(), input.to_string()));
    }

    /// Drop an unused grant.
    pub fn clear(&self) {
        *self.0.lock().unwrap_or_else(PoisonError::into_inner) = None;
    }

    fn take(&self, tool: &str, input: &str) -> bool {
        let mut slot = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        let hit = slot
            .as_ref()
            .is_some_and(|(_, t, i)| t == tool && i == input);
        if hit {
            *slot = None;
        }
        hit
    }
}

/// The `policy_id` of a proposal deny.
pub const PROPOSE_POLICY_ID: &str = "propose";

/// Wraps the complete chain (hooks included, so a hook deny creates no proposal).
/// Attended, both methods forward unchanged. Unattended, both evaluate the inner
/// `check_with_approval`: on the model path (`check`) an `Ask` is stored through the sink
/// and denied; on the approval path it is denied without a row (chela#1109). A decided
/// result is returned as it is. The one exception is a matching [`ApprovalPass`] on the
/// approval path, which is evaluated as attended once.
pub struct ProposePolicy {
    inner: Box<dyn PolicyEngine>,
    attendance: Arc<dyn Attendance>,
    sink: Arc<dyn ProposalSink>,
    pass: Arc<ApprovalPass>,
}

/// chela#1109: the reason an approval-path call without a matching pass is denied.
const NO_PASS_REASON: &str = "no approval pass for this call; it was not recorded";

impl ProposePolicy {
    #[must_use]
    pub fn new(
        inner: Box<dyn PolicyEngine>,
        attendance: Arc<dyn Attendance>,
        sink: Arc<dyn ProposalSink>,
        pass: Arc<ApprovalPass>,
    ) -> Self {
        Self {
            inner,
            attendance,
            sink,
            pass,
        }
    }

    fn propose(
        &self,
        tool_name: &str,
        input: &Value,
        ctx: Option<&PolicyContext>,
    ) -> PolicyDecision {
        match self.inner.check_with_approval(tool_name, input, ctx) {
            Approval::Decided(decision) => decision,
            Approval::Ask { rule_id, reason } => {
                let reason =
                    match self
                        .sink
                        .record(tool_name, &input.to_string(), &rule_id, &reason)
                    {
                        Ok(id) => format!("proposed, not executed (proposal #{id})"),
                        Err(error) => format!("proposal not stored: {error}"),
                    };
                PolicyDecision::Deny {
                    policy_id: PROPOSE_POLICY_ID.to_string(),
                    reason,
                }
            }
        }
    }
}

impl PolicyEngine for ProposePolicy {
    fn check(&self, tool_name: &str, input: &Value, ctx: Option<&PolicyContext>) -> PolicyDecision {
        if self.attendance.unattended() {
            self.propose(tool_name, input, ctx)
        } else {
            self.inner.check(tool_name, input, ctx)
        }
    }

    fn policy_id(&self) -> &'static str {
        self.inner.policy_id()
    }

    /// Forwards when attended (the chela#627 wrapper trap) or for the one call a
    /// granted [`ApprovalPass`] names; otherwise, unattended, it never asks.
    fn check_with_approval(
        &self,
        tool_name: &str,
        input: &Value,
        ctx: Option<&PolicyContext>,
    ) -> Approval {
        if self.attendance.unattended() && !self.pass.take(tool_name, &input.to_string()) {
            // chela#1109 M7: this is the operator's approval path, not the model's. A call
            // that would need approval and has no matching pass is denied without a new
            // open row (the model path, `check`, is the one that proposes); every decided
            // result (allow, forbidden, git safety) stays the inner engine's.
            match self.inner.check_with_approval(tool_name, input, ctx) {
                Approval::Ask { .. } => Approval::Decided(PolicyDecision::Deny {
                    policy_id: PROPOSE_POLICY_ID.to_string(),
                    reason: NO_PASS_REASON.to_string(),
                }),
                decided => decided,
            }
        } else {
            self.inner.check_with_approval(tool_name, input, ctx)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{GitSafetyPolicy, PolicyChain, TierPolicy, ToolTier};
    use serde_json::json;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::Mutex;

    struct Flag(AtomicBool);
    impl Attendance for Flag {
        fn unattended(&self) -> bool {
            self.0.load(Ordering::SeqCst)
        }
    }

    #[derive(Default)]
    struct Sink {
        rows: Mutex<Vec<(String, String, String, String)>>,
        fail: bool,
    }
    impl ProposalSink for Sink {
        fn record(&self, tool: &str, input: &str, rule: &str, reason: &str) -> Result<i64, String> {
            if self.fail {
                return Err("disk I/O error".into());
            }
            let mut rows = self.rows.lock().unwrap();
            rows.push((tool.into(), input.into(), rule.into(), reason.into()));
            Ok(rows.len() as i64)
        }
    }

    fn chain() -> Box<dyn PolicyEngine> {
        let tiers = [
            ("bash".to_string(), ToolTier::RequireApproval),
            ("rm_all".to_string(), ToolTier::Forbidden),
        ];
        Box::new(
            PolicyChain::new()
                .push(GitSafetyPolicy)
                .push(TierPolicy::new(tiers.into(), ToolTier::AutoAllow)),
        )
    }

    fn wrapped(unattended: bool, fail: bool) -> (ProposePolicy, Arc<Flag>, Arc<Sink>) {
        let flag = Arc::new(Flag(AtomicBool::new(unattended)));
        let sink = Arc::new(Sink {
            fail,
            ..Sink::default()
        });
        (
            ProposePolicy::new(
                chain(),
                flag.clone(),
                sink.clone(),
                Arc::new(ApprovalPass::default()),
            ),
            flag,
            sink,
        )
    }

    fn rows(sink: &Sink) -> usize {
        sink.rows.lock().unwrap().len()
    }

    fn no_pass() -> PolicyDecision {
        PolicyDecision::Deny {
            policy_id: "propose".into(),
            reason: "no approval pass for this call; it was not recorded".into(),
        }
    }

    fn proposed(id: i64) -> PolicyDecision {
        PolicyDecision::Deny {
            policy_id: "propose".into(),
            reason: format!("proposed, not executed (proposal #{id})"),
        }
    }

    /// T12a: unattended, plain REPL (`check`): a RequireApproval call is one stored
    /// proposal and a deny the model can read; the exact input is what is stored.
    #[test]
    fn unattended_ask_becomes_one_proposal() {
        let (policy, _, sink) = wrapped(true, false);
        let input = json!({"command": "ls"});
        assert_eq!(policy.check("bash", &input, None), proposed(1));
        let stored = sink.rows.lock().unwrap().clone();
        assert_eq!(stored.len(), 1);
        assert_eq!(stored[0].0, "bash");
        assert_eq!(stored[0].1, input.to_string());
    }

    #[test]
    fn propose_records_canonical_input() {
        let (policy, _, sink) = wrapped(true, false);
        let raw = r#"{"z":1, "command":"ls", "a":{"y":2,"b":3}}"#;
        let input: Value = serde_json::from_str(raw).unwrap();
        assert_eq!(policy.check("bash", &input, None), proposed(1));
        let stored = sink.rows.lock().unwrap();
        assert_eq!(stored.len(), 1);
        let payload = &stored[0].1;
        assert_eq!(payload, r#"{"a":{"b":3,"y":2},"command":"ls","z":1}"#);
        assert_eq!(
            serde_json::from_str::<Value>(payload).unwrap().to_string(),
            *payload
        );
    }

    /// T12b: with an approval channel (`check_with_approval`) an unattended session
    /// never returns `Ask`, so the human is not asked.
    #[test]
    fn unattended_never_asks() {
        let (policy, _, sink) = wrapped(true, false);
        let got = policy.check_with_approval("bash", &json!({"command": "ls"}), None);
        assert_eq!(got, Approval::Decided(no_pass()));
        assert_eq!(rows(&sink), 0);
    }

    /// T12c: a failed store write denies (fail closed) and names the error.
    #[test]
    fn unstored_proposal_still_denies() {
        let (policy, _, _) = wrapped(true, true);
        let expect = PolicyDecision::Deny {
            policy_id: "propose".into(),
            reason: "proposal not stored: disk I/O error".into(),
        };
        let input = json!({"command": "ls"});
        assert_eq!(policy.check("bash", &input, None), expect);
        // the approval path no longer stores, so a failing sink is not reached
        assert_eq!(
            policy.check_with_approval("bash", &input, None),
            Approval::Decided(no_pass())
        );
    }

    /// T12d: attendance is read per call: the same turn can cross the idle limit.
    #[test]
    fn attendance_is_read_per_call() {
        let (policy, flag, sink) = wrapped(false, false);
        let input = json!({"command": "ls"});
        assert_eq!(
            policy.check("bash", &input, None),
            chain().check("bash", &input, None)
        );
        assert_eq!(rows(&sink), 0);
        flag.0.store(true, Ordering::SeqCst);
        assert_eq!(policy.check("bash", &input, None), proposed(1));
        assert_eq!(rows(&sink), 1);
    }

    /// T13a / T13b: forbidden and git-safety denies are the attended decisions and
    /// store nothing, through both methods.
    #[test]
    fn unattended_denies_stay_denies() {
        let (policy, _, sink) = wrapped(true, false);
        for (tool, input) in [
            ("rm_all", json!({})),
            ("bash", json!({"command": "git push origin main"})),
            ("bash", json!({"command": "git push --force origin feat"})),
        ] {
            let base = chain().check(tool, &input, None);
            assert!(!matches!(base, PolicyDecision::Allow), "{tool} {input}");
            assert_eq!(policy.check(tool, &input, None), base);
            assert_eq!(
                policy.check_with_approval(tool, &input, None),
                Approval::Decided(base)
            );
        }
        assert_eq!(rows(&sink), 0);
        let allowed = json!({"path": "a"});
        assert_eq!(
            policy.check("read_file", &allowed, None),
            PolicyDecision::Allow
        );
        assert_eq!(rows(&sink), 0);
    }

    /// T13c + T-wrap: attended, both methods are the inner chain's, byte for byte;
    /// in particular `check_with_approval` forwards the inner `Ask` (chela#627).
    #[test]
    fn attended_is_the_inner_chain() {
        let (policy, _, sink) = wrapped(false, false);
        for (tool, input) in [
            ("bash", json!({"command": "ls"})),
            ("rm_all", json!({})),
            ("read_file", json!({"path": "a"})),
        ] {
            assert_eq!(
                policy.check(tool, &input, None),
                chain().check(tool, &input, None)
            );
            assert_eq!(
                policy.check_with_approval(tool, &input, None),
                chain().check_with_approval(tool, &input, None)
            );
        }
        assert!(matches!(
            policy.check_with_approval("bash", &json!({"command": "ls"}), None),
            Approval::Ask { .. }
        ));
        assert_eq!(policy.policy_id(), "chain");
        assert_eq!(rows(&sink), 0);
    }

    /// A2: a granted pass lets exactly one approval-path call through, for the same tool
    /// and the exact stored text. A wake turn running meanwhile (`check`) still only
    /// proposes, and so does any other input or a second call.
    #[test]
    fn approval_pass_is_one_shot_and_bound_to_the_call() {
        let flag = Arc::new(Flag(AtomicBool::new(true)));
        let sink = Arc::new(Sink::default());
        let pass = Arc::new(ApprovalPass::default());
        let policy = ProposePolicy::new(chain(), flag, sink.clone(), pass.clone());
        let stored = json!({"command": "ls"});
        let other = json!({"command": "ls -la"});
        pass.grant(7, "bash", &stored.to_string());
        assert_eq!(
            policy.check("bash", &stored, None),
            proposed(1),
            "wake turn"
        );
        assert_eq!(
            policy.check_with_approval("bash", &other, None),
            Approval::Decided(no_pass())
        );
        assert_eq!(
            policy.check_with_approval("sh", &stored, None),
            Approval::Decided(PolicyDecision::Allow),
            "another tool does not consume the pass"
        );
        assert!(matches!(
            policy.check_with_approval("bash", &stored, None),
            Approval::Ask { .. }
        ));
        assert_eq!(
            rows(&sink),
            1,
            "only the wake turn stored; the approval path never does"
        );
        assert_eq!(
            policy.check_with_approval("bash", &stored, None),
            Approval::Decided(no_pass()),
            "one shot"
        );
        pass.grant(8, "bash", &stored.to_string());
        pass.clear();
        assert_eq!(
            policy.check_with_approval("bash", &stored, None),
            Approval::Decided(no_pass())
        );
        assert_eq!(rows(&sink), 1);
    }

    /// chela#1109 M7 (AC-1109-5): a pass for input A does not make input B record a row.
    #[test]
    fn approval_path_pass_mismatch_records_nothing() {
        let flag = Arc::new(Flag(AtomicBool::new(true)));
        let sink = Arc::new(Sink::default());
        let pass = Arc::new(ApprovalPass::default());
        let policy = ProposePolicy::new(chain(), flag, sink.clone(), pass.clone());
        let a = json!({"command": "ls"});
        let b = json!({"command": "ls -la"});
        pass.grant(7, "bash", &a.to_string());
        assert_eq!(
            policy.check_with_approval("bash", &b, None),
            Approval::Decided(no_pass())
        );
        assert_eq!(rows(&sink), 0);
    }

    #[test]
    fn approval_path_without_pass_records_nothing() {
        let (policy, _, sink) = wrapped(true, false);
        assert_eq!(
            policy.check_with_approval("bash", &json!({"command": "ls"}), None),
            Approval::Decided(no_pass())
        );
        assert_eq!(rows(&sink), 0);
    }

    #[test]
    fn model_path_still_records_one_row() {
        let (policy, _, sink) = wrapped(true, false);
        assert_eq!(
            policy.check("bash", &json!({"command": "ls"}), None),
            proposed(1)
        );
        assert_eq!(rows(&sink), 1);
    }
}
