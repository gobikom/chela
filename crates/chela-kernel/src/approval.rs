//! chela#651 P1b: interactive approvals — the kernel side of the human channel.
//!
//! Invariant: no human channel, never wait. A runtime without an [`ApprovalGate`]
//! evaluates every tool call with `PolicyEngine::check` exactly as before, so the tier
//! rule's `RequireApproval` is a deny and nothing ever blocks on a human (`-p`,
//! headless, pool, plain interactive, framed input without `--approval-channel`).
//! Only a session started with `--approval-channel` installs a gate; then the tier
//! rule's `Ask` (and only that — see `chela_policy::Approval`) is put to the human.

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use chela_policy::{
    Approval, Attendance, PolicyContext, PolicyDecision, PolicyEngine, SessionRules,
};
use serde_json::Value;

use crate::conversation::{evaluate_policy, evaluate_with_approval};

/// One question put to the human: may this exact action run?
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ApprovalRequest {
    /// Unique per request in this session; an answer must name it.
    pub id: String,
    pub tool: String,
    /// The tool input as canonical JSON (key-sorted), exactly what will run.
    pub input: String,
    /// The normalised action a session rule would be keyed on.
    pub action: String,
    /// The tier rule that asked (`tier.approval-required`).
    pub rule: String,
    pub reason: String,
    /// chela#1129 (groundwork): `action` with credential SHAPES masked. Shape-only: a known
    /// secret value without a credential shape is NOT masked here, and the gate that builds
    /// the request has no session redactor, so do not treat this as safe for a non-approval
    /// sink until the caller has run [`Self::with_redactor`] (as `SessionGate` does for its
    /// display copy). `action` stays exact: the approver decides on it and a session rule is
    /// keyed on it.
    pub action_redacted: String,
    /// Like `action_redacted` (same shape-only limit), for `reason`.
    pub reason_redacted: String,
}

impl ApprovalRequest {
    /// Both redacted copies recomputed with `redactor`, so known secret values are masked too.
    #[must_use]
    pub fn with_redactor(mut self, redactor: &chela_context::redactor::SecretRedactor) -> Self {
        self.action_redacted = redactor.redact_for_display(&self.action);
        self.reason_redacted = redactor.redact_for_display(&self.reason);
        self
    }

    #[must_use]
    pub fn new(id: String, tool: &str, input: &Value, rule: &str, reason: &str) -> Self {
        let shapes =
            chela_context::redactor::SecretRedactor::new(&std::collections::HashMap::new());
        let action = chela_policy::normalised_action(tool, input);
        Self {
            id,
            tool: tool.to_string(),
            input: input.to_string(),
            action_redacted: shapes.redact_for_display(&action),
            reason_redacted: shapes.redact_for_display(reason),
            action,
            rule: rule.to_string(),
            reason: reason.to_string(),
        }
    }
}

/// Why an approval ended in a deny.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DenyCause {
    /// The human said no.
    User,
    /// No answer within the bounded wait (default 600 s).
    Timeout { secs: u64 },
    /// No human can answer yet (e.g. a session dir nobody has attached to).
    NoHuman,
    /// The turn was interrupted while the request was pending.
    Interrupted,
    /// chela#1248: part of the action is masked in what the approver would see, so it
    /// cannot be inspected in full; refused before any request is registered.
    Uninspectable,
}

impl DenyCause {
    /// The deny reason the model and `policy_evaluated` see.
    #[must_use]
    pub fn reason(&self, tool: &str) -> String {
        match self {
            Self::User => format!("the user denied `{tool}`."),
            Self::Timeout { secs } => {
                format!("timeout: no approval for `{tool}` within {secs} s; denied.")
            }
            Self::Uninspectable => format!(
                "`{tool}` was denied: part of the action is hidden from the approver, so it cannot be inspected in full."
            ),
            Self::NoHuman => {
                format!("`{tool}` needs approval and no human is attached to answer; denied.")
            }
            Self::Interrupted => {
                format!("interrupted while `{tool}` was awaiting approval; not run.")
            }
        }
    }
}

/// The human's answer, as the kernel acts on it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ApprovalAnswer {
    /// Run this action once.
    Allow,
    /// Run it, and pre-answer the same (rule, normalised action) for the session.
    AllowSession,
    /// Run this input instead (a JSON object). It is a NEW action: the whole policy
    /// chain is evaluated again, and it may be denied or asked again.
    Edit(String),
    Deny(DenyCause),
}

/// Puts an [`ApprovalRequest`] to the human and blocks until an answer, a timeout, an
/// interrupt, or "no human". Installed only for `--approval-channel` sessions.
pub trait ApprovalGate: Send {
    fn ask(&mut self, request: &ApprovalRequest) -> ApprovalAnswer;

    /// chela#651 P1d: put a plan to the human and block once for the recorded
    /// resolution. Required, no default: a wrapper must forward it (chela#627).
    fn propose_plan(&mut self, steps: &[PlanStep]) -> PlanAnswer;

    /// chela#651 P1d-2: the model reports a step of the approved plan.
    ///
    /// # Errors
    /// The tool error the model sees (no executing plan, unknown step, a status
    /// the step cannot take).
    fn plan_step(&mut self, step_id: &str, status: StepStatus) -> Result<(), String>;

    /// chela#651 P1d-2: the human's retry/cancel decisions queued since the last drain.
    fn take_plan_notes(&mut self) -> Vec<PlanNote>;
}

/// chela#651 P1d-2: what `plan_step` reports.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StepStatus {
    Started,
    Done,
    Failed,
}

/// chela#651 P1d-2: one human decision for the model; `step_id` is `None` for
/// a cancel of the whole plan.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PlanNote {
    pub plan_id: String,
    pub step_id: Option<String>,
    pub retry: bool,
}

/// chela#651 P1d: one validated step of a proposed plan.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PlanStep {
    pub id: String,
    pub title: String,
}

/// How a plan proposal ended.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PlanAnswer {
    /// Step ids in proposal order.
    Approved {
        plan_id: String,
        approved: Vec<String>,
        skipped: Vec<String>,
    },
    Declined {
        plan_id: String,
    },
    Deny(DenyCause),
}

/// chela#1202: the gate of a spawned child of an attended parent. The child has no human and
/// no exact-call approval from the parent, so every request is answered `NoHuman` at once.
/// Installing it moves the child onto the parent's approval path (`check_with_approval`,
/// which applies no override), so it decides exactly as an attended parent whose human always
/// says no. Never waits; never offers plan mode.
#[derive(Debug, Default, Clone, Copy)]
pub struct RefuseGate;

impl ApprovalGate for RefuseGate {
    fn ask(&mut self, _request: &ApprovalRequest) -> ApprovalAnswer {
        ApprovalAnswer::Deny(DenyCause::NoHuman)
    }

    fn propose_plan(&mut self, _steps: &[PlanStep]) -> PlanAnswer {
        PlanAnswer::Deny(DenyCause::NoHuman)
    }

    fn plan_step(&mut self, _step_id: &str, _status: StepStatus) -> Result<(), String> {
        Err("plan mode needs --approval-channel".into())
    }

    fn take_plan_notes(&mut self) -> Vec<PlanNote> {
        Vec::new()
    }
}

/// The human channel shared by every place a tool call is decided: the runtime's
/// direct tool loop, skill bash steps, and the `agent/` bridge. Created empty for every
/// runtime; only an `--approval-channel` session [`install`](Self::install)s a gate.
/// Until then [`decide`](Self::decide) is exactly `evaluate_policy` — never waits.
#[derive(Default)]
pub struct ApprovalChannel {
    gate: Mutex<Option<Box<dyn ApprovalGate>>>,
    attendance: Mutex<Option<Arc<dyn Attendance>>>,
    rules: Mutex<SessionRules>,
    next_id: AtomicU64,
}

impl ApprovalChannel {
    /// The gate slot; a gate that panicked mid-answer leaves it usable.
    fn gate(&self) -> std::sync::MutexGuard<'_, Option<Box<dyn ApprovalGate>>> {
        self.gate
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    pub fn install(&self, gate: Box<dyn ApprovalGate>) {
        *self.gate() = Some(gate);
    }

    pub fn set_attendance(&self, attendance: Arc<dyn Attendance>) {
        *self
            .attendance
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(attendance);
    }

    /// chela#651 P1d: the gate's answer, or `None` without one (no plan mode).
    pub fn propose_plan(&self, steps: &[PlanStep]) -> Option<PlanAnswer> {
        self.gate().as_mut().map(|gate| gate.propose_plan(steps))
    }

    /// chela#651 P1d-2: forwarded to the gate; without one there is no plan.
    ///
    /// # Errors
    /// The gate's refusal, or "needs --approval-channel".
    pub fn plan_step(&self, step_id: &str, status: StepStatus) -> Result<(), String> {
        let mut gate = self.gate();
        match gate.as_mut() {
            Some(gate) => gate.plan_step(step_id, status),
            None => Err("plan mode needs --approval-channel".into()),
        }
    }

    /// chela#651 P1d-2: the queued plan notes, or none without a gate.
    pub fn take_plan_notes(&self) -> Vec<PlanNote> {
        let mut gate = self.gate();
        gate.as_mut()
            .map(|gate| gate.take_plan_notes())
            .unwrap_or_default()
    }

    /// The session's "allow for this session" grants, for `/policy`.
    #[must_use]
    pub fn rules(&self) -> SessionRules {
        self.rules
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }

    /// The per-call policy decision, plus the input that will run.
    ///
    /// Without a gate: [`evaluate_policy`]. With one, a tier `Ask` is pre-answered by
    /// a session rule or put to the human (`announce` sees each request first); an
    /// edited input is a new action and goes through the whole chain again. Every
    /// other outcome — every non-tier deny included — is decided without asking.
    ///
    /// The chain — PreToolUse hooks included — is evaluated exactly ONCE per action:
    /// an approval answer is acted on as given, never re-evaluated (only an edit,
    /// which is a different action, is evaluated again).
    ///
    /// Known limit (#686-10): a session grant covers the exact input text, not what
    /// it refers to — the content of a path or script it runs, environment values, or
    /// state such as the shell's working directory. Approving `./build.sh` for the
    /// session also approves a later `./build.sh` whose file content changed.
    pub fn decide(
        &self,
        engine: &dyn PolicyEngine,
        tool: &str,
        mut input: String,
        ctx: Option<&PolicyContext>,
        announce: &mut dyn FnMut(&ApprovalRequest),
    ) -> (PolicyDecision, String) {
        let mut gate = self.gate();
        let Some(gate) = gate.as_mut() else {
            return (evaluate_policy(engine, tool, &input, ctx), input);
        };
        loop {
            if self
                .attendance
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .as_ref()
                .is_some_and(|attendance| attendance.unattended())
            {
                // The model path can store a proposal but cannot grant a tier Ask.
                return (evaluate_policy(engine, tool, &input, ctx), input);
            }
            let (rule_id, reason) = match evaluate_with_approval(engine, tool, &input, ctx) {
                Approval::Decided(decision) => return (decision, input),
                Approval::Ask { rule_id, reason } => (rule_id, reason),
            };
            // evaluate_with_approval only asks about a JSON object.
            let parsed: Value = serde_json::from_str(&input).unwrap_or(Value::Null);
            let rules = || {
                self.rules
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
            };
            if rules().pre_answers(&rule_id, tool, &parsed) {
                return (PolicyDecision::Allow, input);
            }
            let id = format!("approval-{}", self.next_id.fetch_add(1, Ordering::Relaxed));
            let request = ApprovalRequest::new(id, tool, &parsed, &rule_id, &reason);
            announce(&request);
            match gate.ask(&request) {
                ApprovalAnswer::Allow => return (PolicyDecision::Allow, input),
                ApprovalAnswer::AllowSession => {
                    rules().allow(&rule_id, tool, &parsed);
                    return (PolicyDecision::Allow, input);
                }
                ApprovalAnswer::Edit(edited) => input = edited,
                ApprovalAnswer::Deny(cause) => {
                    let reason = cause.reason(tool);
                    return (
                        PolicyDecision::Deny {
                            policy_id: rule_id,
                            reason,
                        },
                        input,
                    );
                }
            }
        }
    }
}

/// The note a tool result carries when the user edited the call before answering
/// (the transcript keeps the model's original call).
#[must_use]
pub fn edited_call_note(input: &str) -> String {
    let summary: String = input.chars().take(200).collect();
    format!(
        "\n[chela] the user edited this call before answering; the call evaluated was: {summary}"
    )
}

#[cfg(test)]
mod redacted_copy_tests {
    use super::*;

    /// chela#1129: the redacted copies mask credential shapes while `action` and `reason`
    /// stay exact, and `with_redactor` also masks a known (non-shaped) secret value.
    #[test]
    fn the_redacted_copies_mask_secrets_beside_the_exact_text() {
        let token = format!("ghp_{}", "a".repeat(36));
        let input = serde_json::json!({ "command": format!("curl -H 'x: {token}' fake-host") });
        let reason = format!("needs approval for {token}");
        let request = ApprovalRequest::new("a-0".to_string(), "bash", &input, "r", &reason);
        assert!(request.action.contains(&token) && request.reason.contains(&token));
        assert!(!request.action_redacted.contains(&token), "{request:?}");
        assert!(!request.reason_redacted.contains(&token), "{request:?}");
        assert!(request.action_redacted.contains("[REDACTED:"));

        let known = serde_json::json!({ "command": "echo fake-plain-secret-value" });
        let request = ApprovalRequest::new("a-1".to_string(), "bash", &known, "r", "why");
        assert!(request.action_redacted.contains("fake-plain-secret-value"));
        let redactor = chela_context::redactor::SecretRedactor::new(
            &[("k".to_string(), "fake-plain-secret-value".to_string())].into(),
        );
        let request = request.with_redactor(&redactor);
        assert!(!request.action_redacted.contains("fake-plain-secret-value"));
        assert!(request.action.contains("fake-plain-secret-value"));
    }
}

#[cfg(test)]
mod refuse_gate_tests {
    use super::*;
    use chela_policy::{PolicyChain, TierPolicy, ToolTier};

    fn ask_request() -> ApprovalRequest {
        ApprovalRequest::new(
            "a-0".to_string(),
            "bash",
            &serde_json::json!({ "command": "ls" }),
            "tier.approval-required",
            "why",
        )
    }

    /// chela#1202: every gate method refuses, never waits, never offers a plan.
    #[test]
    fn refuse_gate_refuses_every_method() {
        let mut gate = RefuseGate;
        assert_eq!(
            gate.ask(&ask_request()),
            ApprovalAnswer::Deny(DenyCause::NoHuman)
        );
        assert_eq!(gate.propose_plan(&[]), PlanAnswer::Deny(DenyCause::NoHuman));
        assert!(gate.plan_step("s1", StepStatus::Started).is_err());
        assert!(gate.take_plan_notes().is_empty());
    }

    #[test]
    fn proposals_are_for_unattended_model_calls_not_operator_replay() {
        use chela_policy::{ApprovalPass, ProposalSink, ProposePolicy};
        use std::sync::atomic::AtomicUsize;

        struct AttendanceReads(bool, bool, AtomicUsize);
        impl Attendance for AttendanceReads {
            fn unattended(&self) -> bool {
                if self.2.fetch_add(1, Ordering::SeqCst) == 0 {
                    self.0
                } else {
                    self.1
                }
            }
        }
        #[derive(Default)]
        struct Rows(Mutex<Vec<(String, String)>>);
        impl ProposalSink for Rows {
            fn record(&self, tool: &str, input: &str, _: &str, _: &str) -> Result<i64, String> {
                self.0.lock().unwrap().push((tool.into(), input.into()));
                Ok(1)
            }
        }
        struct NoApi;
        impl crate::ApiClient for NoApi {
            fn stream(
                &mut self,
                _: crate::ApiRequest,
            ) -> Result<crate::StreamOutcome, crate::RuntimeError> {
                panic!("replay must not call the model")
            }
        }
        let input = r#"{"command":"echo replay"}"#;
        for (first, second, want_rows, want_questions) in [
            (true, true, 1, 0),
            (false, false, 0, 1),
            (true, false, 0, 0),
            (false, true, 0, 0),
        ] {
            let attendance = Arc::new(AttendanceReads(first, second, AtomicUsize::new(0)));
            let rows = Arc::new(Rows::default());
            let pass = Arc::new(ApprovalPass::default());
            let engine = || {
                ProposePolicy::new(
                    Box::new(TierPolicy::new(
                        [("bash".into(), ToolTier::RequireApproval)].into(),
                        ToolTier::AutoAllow,
                    )),
                    attendance.clone(),
                    rows.clone(),
                    pass.clone(),
                )
            };
            let mut runtime = crate::ConversationRuntime::new(
                chela_context::Session::new(),
                NoApi,
                crate::StaticToolExecutor::new().register("bash", |_| Ok("replayed".into())),
                Box::new(engine()) as Box<dyn PolicyEngine>,
                vec![],
            );
            let engine = engine();
            let channel = runtime.approval_channel();
            channel.install(Box::new(RefuseGate));
            channel.set_attendance(attendance);
            let mut questions = 0;
            let (decision, _) =
                channel.decide(&engine, "bash", input.into(), None, &mut |_| questions += 1);
            assert!(
                matches!(decision, PolicyDecision::Deny { .. }),
                "{first}/{second}: {decision:?}"
            );
            assert_eq!(rows.0.lock().unwrap().len(), want_rows, "{first}/{second}");
            assert_eq!(questions, want_questions, "{first}/{second}");
            pass.grant(1, "bash", input);
            assert!(matches!(
                runtime.run_approved_tool("bash", input),
                crate::ApprovedOutcome::Ran { ok: true, .. }
            ));
            assert_eq!(rows.0.lock().unwrap().len(), want_rows, "replay made a row");
        }
    }

    /// chela#1202: a tier Ask under an installed `RefuseGate` is a deny carrying the tier's
    /// rule id and the NoHuman reason; the same chain without a gate is the plain deny.
    #[test]
    fn decide_under_refuse_gate_denies_a_tier_ask() {
        let tiers = [("bash".to_string(), ToolTier::RequireApproval)];
        let engine = PolicyChain::new().push(TierPolicy::new(tiers.into(), ToolTier::AutoAllow));
        let channel = ApprovalChannel::default();
        channel.install(Box::new(RefuseGate));
        let (decision, _) = channel.decide(
            &engine,
            "bash",
            r#"{"command":"ls"}"#.to_string(),
            None,
            &mut |_| {},
        );
        match decision {
            PolicyDecision::Deny { policy_id, reason } => {
                assert_eq!(policy_id, "tier.approval-required");
                assert!(reason.contains("no human is attached"), "{reason}");
            }
            other => panic!("expected deny, got {other:?}"),
        }
    }
}
