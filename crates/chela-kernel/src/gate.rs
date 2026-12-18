//! chela#43 P5-a: the [`Gate`] trait, most-restrictive composition ([`Composed`]) and
//! the fail-closed wrapper at the dispatch, accept-result and irreversible-action
//! points (PRD row 5, decisions 5 and 7 of `epic43-finish-plan.md`).
//!
//! Inert by design: nothing calls a gate yet. P5-b wires the Supervisor, P5-c the
//! irreversible tool path, P5-d the in-process `agent` spawn.
//!
//! **Contract for implementors:** [`Gate::decide`] is synchronous, pure and
//! non-blocking. It runs inline on the dispatch/accept path; a gate that blocks
//! forever is not defended here (P5-b may add a watchdog).
//!
//! **Fail-closed:** [`Composed::decide`] asks every gate (no short-circuit, so the
//! audit trail can name them all), maps an `Err` to `Deny("gate_error:<id>")` and a
//! panic to `Deny("gate_panic:<id>")`, and the most severe decision wins (ties go to
//! the first gate in order). With no gates the default policy applies: `Irreversible`
//! needs a human, `Dispatch`/`Accept` allow. With gates present an `Irreversible`
//! `Allow` additionally needs an explicit `Allow` from a gate named in the allowlist
//! passed to [`Composed::with_irreversible_approvers`].
//!
//! Reasons may later carry agent-influenced text, so every reason is sanitized to
//! one printable line (control characters become spaces) and capped at
//! [`REASON_MAX_BYTES`] bytes on a character boundary.

use std::collections::HashSet;
use std::panic::{catch_unwind, AssertUnwindSafe};

/// Cap on a [`GateDecision`] reason, in UTF-8 bytes. The cap never splits a
/// character, so a multi-byte character near the boundary is dropped whole.
pub const REASON_MAX_BYTES: usize = 200;

/// The point in a task's life at which a gate is consulted.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GatePoint {
    /// Before a dispatch is handed to a worker.
    Dispatch,
    /// Before a worker's result is accepted into the ledger.
    Accept,
    /// Before an irreversible action (for example a push) runs.
    Irreversible,
}

/// What a gate is deciding on.
#[derive(Clone, Copy, Debug)]
pub struct GateCtx<'a> {
    pub point: GatePoint,
    pub task_id: Option<i64>,
    /// `DispatchId` as a string; `None` for launches that did not come from the ledger.
    pub dispatch_id: Option<&'a str>,
    /// Short stable token, e.g. `"dispatch"`, `"accept"`, `"git_push"`.
    pub action: &'a str,
    /// Parent gate chain ids, outermost first (P5-c fills it).
    pub chain: &'a [&'a str],
}

/// A gate's answer. Severity order: `Allow` < `NeedHuman` < `Deny`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum GateDecision {
    Allow,
    NeedHuman(String),
    Deny(String),
}

impl GateDecision {
    /// Rank used to pick the most restrictive decision.
    #[must_use]
    pub fn severity(&self) -> u8 {
        match self {
            Self::Allow => 0,
            Self::NeedHuman(_) => 1,
            Self::Deny(_) => 2,
        }
    }

    #[must_use]
    pub fn is_allow(&self) -> bool {
        matches!(self, Self::Allow)
    }
}

/// A gate failed to decide. [`Composed::decide`] turns this into a `Deny` naming the
/// gate; the payload is not surfaced in the verdict.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GateError(pub String);

/// A policy gate. Implementations must be `Send + Sync`, pure and non-blocking.
pub trait Gate: Send + Sync {
    /// Stable token used in audit rows and in error/panic verdicts.
    fn id(&self) -> &str;

    /// The decision for `ctx`. Returning `Err` or panicking is fail-closed (a `Deny`).
    fn decide(&self, ctx: &GateCtx<'_>) -> Result<GateDecision, GateError>;
}

/// The outcome of a composed decision: the winning decision and the gate id that
/// produced it, or `"default"` when the default policy decided.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Verdict {
    pub decision: GateDecision,
    pub by: String,
}

/// A composed gate set evaluated most-restrictive-first.
pub struct Composed {
    gates: Vec<Box<dyn Gate>>,
    irreversible_approvers: HashSet<String>,
}

impl Composed {
    /// A set of gates. No gate is an irreversible approver until named through
    /// [`Self::with_irreversible_approvers`].
    #[must_use]
    pub fn new(gates: Vec<Box<dyn Gate>>) -> Self {
        Self {
            gates,
            irreversible_approvers: HashSet::new(),
        }
    }

    /// The empty set: the default policy applies (see the module docs).
    #[must_use]
    pub fn default_policy() -> Self {
        Self::new(Vec::new())
    }

    /// Gates whose explicit `Allow` may approve an `Irreversible` point.
    #[must_use]
    pub fn with_irreversible_approvers(mut self, approvers: &[&str]) -> Self {
        self.irreversible_approvers = approvers.iter().map(|id| (*id).to_string()).collect();
        self
    }

    /// Ask every gate and return the most restrictive verdict (fail-closed).
    #[must_use]
    pub fn decide(&self, ctx: &GateCtx<'_>) -> Verdict {
        if self.gates.is_empty() {
            return default_verdict(ctx.point);
        }
        let mut outcomes: Vec<(&str, GateDecision)> = Vec::with_capacity(self.gates.len());
        for gate in &self.gates {
            let id = gate.id();
            let decision = match catch_unwind(AssertUnwindSafe(|| gate.decide(ctx))) {
                Ok(Ok(decision)) => sanitize_decision(decision),
                Ok(Err(_)) => GateDecision::Deny(sanitize_reason(&format!("gate_error:{id}"))),
                Err(_) => GateDecision::Deny(sanitize_reason(&format!("gate_panic:{id}"))),
            };
            outcomes.push((id, decision));
        }
        // Most severe wins; ties go to the first gate in order.
        let mut best: Option<(&str, &GateDecision)> = None;
        for (id, decision) in &outcomes {
            let replace = match best {
                Some((_, current)) => decision.severity() > current.severity(),
                None => true,
            };
            if replace {
                best = Some((id, decision));
            }
        }
        let Some((by, decision)) = best else {
            return default_verdict(ctx.point);
        };
        if ctx.point == GatePoint::Irreversible && decision.is_allow() {
            let approver = outcomes
                .iter()
                .find(|(id, outcome)| {
                    outcome.is_allow() && self.irreversible_approvers.contains(*id)
                })
                .map(|(id, _)| *id);
            return match approver {
                Some(id) => Verdict {
                    decision: GateDecision::Allow,
                    by: id.to_string(),
                },
                None => default_verdict(GatePoint::Irreversible),
            };
        }
        Verdict {
            decision: decision.clone(),
            by: by.to_string(),
        }
    }
}

/// The policy when no gate decided: irreversible needs a human, the rest allow.
fn default_verdict(point: GatePoint) -> Verdict {
    let decision = match point {
        GatePoint::Irreversible => {
            GateDecision::NeedHuman("irreversible_requires_human".to_string())
        }
        GatePoint::Dispatch | GatePoint::Accept => GateDecision::Allow,
    };
    Verdict {
        decision,
        by: "default".to_string(),
    }
}

/// Sanitize the reason carried by a `NeedHuman`/`Deny` answer.
fn sanitize_decision(decision: GateDecision) -> GateDecision {
    match decision {
        GateDecision::Allow => GateDecision::Allow,
        GateDecision::NeedHuman(reason) => GateDecision::NeedHuman(sanitize_reason(&reason)),
        GateDecision::Deny(reason) => GateDecision::Deny(sanitize_reason(&reason)),
    }
}

/// One printable line of at most [`REASON_MAX_BYTES`] bytes: control characters
/// become spaces, and the cap never splits a UTF-8 character.
fn sanitize_reason(reason: &str) -> String {
    let mut out = String::new();
    for ch in reason.chars() {
        let ch = if ch.is_control() { ' ' } else { ch };
        if out.len() + ch.len_utf8() > REASON_MAX_BYTES {
            break;
        }
        out.push(ch);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Arc;

    enum Answer {
        Allow,
        NeedHuman(&'static str),
        Deny(&'static str),
        Error(&'static str),
        Panic,
    }

    struct StubGate {
        id: &'static str,
        answer: Answer,
        calls: Option<Arc<AtomicUsize>>,
    }

    impl StubGate {
        fn new(id: &'static str, answer: Answer) -> Self {
            Self {
                id,
                answer,
                calls: None,
            }
        }

        fn counted(id: &'static str, answer: Answer, calls: Arc<AtomicUsize>) -> Self {
            Self {
                id,
                answer,
                calls: Some(calls),
            }
        }
    }

    impl Gate for StubGate {
        fn id(&self) -> &str {
            self.id
        }

        fn decide(&self, _ctx: &GateCtx<'_>) -> Result<GateDecision, GateError> {
            if let Some(calls) = &self.calls {
                calls.fetch_add(1, Ordering::SeqCst);
            }
            match self.answer {
                Answer::Allow => Ok(GateDecision::Allow),
                Answer::NeedHuman(reason) => Ok(GateDecision::NeedHuman(reason.to_string())),
                Answer::Deny(reason) => Ok(GateDecision::Deny(reason.to_string())),
                Answer::Error(message) => Err(GateError(message.to_string())),
                Answer::Panic => panic!("stub gate panic"),
            }
        }
    }

    fn ctx(point: GatePoint) -> GateCtx<'static> {
        GateCtx {
            point,
            task_id: None,
            dispatch_id: None,
            action: "dispatch",
            chain: &[],
        }
    }

    fn gates(list: Vec<StubGate>) -> Vec<Box<dyn Gate>> {
        list.into_iter()
            .map(|gate| Box::new(gate) as Box<dyn Gate>)
            .collect()
    }

    // T1
    #[test]
    fn t01_empty_set_irreversible_needs_human() {
        let verdict = Composed::default_policy().decide(&ctx(GatePoint::Irreversible));
        assert_eq!(
            verdict.decision,
            GateDecision::NeedHuman("irreversible_requires_human".to_string())
        );
        assert_eq!(verdict.by, "default");
        let still = Composed::new(Vec::new())
            .with_irreversible_approvers(&["approver"])
            .decide(&ctx(GatePoint::Irreversible));
        assert!(!still.decision.is_allow());
        assert_eq!(still.by, "default");
    }

    // T2
    #[test]
    fn t02_empty_set_dispatch_and_accept_allow() {
        let composed = Composed::default_policy();
        for point in [GatePoint::Dispatch, GatePoint::Accept] {
            let verdict = composed.decide(&ctx(point));
            assert_eq!(verdict.decision, GateDecision::Allow);
            assert_eq!(verdict.by, "default");
        }
    }

    // T3
    #[test]
    fn t03_one_deny_wins() {
        let composed = Composed::new(gates(vec![
            StubGate::new("allow-a", Answer::Allow),
            StubGate::new("deny-b", Answer::Deny("no")),
            StubGate::new("allow-c", Answer::Allow),
        ]));
        let verdict = composed.decide(&ctx(GatePoint::Dispatch));
        assert_eq!(verdict.decision, GateDecision::Deny("no".to_string()));
        assert_eq!(verdict.by, "deny-b");
    }

    // T4
    #[test]
    fn t04_deny_beats_need_human() {
        for order in [
            vec![
                StubGate::new("human-a", Answer::NeedHuman("ask")),
                StubGate::new("deny-b", Answer::Deny("no")),
            ],
            vec![
                StubGate::new("deny-b", Answer::Deny("no")),
                StubGate::new("human-a", Answer::NeedHuman("ask")),
            ],
        ] {
            let verdict = Composed::new(gates(order)).decide(&ctx(GatePoint::Dispatch));
            assert_eq!(verdict.decision, GateDecision::Deny("no".to_string()));
            assert_eq!(verdict.by, "deny-b");
        }
    }

    // T5
    #[test]
    fn t05_need_human_beats_allow() {
        for order in [
            vec![
                StubGate::new("allow-a", Answer::Allow),
                StubGate::new("human-b", Answer::NeedHuman("ask")),
            ],
            vec![
                StubGate::new("human-b", Answer::NeedHuman("ask")),
                StubGate::new("allow-a", Answer::Allow),
            ],
        ] {
            let verdict = Composed::new(gates(order)).decide(&ctx(GatePoint::Accept));
            assert_eq!(verdict.decision, GateDecision::NeedHuman("ask".to_string()));
            assert_eq!(verdict.by, "human-b");
        }
    }

    // T6
    #[test]
    fn t06_error_is_deny_with_gate_id() {
        let composed = Composed::new(gates(vec![
            StubGate::new("allow-a", Answer::Allow),
            StubGate::new("err-b", Answer::Error("boom")),
        ]));
        let verdict = composed.decide(&ctx(GatePoint::Dispatch));
        assert_eq!(
            verdict.decision,
            GateDecision::Deny("gate_error:err-b".to_string())
        );
        assert_eq!(verdict.by, "err-b");
    }

    // T7
    #[test]
    fn t07_panic_is_deny_and_does_not_unwind() {
        let composed = Composed::new(gates(vec![
            StubGate::new("allow-a", Answer::Allow),
            StubGate::new("panic-b", Answer::Panic),
        ]));
        let verdict = composed.decide(&ctx(GatePoint::Dispatch));
        assert_eq!(
            verdict.decision,
            GateDecision::Deny("gate_panic:panic-b".to_string())
        );
        assert_eq!(verdict.by, "panic-b");
    }

    // T8
    #[test]
    fn t08_irreversible_non_approver_allow_needs_human() {
        let composed = Composed::new(gates(vec![
            StubGate::new("allow-a", Answer::Allow),
            StubGate::new("allow-b", Answer::Allow),
        ]))
        .with_irreversible_approvers(&["other"]);
        let verdict = composed.decide(&ctx(GatePoint::Irreversible));
        assert_eq!(
            verdict.decision,
            GateDecision::NeedHuman("irreversible_requires_human".to_string())
        );
        assert_eq!(verdict.by, "default");
        let no_allowlist = Composed::new(gates(vec![StubGate::new("allow-a", Answer::Allow)]));
        let verdict = no_allowlist.decide(&ctx(GatePoint::Irreversible));
        assert_eq!(
            verdict.decision,
            GateDecision::NeedHuman("irreversible_requires_human".to_string())
        );
        assert_eq!(verdict.by, "default");
    }

    // T9
    #[test]
    fn t09_irreversible_approver_allow_allows() {
        let composed = Composed::new(gates(vec![
            StubGate::new("allow-a", Answer::Allow),
            StubGate::new("approver", Answer::Allow),
        ]))
        .with_irreversible_approvers(&["approver"]);
        let verdict = composed.decide(&ctx(GatePoint::Irreversible));
        assert_eq!(verdict.decision, GateDecision::Allow);
        assert_eq!(verdict.by, "approver");

        let with_human = Composed::new(gates(vec![
            StubGate::new("approver", Answer::Allow),
            StubGate::new("human", Answer::NeedHuman("ask")),
        ]))
        .with_irreversible_approvers(&["approver"]);
        let verdict = with_human.decide(&ctx(GatePoint::Irreversible));
        assert_eq!(verdict.decision, GateDecision::NeedHuman("ask".to_string()));
        assert_eq!(verdict.by, "human");

        let with_deny = Composed::new(gates(vec![
            StubGate::new("approver", Answer::Allow),
            StubGate::new("deny", Answer::Deny("no")),
        ]))
        .with_irreversible_approvers(&["approver"]);
        let verdict = with_deny.decide(&ctx(GatePoint::Irreversible));
        assert_eq!(verdict.decision, GateDecision::Deny("no".to_string()));
        assert_eq!(verdict.by, "deny");
    }

    // T10
    #[test]
    fn t10_tie_reports_first_gate() {
        let composed = Composed::new(gates(vec![
            StubGate::new("first", Answer::Deny("one")),
            StubGate::new("second", Answer::Deny("two")),
        ]));
        let verdict = composed.decide(&ctx(GatePoint::Dispatch));
        assert_eq!(verdict.decision, GateDecision::Deny("one".to_string()));
        assert_eq!(verdict.by, "first");

        let composed = Composed::new(gates(vec![
            StubGate::new("first", Answer::NeedHuman("one")),
            StubGate::new("second", Answer::NeedHuman("two")),
        ]));
        let verdict = composed.decide(&ctx(GatePoint::Accept));
        assert_eq!(verdict.decision, GateDecision::NeedHuman("one".to_string()));
        assert_eq!(verdict.by, "first");

        let composed = Composed::new(gates(vec![
            StubGate::new("first", Answer::Allow),
            StubGate::new("second", Answer::Allow),
        ]));
        let verdict = composed.decide(&ctx(GatePoint::Dispatch));
        assert_eq!(verdict.decision, GateDecision::Allow);
        assert_eq!(verdict.by, "first");
    }

    // T11
    #[test]
    fn t11_reason_sanitized_and_capped() {
        let composed = Composed::new(gates(vec![StubGate::new(
            "dirty",
            Answer::Deny("a\nb\tc\u{1b}d\u{7f}e"),
        )]));
        let verdict = composed.decide(&ctx(GatePoint::Dispatch));
        assert_eq!(
            verdict.decision,
            GateDecision::Deny("a b c d e".to_string())
        );
        let GateDecision::Deny(reason) = verdict.decision else {
            panic!("expected Deny");
        };
        assert!(!reason.chars().any(char::is_control));

        let long = "x".repeat(300);
        let composed = Composed::new(gates(vec![StubGate::new(
            "long",
            Answer::NeedHuman(Box::leak(long.into_boxed_str())),
        )]));
        let verdict = composed.decide(&ctx(GatePoint::Accept));
        let GateDecision::NeedHuman(reason) = verdict.decision else {
            panic!("expected NeedHuman");
        };
        assert_eq!(reason.len(), 200);
        assert!(reason.chars().all(|c| c == 'x'));

        // Multi-byte characters are capped without splitting one.
        let composed = Composed::new(gates(vec![StubGate::new(
            "utf8",
            Answer::Deny(Box::leak("é".repeat(150).into_boxed_str())),
        )]));
        let verdict = composed.decide(&ctx(GatePoint::Dispatch));
        let GateDecision::Deny(reason) = verdict.decision else {
            panic!("expected Deny");
        };
        assert_eq!(reason.len(), 200);
        assert_eq!(reason.chars().count(), 100);
    }

    // T12
    #[test]
    fn t12_all_gates_consulted() {
        let first = Arc::new(AtomicUsize::new(0));
        let second = Arc::new(AtomicUsize::new(0));
        let third = Arc::new(AtomicUsize::new(0));
        let composed = Composed::new(gates(vec![
            StubGate::counted("first", Answer::Deny("no"), Arc::clone(&first)),
            StubGate::counted("second", Answer::Allow, Arc::clone(&second)),
            StubGate::counted("third", Answer::NeedHuman("ask"), Arc::clone(&third)),
        ]));
        let verdict = composed.decide(&ctx(GatePoint::Dispatch));
        assert_eq!(verdict.decision, GateDecision::Deny("no".to_string()));
        assert_eq!(verdict.by, "first");
        assert_eq!(first.load(Ordering::SeqCst), 1);
        assert_eq!(second.load(Ordering::SeqCst), 1);
        assert_eq!(third.load(Ordering::SeqCst), 1);
    }
}
