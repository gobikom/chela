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
//! audit trail can name them all), calls [`Gate::id`] inside the same
//! `catch_unwind` as [`Gate::decide`], maps an `Err` to `Deny("gate_error:<id>")`
//! and a panic to `Deny("gate_panic:<id>")` (a panicking `id` uses the fallback id
//! `gate#<index>` and still consults the remaining gates), and the most severe
//! decision wins (ties go to the first gate in order). With no gates the default
//! policy applies: `Irreversible` needs a human, `Dispatch`/`Accept` allow. With
//! gates present an `Irreversible` `Allow` additionally needs an explicit `Allow`
//! from a gate named in the allowlist passed to
//! [`Composed::with_irreversible_approvers`].
//!
//! Reasons may later carry agent-influenced text, so every reason — and every
//! [`Verdict::by`] (gate id, approver id or `"default"`) — is sanitized to one
//! printable line (control characters, bidi controls, line/paragraph separators,
//! BOM and invisible format characters — soft hyphen, zero-width space/joiners,
//! word joiners, interlinear annotation and tag characters — become spaces) and
//! capped at [`REASON_MAX_BYTES`] bytes on a character boundary. (The approver
//! allowlist is matched against the raw gate id.)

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
    /// Stable token used in audit rows and in error/panic verdicts. Must be unique and
    /// printable; [`Composed::new`] keeps the first gate of a duplicate id and renames
    /// later ones to `<id>#<index>`.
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

/// A gate whose id is overridden to disambiguate a duplicate in [`Composed::new`].
struct RenamedGate {
    inner: Box<dyn Gate>,
    id: String,
}

impl Gate for RenamedGate {
    fn id(&self) -> &str {
        &self.id
    }

    fn decide(&self, ctx: &GateCtx<'_>) -> Result<GateDecision, GateError> {
        self.inner.decide(ctx)
    }
}

/// A composed gate set evaluated most-restrictive-first.
pub struct Composed {
    gates: Vec<Box<dyn Gate>>,
    irreversible_approvers: HashSet<String>,
}

impl Composed {
    /// A set of gates. No gate is an irreversible approver until named through
    /// [`Self::with_irreversible_approvers`].
    ///
    /// Gate ids must be unique and printable. When two gates share an id the first keeps
    /// it and each later duplicate is renamed to `<id>#<index>` (`index` is its position
    /// in `gates`), so `by` and approver matching stay unambiguous.
    #[must_use]
    pub fn new(gates: Vec<Box<dyn Gate>>) -> Self {
        let mut seen: HashSet<String> = HashSet::new();
        let mut unique: Vec<Box<dyn Gate>> = Vec::with_capacity(gates.len());
        for (index, gate) in gates.into_iter().enumerate() {
            let id = match catch_unwind(AssertUnwindSafe(|| gate.id().to_string())) {
                Ok(id) => id,
                // A panicking `id()` is reported as `gate#<index>` at decide time; leave
                // the gate unwrapped so that same fallback applies.
                Err(_) => {
                    unique.push(gate);
                    continue;
                }
            };
            if seen.insert(id.clone()) {
                unique.push(gate);
            } else {
                let renamed = format!("{id}#{index}");
                seen.insert(renamed.clone());
                unique.push(Box::new(RenamedGate {
                    inner: gate,
                    id: renamed,
                }));
            }
        }
        Self {
            gates: unique,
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
        let mut outcomes: Vec<(String, GateDecision)> = Vec::with_capacity(self.gates.len());
        for (index, gate) in self.gates.iter().enumerate() {
            let fallback = format!("gate#{index}");
            // `id()` runs inside the same `catch_unwind` as `decide`; the id is kept
            // when `decide` panics so the verdict still names the gate.
            let mut id: Option<String> = None;
            let decided = catch_unwind(AssertUnwindSafe(|| {
                id = Some(gate.id().to_string());
                gate.decide(ctx)
            }));
            let (id, decision) = match decided {
                Ok(Ok(decision)) => (
                    id.unwrap_or_else(|| fallback.clone()),
                    sanitize_decision(decision),
                ),
                Ok(Err(_)) => {
                    let id = id.unwrap_or_else(|| fallback.clone());
                    let decision = GateDecision::Deny(sanitize_reason(&format!("gate_error:{id}")));
                    (id, decision)
                }
                Err(_) => {
                    let id = id.unwrap_or_else(|| fallback.clone());
                    let decision = GateDecision::Deny(sanitize_reason(&format!("gate_panic:{id}")));
                    (id, decision)
                }
            };
            outcomes.push((id, decision));
        }
        // Most severe wins; ties go to the first gate in order.
        let mut best: Option<usize> = None;
        for (index, (_, decision)) in outcomes.iter().enumerate() {
            let replace = match best {
                Some(current) => decision.severity() > outcomes[current].1.severity(),
                None => true,
            };
            if replace {
                best = Some(index);
            }
        }
        let Some(best) = best else {
            return default_verdict(ctx.point);
        };
        let (by, decision) = &outcomes[best];
        if ctx.point == GatePoint::Irreversible && decision.is_allow() {
            let approver = outcomes
                .iter()
                .find(|(id, outcome)| {
                    outcome.is_allow() && self.irreversible_approvers.contains(id)
                })
                .map(|(id, _)| id);
            return match approver {
                Some(id) => Verdict {
                    decision: GateDecision::Allow,
                    by: sanitize_reason(id),
                },
                None => default_verdict(GatePoint::Irreversible),
            };
        }
        Verdict {
            decision: decision.clone(),
            by: sanitize_reason(by),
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
        by: sanitize_reason("default"),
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

/// One printable line of at most [`REASON_MAX_BYTES`] bytes: control characters,
/// bidi controls, line/paragraph separators, BOM and invisible format characters become
/// spaces, and the cap never splits a UTF-8 character. Public so the human approval CLI
/// sanitizes its actor and reason with the same rule.
pub fn sanitize_reason(reason: &str) -> String {
    let mut out = String::new();
    for ch in reason.chars() {
        let ch = if ch.is_control() || is_invisible_format(ch) {
            ' '
        } else {
            ch
        };
        if out.len() + ch.len_utf8() > REASON_MAX_BYTES {
            break;
        }
        out.push(ch);
    }
    out
}

/// Whether `ch` is invisible formatting: a bidirectional control, a line/paragraph
/// separator, a BOM, a soft hyphen, a zero-width space/joiner, a word joiner, an
/// interlinear annotation character or a tag character.
fn is_invisible_format(ch: char) -> bool {
    matches!(
        ch,
        '\u{2028}'
            | '\u{2029}'
            | '\u{200E}'
            | '\u{200F}'
            | '\u{202A}'..='\u{202E}'
            | '\u{2066}'..='\u{2069}'
            | '\u{061C}'
            | '\u{FEFF}'
            | '\u{00AD}'
            | '\u{200B}'..='\u{200D}'
            | '\u{2060}'..='\u{2064}'
            | '\u{FFF9}'..='\u{FFFB}'
            | '\u{E0000}'..='\u{E007F}'
    )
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

    /// A gate whose `id()` panics; `decide` counts a call and allows.
    struct PanicIdGate {
        calls: Arc<AtomicUsize>,
    }

    impl Gate for PanicIdGate {
        fn id(&self) -> &str {
            panic!("stub id panic")
        }

        fn decide(&self, _ctx: &GateCtx<'_>) -> Result<GateDecision, GateError> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            Ok(GateDecision::Allow)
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

        // 3-byte and 4-byte characters straddling byte 200: a character that does
        // not fit whole is dropped rather than split.
        let composed = Composed::new(gates(vec![StubGate::new(
            "utf8-3",
            Answer::Deny(Box::leak(format!("{}€", "a".repeat(199)).into_boxed_str())),
        )]));
        let verdict = composed.decide(&ctx(GatePoint::Dispatch));
        let GateDecision::Deny(reason) = verdict.decision else {
            panic!("expected Deny");
        };
        assert_eq!(reason, "a".repeat(199));
        assert_eq!(reason.len(), 199);

        let composed = Composed::new(gates(vec![StubGate::new(
            "utf8-3-fits",
            Answer::Deny(Box::leak(format!("{}€", "a".repeat(197)).into_boxed_str())),
        )]));
        let verdict = composed.decide(&ctx(GatePoint::Dispatch));
        let GateDecision::Deny(reason) = verdict.decision else {
            panic!("expected Deny");
        };
        assert_eq!(reason.len(), 200);
        assert!(reason.ends_with('€'));

        let composed = Composed::new(gates(vec![StubGate::new(
            "utf8-4",
            Answer::Deny(Box::leak(format!("{}😀", "a".repeat(197)).into_boxed_str())),
        )]));
        let verdict = composed.decide(&ctx(GatePoint::Dispatch));
        let GateDecision::Deny(reason) = verdict.decision else {
            panic!("expected Deny");
        };
        assert_eq!(reason, "a".repeat(197));
        assert_eq!(reason.len(), 197);
    }

    // T13
    #[test]
    fn t13_id_panic_is_deny_with_fallback_id_and_other_gates_consulted() {
        let calls = Arc::new(AtomicUsize::new(0));
        let composed = Composed::new(vec![
            Box::new(PanicIdGate {
                calls: Arc::new(AtomicUsize::new(0)),
            }) as Box<dyn Gate>,
            Box::new(StubGate::counted(
                "allow-after",
                Answer::Allow,
                Arc::clone(&calls),
            )) as Box<dyn Gate>,
        ]);
        let verdict = composed.decide(&ctx(GatePoint::Dispatch));
        assert_eq!(
            verdict.decision,
            GateDecision::Deny("gate_panic:gate#0".to_string())
        );
        assert_eq!(verdict.by, "gate#0");
        assert_eq!(calls.load(Ordering::SeqCst), 1);

        // The fallback id carries the gate's index.
        let composed = Composed::new(vec![
            Box::new(StubGate::new("allow-first", Answer::Allow)) as Box<dyn Gate>,
            Box::new(PanicIdGate {
                calls: Arc::new(AtomicUsize::new(0)),
            }) as Box<dyn Gate>,
        ]);
        let verdict = composed.decide(&ctx(GatePoint::Accept));
        assert_eq!(
            verdict.decision,
            GateDecision::Deny("gate_panic:gate#1".to_string())
        );
        assert_eq!(verdict.by, "gate#1");
    }

    // T14
    #[test]
    fn t14_reason_replaces_bidi_line_separators_and_bom() {
        let dirty = format!(
            "a{}b{}c{}d{}e{}f{}g{}h{}i{}j{}k",
            '\u{2028}',
            '\u{2029}',
            '\u{200E}',
            '\u{200F}',
            '\u{202A}',
            '\u{202E}',
            '\u{2066}',
            '\u{2069}',
            '\u{061C}',
            '\u{FEFF}',
        );
        let composed = Composed::new(gates(vec![StubGate::new(
            "bidi",
            Answer::Deny(Box::leak(dirty.into_boxed_str())),
        )]));
        let verdict = composed.decide(&ctx(GatePoint::Dispatch));
        assert_eq!(
            verdict.decision,
            GateDecision::Deny("a b c d e f g h i j k".to_string())
        );
    }

    // T15
    #[test]
    fn t15_verdict_by_is_sanitized_and_capped() {
        let composed = Composed::new(gates(vec![StubGate::new("bad\nid", Answer::Deny("no"))]));
        let verdict = composed.decide(&ctx(GatePoint::Dispatch));
        assert_eq!(verdict.by, "bad id");

        let composed = Composed::new(gates(vec![StubGate::new(
            Box::leak("x".repeat(250).into_boxed_str()),
            Answer::Deny("no"),
        )]));
        let verdict = composed.decide(&ctx(GatePoint::Dispatch));
        assert_eq!(verdict.by.len(), 200);
        assert!(verdict.by.chars().all(|c| c == 'x'));

        // The approver id reported in `by` is sanitized too.
        let composed = Composed::new(gates(vec![StubGate::new("approver\nid", Answer::Allow)]))
            .with_irreversible_approvers(&["approver\nid"]);
        let verdict = composed.decide(&ctx(GatePoint::Irreversible));
        assert_eq!(verdict.decision, GateDecision::Allow);
        assert_eq!(verdict.by, "approver id");
    }

    // P5-b T11 / b9: soft hyphen, zero-width characters, word joiners, interlinear
    // annotation and tag characters are replaced with spaces.
    #[test]
    fn t16_sanitize_cf_and_tags() {
        let dirty = format!(
            "a{}b{}c{}d{}e{}f{}g{}h{}i{}j{}k{}l{}m{}n",
            '\u{00AD}',
            '\u{200B}',
            '\u{200C}',
            '\u{200D}',
            '\u{2060}',
            '\u{2061}',
            '\u{2064}',
            '\u{FFF9}',
            '\u{FFFA}',
            '\u{FFFB}',
            '\u{E0000}',
            '\u{E0001}',
            '\u{E007F}',
        );
        let composed = Composed::new(gates(vec![StubGate::new(
            "cf",
            Answer::Deny(Box::leak(dirty.into_boxed_str())),
        )]));
        let verdict = composed.decide(&ctx(GatePoint::Dispatch));
        assert_eq!(
            verdict.decision,
            GateDecision::Deny("a b c d e f g h i j k l m n".to_string())
        );
    }

    // P5-b T12 / b10: duplicate ids keep the first gate's id and rename later gates to
    // `<id>#<index>`, so `by` and approver matching stay unambiguous.
    #[test]
    fn t17_duplicate_ids_renamed() {
        let composed = Composed::new(gates(vec![
            StubGate::new("dup", Answer::Allow),
            StubGate::new("dup", Answer::Deny("second")),
        ]));
        let verdict = composed.decide(&ctx(GatePoint::Dispatch));
        assert_eq!(verdict.decision, GateDecision::Deny("second".to_string()));
        assert_eq!(verdict.by, "dup#1");

        // A tie between duplicates reports the first, unrenamed id.
        let composed = Composed::new(gates(vec![
            StubGate::new("dup", Answer::Deny("one")),
            StubGate::new("dup", Answer::Deny("two")),
        ]));
        let verdict = composed.decide(&ctx(GatePoint::Dispatch));
        assert_eq!(verdict.decision, GateDecision::Deny("one".to_string()));
        assert_eq!(verdict.by, "dup");

        // The renamed id is what the irreversible approver allowlist matches.
        let composed = Composed::new(gates(vec![
            StubGate::new("approver", Answer::Allow),
            StubGate::new("approver", Answer::Allow),
        ]))
        .with_irreversible_approvers(&["approver#1"]);
        let verdict = composed.decide(&ctx(GatePoint::Irreversible));
        assert_eq!(verdict.decision, GateDecision::Allow);
        assert_eq!(verdict.by, "approver#1");

        // A panicking id() keeps the decide-time `gate#<index>` fallback.
        let composed = Composed::new(vec![Box::new(PanicIdGate {
            calls: Arc::new(AtomicUsize::new(0)),
        }) as Box<dyn Gate>]);
        let verdict = composed.decide(&ctx(GatePoint::Dispatch));
        assert_eq!(
            verdict.decision,
            GateDecision::Deny("gate_panic:gate#0".to_string())
        );
        assert_eq!(verdict.by, "gate#0");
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
