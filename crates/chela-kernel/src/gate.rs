//! chela#43 P5-a: the [`Gate`] trait, most-restrictive composition ([`Composed`]) and
//! the fail-closed wrapper at the dispatch, accept-result and irreversible-action
//! points (PRD row 5, decisions 5 and 7 of `epic43-finish-plan.md`).
//!
//! Callers: the Supervisor consults the gates at Dispatch, Accept and when a worker
//! reports an irreversible denial. A gate Allow on such a report is recorded but
//! still blocks; only a human CLI approval can authorize a future grant (P5-c2b-2b).
//! The in-process `agent` spawn is not wired (P5-d pending).
//!
//! **Contract for implementors:** [`Gate::decide`] is synchronous, pure and
//! non-blocking. It runs inline on the dispatch/accept path; a gate that blocks
//! forever is not defended here (P5-b may add a watchdog).
//!
//! **Fail-closed:** [`Composed::decide`] asks every gate (no short-circuit, so the
//! audit trail can name them all), calls [`Gate::id`] inside the same
//! `catch_unwind` as [`Gate::decide`], maps an `Err` to `Deny("gate_error:<id>")`
//! and a panic to `Deny("gate_panic:<id>")` (a panicking `id` reports the gate's
//! construction-time audit id, which is `gate#<index>` when `id` already panicked in
//! [`Composed::new`], and still consults the remaining gates), and the most severe
//! decision wins (ties go to the first gate in order). With no gates the default
//! policy applies: `Irreversible` needs a human, `Dispatch`/`Accept` allow. With
//! gates present an `Irreversible` `Allow` additionally needs an explicit `Allow`
//! from a gate named in the allowlist passed to
//! [`Composed::with_irreversible_approvers`]. That only changes the recorded verdict;
//! a grant requires a human CLI approval.
//!
//! Reasons may later carry agent-influenced text, so every reason — and every
//! [`Verdict::by`] (gate id, approver id or `"default"`) — is sanitized to one
//! printable line (control characters, bidi controls, line/paragraph separators,
//! BOM, every Unicode `Cf` format character, the remaining
//! `Default_Ignorable_Code_Point` characters and the listed invisible fillers become
//! spaces; variation selectors are removed) and capped at [`REASON_MAX_BYTES`] bytes
//! on a character boundary. The approver allowlist matches gate ids before display
//! sanitization, not their audit spelling.

use std::collections::HashSet;
use std::panic::{catch_unwind, AssertUnwindSafe};

/// Cap on a [`GateDecision`] reason, in UTF-8 bytes. The cap never splits a
/// character, so a multi-byte character near the boundary is dropped whole.
pub const REASON_MAX_BYTES: usize = 200;

/// The action tokens a worker may report for an irreversible request. The supervisor accepts only
/// these, and operator gate rules (`gate_rules`) may name only these.
pub const IRREVERSIBLE_ACTIONS: [&str; 9] = [
    "git_push",
    "gh_pr_merge",
    "gh_release",
    "gh_repo_delete",
    "gh_api_write",
    "git_unproven",
    "gh_unproven",
    "agent_spawn",
    "agent_spawn_unproven",
];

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
    /// Parent gate IDs, outermost first; empty at the root supervisor.
    /// Nested supervised trees are not supported.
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
    /// printable; [`Composed::new`] disambiguates ids after sanitization. An id that
    /// differs at decide time from the construction-time one is fail-closed: the gate is
    /// not asked and its decision is `Deny("gate_id_changed:<id>")`.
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

/// A gate with separate display and authorization ids. The latter is overridden only
/// when the raw id would have been renamed without display sanitization.
struct ResolvedGate {
    inner: Box<dyn Gate>,
    audit_id: String,
    /// The construction-time `id()`; `None` when it panicked. A different decide-time id is
    /// fail-closed (#296).
    raw_id: Option<String>,
    approver_id_override: Option<String>,
}

/// Resolve ids in order, reserving all real ids and the fallback names of missing ids.
fn unique_ids(ids: &[Option<String>], cap: usize) -> Vec<String> {
    let real_ids: HashSet<&str> = ids.iter().filter_map(Option::as_deref).collect();
    let fallbacks: HashSet<String> = ids
        .iter()
        .enumerate()
        .filter(|(_, id)| id.is_none())
        .map(|(index, _)| format!("gate#{index}"))
        .collect();
    let mut used = HashSet::new();
    ids.iter()
        .enumerate()
        .map(|(index, id)| {
            let Some(id) = id else {
                return format!("gate#{index}");
            };
            if !fallbacks.contains(id) && used.insert(id.clone()) {
                return id.clone();
            }
            let mut n = 0usize;
            loop {
                let suffix = if n == 0 {
                    format!("#{index}")
                } else {
                    format!("#{index}.{n}")
                };
                let end = id.floor_char_boundary(cap - suffix.len());
                let renamed = format!("{}{suffix}", &id[..end]);
                if !real_ids.contains(renamed.as_str())
                    && !fallbacks.contains(&renamed)
                    && used.insert(renamed.clone())
                {
                    return renamed;
                }
                n += 1;
            }
        })
        .collect()
}

/// A composed gate set evaluated most-restrictive-first.
pub struct Composed {
    gates: Vec<ResolvedGate>,
    irreversible_approvers: HashSet<String>,
}

impl Composed {
    /// A set of gates. No gate is an irreversible approver until named through
    /// [`Self::with_irreversible_approvers`].
    ///
    /// Audit ids are unique after sanitization and capping. A blank id or panicking
    /// `id()` reserves `gate#<index>`. The first non-reserved id keeps its spelling;
    /// later duplicates take `<id>#<index>`, then `<id>#<index>.<n>` if needed, with
    /// the base truncated to leave room for the suffix. Approver matching retains
    /// the separate raw-id namespace (including its duplicate renames).
    #[must_use]
    pub fn new(gates: Vec<Box<dyn Gate>>) -> Self {
        let raw: Vec<_> = gates
            .iter()
            .map(|gate| catch_unwind(AssertUnwindSafe(|| gate.id().to_string())).ok())
            .collect();
        let audit: Vec<_> = raw
            .iter()
            .map(|id| {
                let id = sanitize_reason(id.as_deref()?);
                (!id.trim().is_empty()).then_some(id)
            })
            .collect();
        let approvers = unique_ids(&raw, usize::MAX);
        let gates = gates
            .into_iter()
            .zip(unique_ids(&audit, REASON_MAX_BYTES))
            .zip(raw.into_iter().zip(approvers))
            .map(|((inner, audit_id), (raw, approver_id))| ResolvedGate {
                inner,
                audit_id,
                approver_id_override: raw
                    .clone()
                    .filter(|id| *id != approver_id)
                    .map(|_| approver_id),
                raw_id: raw,
            })
            .collect();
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

    /// Gates whose explicit `Allow` can change the recorded irreversible verdict.
    /// This does not authorize a grant; that requires human CLI approval.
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
        let mut outcomes = Vec::with_capacity(self.gates.len());
        for gate in &self.gates {
            // Keep the authorization id lookup and gate decision in the same panic boundary.
            let mut approver_id = None;
            let mut drift = false;
            let decided = catch_unwind(AssertUnwindSafe(|| {
                let current = gate.inner.id();
                if gate.raw_id.as_deref() != Some(current) {
                    drift = true;
                    return Ok(GateDecision::Allow); // ignored below
                }
                approver_id = Some(gate.approver_id_override.as_deref().unwrap_or(current));
                gate.inner.decide(ctx)
            }));
            // The construction-time audit id: a decide-time `id()` panic must not borrow
            // `gate#<index>`, which another gate may legally own (#224).
            let by = gate.audit_id.clone();
            let decision = match decided {
                _ if drift => GateDecision::Deny(sanitize_reason(&format!("gate_id_changed:{by}"))),
                Ok(Ok(decision)) => sanitize_decision(decision),
                Ok(Err(_)) => GateDecision::Deny(sanitize_reason(&format!("gate_error:{by}"))),
                Err(_) => GateDecision::Deny(sanitize_reason(&format!("gate_panic:{by}"))),
            };
            outcomes.push((by, decision, approver_id));
        }
        // Most severe wins; ties go to the first gate in order.
        let mut best: Option<usize> = None;
        for (index, (_, decision, _)) in outcomes.iter().enumerate() {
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
        let (by, decision, _) = &outcomes[best];
        if ctx.point == GatePoint::Irreversible && decision.is_allow() {
            let approver = outcomes.iter().find(|(_, outcome, id)| {
                outcome.is_allow() && id.is_some_and(|id| self.irreversible_approvers.contains(id))
            });
            return match approver {
                Some((by, _, _)) => Verdict {
                    decision: GateDecision::Allow,
                    by: by.clone(),
                },
                None => default_verdict(GatePoint::Irreversible),
            };
        }
        Verdict {
            decision: decision.clone(),
            by: by.clone(),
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

/// One printable line of at most [`REASON_MAX_BYTES`] bytes: control characters, bidi
/// controls, line/paragraph separators, BOM and invisible format characters become
/// spaces, variation selectors are removed (so emoji sequences such as `❤️` keep their
/// base without gaining a space), and the cap never splits a UTF-8 character. Public so
/// the human approval CLI sanitizes its actor and reason with the same rule.
pub fn sanitize_reason(reason: &str) -> String {
    sanitize_text(reason, REASON_MAX_BYTES).replace(['\n', '\t'], " ")
}

/// Untrusted multi-line text made safe to display or embed (#253): control characters (NUL, ESC,
/// C1) and invisible or bidi format characters become spaces, variation selectors are removed,
/// `\n` and `\t` are kept, and the cap never splits a UTF-8 character.
pub fn sanitize_text(text: &str, max_bytes: usize) -> String {
    let mut out = String::new();
    for ch in text.chars() {
        if is_variation_selector(ch) {
            continue;
        }
        let blank = ch.is_control() && !matches!(ch, '\n' | '\t');
        let ch = if blank || is_invisible_format(ch) {
            ' '
        } else {
            ch
        };
        if out.len() + ch.len_utf8() > max_bytes {
            break;
        }
        out.push(ch);
    }
    out
}

pub(crate) fn sanitize_irreversible_request(
    request: &mut chela_context::worker_result::IrreversibleRequest,
    redactor: &chela_context::redactor::SecretRedactor,
) {
    // R1-3: only printable ASCII is eligible, so printable Unicode lookalikes cannot
    // make an approvable command appear to contain different text. Still redact for display.
    let non_ascii = !request.command.bytes().all(|b| (0x20..=0x7e).contains(&b));
    let whitespace = request.command.trim() != request.command || request.command.contains("   ");
    let displayed = redactor.one_line_safe(&request.command);
    let changed = displayed != request.command;
    request.command = displayed;
    let capped = request.cap_command();
    if non_ascii {
        request.approvable = false;
        request.unapprovable_reason = Some("non_ascii".into());
    } else if whitespace && request.approvable {
        request.approvable = false;
        request.unapprovable_reason = Some("whitespace".into());
    } else if changed && !capped {
        request.approvable = false;
        request.unapprovable_reason = Some("command_redacted_or_normalized".into());
    }
    if request.approvable {
        let reason = match (request.tool.as_str(), request.action.as_str()) {
            ("monitor_start", _) => "unsupported_tool",
            (_, "git_unproven" | "gh_unproven" | "agent_spawn_unproven") => "unproven_action",
            (_, "gh_pr_merge") => "policy_denied",
            _ => return,
        };
        request.approvable = false;
        request.unapprovable_reason = Some(reason.into());
    }
}

/// Variation selectors are removed rather than spaced, preserving the base and other
/// combining marks without inserting a gap in Mongolian text or emoji sequences.
fn is_variation_selector(ch: char) -> bool {
    matches!(ch, '\u{180B}'..='\u{180D}' | '\u{180F}' | '\u{FE00}'..='\u{FE0F}' | '\u{E0100}'..='\u{E01EF}')
}

/// Whether `ch` is invisible formatting that becomes a space: every Unicode `Cf`
/// (format) character and the remaining `Default_Ignorable_Code_Point` characters
/// (bidi controls, line/paragraph separators, BOM, soft hyphen, zero-width
/// space/joiners, word joiners, Arabic/Syriac marks, Khmer inherent vowels, Egyptian
/// hieroglyph format controls, interlinear
/// annotation, shorthand and musical format controls, language tag and tag characters,
/// the listed invisible fillers and the unassigned default-ignorable reserves), plus
/// the Braille pattern blank U+2800. Variation selectors are handled separately
/// ([`is_variation_selector`]). An explicit table: no unicode-category dependency is
/// added.
///
/// Table data: Unicode 17.0 (UCD `General_Category=Cf` and DerivedCoreProperties
/// `Default_Ignorable_Code_Point`). A character a later Unicode version adds must
/// be added here.
fn is_invisible_format(ch: char) -> bool {
    matches!(
        ch,
        // Unicode general category Cf (Unicode 17.0).
        '\u{00AD}'
            | '\u{0600}'..='\u{0605}'
            | '\u{061C}'
            | '\u{06DD}'
            | '\u{070F}'
            | '\u{0890}'..='\u{0891}'
            | '\u{08E2}'
            | '\u{180E}'
            | '\u{200B}'..='\u{200F}'
            | '\u{202A}'..='\u{202E}'
            | '\u{2060}'..='\u{2064}'
            | '\u{2066}'..='\u{206F}'
            | '\u{FEFF}'
            | '\u{FFF9}'..='\u{FFFB}'
            | '\u{110BD}'
            | '\u{110CD}'
            | '\u{13430}'..='\u{1343F}'
            | '\u{1BCA0}'..='\u{1BCA3}'
            | '\u{1D173}'..='\u{1D17A}'
            // Tag block (U+E0001 language tag, U+E0020..=U+E007F tag characters; the
            // unassigned U+E0000 is kept for compatibility with the previous table).
            | '\u{E0000}'..='\u{E007F}'
            // Default_Ignorable_Code_Point characters outside Cf (Unicode 17.0).
            | '\u{034F}'
            | '\u{115F}'..='\u{1160}'
            | '\u{17B4}'..='\u{17B5}'
            | '\u{2065}'
            | '\u{3164}'
            | '\u{FFA0}'
            | '\u{FFF0}'..='\u{FFF8}'
            | '\u{E0080}'..='\u{E00FF}'
            | '\u{E01F0}'..='\u{E0FFF}'
            // Separators and the Braille pattern blank.
            | '\u{2028}'..='\u{2029}'
            | '\u{2800}'
    )
}

#[cfg(test)]
mod tests {
    #[test]
    fn sanitize_text_keeps_layout_and_blanks_hostile_chars() {
        let hostile = "a\u{1b}b\0c\u{202e}d\u{feff}e\u{85}f\r\n\tg\u{fe0f}";
        assert_eq!(sanitize_text(hostile, 100), "a b c d e f \n\tg");
        // The cap lands on a character boundary.
        assert_eq!(sanitize_text("ééé", 5), "éé");
        assert_eq!(sanitize_text("x\ny", 2), "x\n");
        assert_eq!(sanitize_reason("x\ny\tz"), "x y z");
    }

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

    /// A gate whose `id()` works once (at construction) and panics on every later call.
    struct LatePanicIdGate {
        calls: AtomicUsize,
    }

    impl Gate for LatePanicIdGate {
        fn id(&self) -> &str {
            if self.calls.fetch_add(1, Ordering::SeqCst) == 0 {
                "late"
            } else {
                panic!("stub late id panic")
            }
        }

        fn decide(&self, _ctx: &GateCtx<'_>) -> Result<GateDecision, GateError> {
            Ok(GateDecision::Allow)
        }
    }

    /// A gate whose `id()` panics on the first call and returns `"approver"` afterwards.
    struct PanicThenApproverGate {
        calls: AtomicUsize,
    }

    impl Gate for PanicThenApproverGate {
        fn id(&self) -> &str {
            if self.calls.fetch_add(1, Ordering::SeqCst) == 0 {
                panic!("stub construction id panic")
            }
            "approver"
        }

        fn decide(&self, _ctx: &GateCtx<'_>) -> Result<GateDecision, GateError> {
            Ok(GateDecision::Allow)
        }
    }

    /// A gate whose `id()` is `"plain"` at construction and `"approver"` afterwards.
    struct DriftIdGate {
        calls: AtomicUsize,
        decided: Arc<AtomicUsize>,
    }

    impl Gate for DriftIdGate {
        fn id(&self) -> &str {
            if self.calls.fetch_add(1, Ordering::SeqCst) == 0 {
                "plain"
            } else {
                "approver"
            }
        }

        fn decide(&self, _ctx: &GateCtx<'_>) -> Result<GateDecision, GateError> {
            self.decided.fetch_add(1, Ordering::SeqCst);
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

        // A panicking id() reports its construction-time audit id (`gate#0`).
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

    // ---- chela#182 follow-ups ----

    /// #182 T1: a duplicate id is renamed to a name unique across every gate's real id,
    /// earlier renames and the reserved `gate#<index>` fallback names, deterministically.
    #[test]
    fn f182_t1_dup_ids_unique_across_real_renames_and_fallbacks() {
        // `a`, `a`, `a#1`: the duplicate `a` at index 1 must not steal the real id `a#1`
        // of the gate at index 2; the rename loops to `a#1.1`.
        let composed = Composed::new(gates(vec![
            StubGate::new("a", Answer::Allow),
            StubGate::new("a", Answer::Allow),
            StubGate::new("a#1", Answer::Deny("third")),
        ]));
        let verdict = composed.decide(&ctx(GatePoint::Dispatch));
        assert_eq!(verdict.decision, GateDecision::Deny("third".to_string()));
        assert_eq!(verdict.by, "a#1", "the real id a#1 must be kept");
        // The duplicate renamed a#1.1 is reported when it wins.
        let composed = Composed::new(gates(vec![
            StubGate::new("a", Answer::Allow),
            StubGate::new("a", Answer::Deny("second")),
            StubGate::new("a#1", Answer::Allow),
        ]));
        assert_eq!(composed.decide(&ctx(GatePoint::Dispatch)).by, "a#1.1");

        // `{id}#{index}` already equals a real id (`a#2`): the rename loops again.
        let composed = Composed::new(gates(vec![
            StubGate::new("a#2", Answer::Allow),
            StubGate::new("a", Answer::Allow),
            StubGate::new("a", Answer::Deny("later")),
        ]));
        assert_eq!(composed.decide(&ctx(GatePoint::Dispatch)).by, "a#2.1");

        // Fallback-name collision: a panicking id at index 1 reports `gate#1`, so a real
        // gate whose id is `gate#1` must be renamed too.
        let composed = Composed::new(vec![
            Box::new(StubGate::new("gate#1", Answer::Deny("real"))) as Box<dyn Gate>,
            Box::new(PanicIdGate {
                calls: Arc::new(AtomicUsize::new(0)),
            }) as Box<dyn Gate>,
        ]);
        let verdict = composed.decide(&ctx(GatePoint::Dispatch));
        assert_eq!(verdict.decision, GateDecision::Deny("real".to_string()));
        assert_eq!(
            verdict.by, "gate#1#0",
            "real gate dodges the reserved fallback"
        );

        // Deterministic order: the same gates always yield the same ids.
        for _ in 0..3 {
            let composed = Composed::new(gates(vec![
                StubGate::new("a", Answer::Allow),
                StubGate::new("a", Answer::Deny("second")),
                StubGate::new("a#1", Answer::Allow),
            ]));
            assert_eq!(composed.decide(&ctx(GatePoint::Dispatch)).by, "a#1.1");
        }
    }

    /// #182 T2: `sanitize_reason` drops every Unicode `Cf` format character and the
    /// listed invisible fillers (variation selectors are removed — see f205_t1), while
    /// keeping normal text, Thai and emoji.
    #[test]
    fn f182_t2_sanitize_cf_fillers_and_variation_selectors() {
        let listed: &[(char, &str)] = &[
            ('\u{034F}', "combining grapheme joiner"),
            ('\u{115F}', "Hangul choseong filler"),
            ('\u{1160}', "Hangul jungseong filler"),
            ('\u{3164}', "Hangul filler"),
            ('\u{FFA0}', "halfwidth Hangul filler"),
            ('\u{180E}', "Mongolian vowel separator"),
            ('\u{206A}', "inhibit symmetric swapping"),
            ('\u{206B}', "activate symmetric swapping"),
            ('\u{206C}', "inhibit arabic form shaping"),
            ('\u{206D}', "activate arabic form shaping"),
            ('\u{206E}', "national digit shapes"),
            ('\u{206F}', "nominal digit shapes"),
            // Variation selectors are removed, not spaced: see f205_t1.
            // General-category Cf samples outside the old table.
            ('\u{0600}', "Arabic number sign"),
            ('\u{0605}', "Arabic number mark above"),
            ('\u{06DD}', "Arabic end of ayah"),
            ('\u{070F}', "Syriac abbreviation mark"),
            ('\u{0890}', "Arabic pound mark above"),
            ('\u{0891}', "Arabic piastre mark above"),
            ('\u{08E2}', "Arabic disputed end of ayah"),
            ('\u{110BD}', "Kaithi number sign"),
            ('\u{110CD}', "Kaithi number sign above"),
            ('\u{13430}', "Egyptian hieroglyph vertical joiner"),
            ('\u{1343F}', "Egyptian hieroglyph end segement"),
            ('\u{1BCA0}', "Shorthand format letter overlap"),
            ('\u{1BCA3}', "Shorthand format continuing overlap"),
            ('\u{1D173}', "musical symbol begin beam"),
            ('\u{1D17A}', "musical symbol end phrase"),
        ];
        for (ch, what) in listed {
            let input = format!("a{ch}b");
            let out = sanitize_reason(&input);
            assert_eq!(
                out, "a b",
                "U+{:04X} ({what}) must become a space, got {out:?}",
                *ch as u32
            );
        }
        // Kept: ordinary text, Thai (with combining marks) and emoji.
        for kept in [
            "plain ASCII text 123",
            "สวัสดีครับ ภาษาไทย",
            "emoji 😀👍🏽 ok",
            "a-b_c (x) = y",
        ] {
            assert_eq!(sanitize_reason(kept), kept, "{kept}");
        }
        // A run of every listed char plus the old table becomes spaces (plus cap).
        let mut all = String::new();
        for (ch, _) in listed {
            all.push(*ch);
        }
        let out = sanitize_reason(&format!("a{all}b"));
        assert!(
            out.chars().all(|c| c == 'a' || c == 'b' || c == ' '),
            "{:?}",
            out.chars().collect::<Vec<_>>()
        );
        assert!(!out
            .chars()
            .any(|c| c.is_control() || c.is_whitespace() && c != ' ' || is_invisible_format(c)));
    }

    // ---- chela#211 follow-ups ----

    #[test]
    fn f211_sanitized_ids_are_deduplicated() {
        let composed = Composed::new(gates(vec![
            StubGate::new("du\u{FE0F}p", Answer::Allow),
            StubGate::new("dup", Answer::Deny("second")),
            StubGate::new("du\u{FE0F}p#1", Answer::Allow),
        ]));
        assert_eq!(composed.decide(&ctx(GatePoint::Dispatch)).by, "dup#1.1");

        let prefix = "é".repeat(REASON_MAX_BYTES / 2);
        let first = Box::leak(format!("{prefix}a").into_boxed_str());
        let second = Box::leak(format!("{prefix}b").into_boxed_str());
        let composed = Composed::new(gates(vec![
            StubGate::new(first, Answer::Allow),
            StubGate::new(second, Answer::Deny("second")),
        ]));
        let by = composed.decide(&ctx(GatePoint::Dispatch)).by;
        assert_eq!(by, format!("{}#1", &prefix[..REASON_MAX_BYTES - 2]));
    }

    #[test]
    fn f211_blank_sanitized_ids_use_reserved_fallbacks() {
        for id in ["", "\u{FE0F}", "\t\u{200B}\u{00A0}"] {
            let composed = Composed::new(gates(vec![
                StubGate::new("gate#1", Answer::Allow),
                StubGate::new(id, Answer::Deny("blank")),
            ]));
            assert_eq!(composed.decide(&ctx(GatePoint::Dispatch)).by, "gate#1");
            let composed = Composed::new(gates(vec![
                StubGate::new("gate#1", Answer::Deny("real")),
                StubGate::new(id, Answer::Allow),
            ]));
            assert_eq!(composed.decide(&ctx(GatePoint::Dispatch)).by, "gate#1#0");
        }
    }

    #[test]
    fn f224_decide_time_id_panic_keeps_construction_audit_id() {
        let late = || {
            Box::new(LatePanicIdGate {
                calls: AtomicUsize::new(0),
            }) as Box<dyn Gate>
        };
        // Another gate legally owns the name `gate#1`; the panic Deny stays with "late".
        let mut list = gates(vec![StubGate::new("gate#1", Answer::Allow)]);
        list.push(late());
        let verdict = Composed::new(list).decide(&ctx(GatePoint::Dispatch));
        assert_eq!(
            verdict.decision,
            GateDecision::Deny("gate_panic:late".into())
        );
        assert_eq!(verdict.by, "late");

        // A gate whose id() panics at decide time is never an irreversible approver.
        let composed = Composed::new(vec![late()]).with_irreversible_approvers(&["late"]);
        let verdict = composed.decide(&ctx(GatePoint::Irreversible));
        assert_eq!(
            verdict.decision,
            GateDecision::Deny("gate_panic:late".into())
        );
        assert_eq!(verdict.by, "late");
    }

    #[test]
    fn f296_decide_time_id_drift_is_not_an_approver() {
        let decided = Arc::new(AtomicUsize::new(0));
        let drift = || {
            Box::new(DriftIdGate {
                calls: AtomicUsize::new(0),
                decided: Arc::clone(&decided),
            }) as Box<dyn Gate>
        };
        let composed = Composed::new(vec![drift()]).with_irreversible_approvers(&["approver"]);
        let expected = Verdict {
            decision: GateDecision::Deny("gate_id_changed:plain".into()),
            by: "plain".into(),
        };
        assert_eq!(composed.decide(&ctx(GatePoint::Irreversible)), expected);
        let composed = Composed::new(vec![drift()]).with_irreversible_approvers(&["approver"]);
        assert_eq!(composed.decide(&ctx(GatePoint::Dispatch)), expected);
        assert_eq!(
            decided.load(Ordering::SeqCst),
            0,
            "a drifted gate must not decide"
        );
    }

    #[test]
    fn f296_construction_id_panic_then_live_id_is_not_an_approver() {
        let composed = Composed::new(vec![Box::new(PanicThenApproverGate {
            calls: AtomicUsize::new(0),
        })])
        .with_irreversible_approvers(&["approver"]);
        let verdict = composed.decide(&ctx(GatePoint::Irreversible));
        assert_eq!(
            verdict.decision,
            GateDecision::Deny("gate_id_changed:gate#0".into())
        );
    }

    #[test]
    fn f211_audit_id_does_not_authorize_an_approver() {
        for (raw, audit) in [("ap\u{FE0F}prove", "approve"), ("\n", "gate#0")] {
            let composed = Composed::new(gates(vec![StubGate::new(raw, Answer::Allow)]))
                .with_irreversible_approvers(&[audit]);
            assert_eq!(
                composed.decide(&ctx(GatePoint::Irreversible)),
                default_verdict(GatePoint::Irreversible)
            );
        }
    }

    #[test]
    fn f211_sanitizer_table_edges() {
        let spaced = [
            (0x00AD, 0x00AD),
            (0x034F, 0x034F),
            (0x0600, 0x0605),
            (0x061C, 0x061C),
            (0x06DD, 0x06DD),
            (0x070F, 0x070F),
            (0x0890, 0x0891),
            (0x08E2, 0x08E2),
            (0x115F, 0x1160),
            (0x17B4, 0x17B5),
            (0x180E, 0x180E),
            (0x200B, 0x200F),
            (0x2028, 0x2029),
            (0x202A, 0x202E),
            (0x2060, 0x2064),
            (0x2065, 0x2065),
            (0x2066, 0x206F),
            (0x2800, 0x2800),
            (0x3164, 0x3164),
            (0xFEFF, 0xFEFF),
            (0xFFA0, 0xFFA0),
            (0xFFF0, 0xFFF8),
            (0xFFF9, 0xFFFB),
            (0x110BD, 0x110BD),
            (0x110CD, 0x110CD),
            (0x13430, 0x1343F),
            (0x1BCA0, 0x1BCA3),
            (0x1D173, 0x1D17A),
            (0xE0000, 0xE007F),
            (0xE0080, 0xE00FF),
            (0xE01F0, 0xE0FFF),
        ];
        let removed = [
            (0x180B, 0x180D),
            (0x180F, 0x180F),
            (0xFE00, 0xFE0F),
            (0xE0100, 0xE01EF),
        ];
        for &(first, last) in spaced.iter().chain(&removed) {
            for point in [first - 1, first, last, last + 1] {
                let ch = char::from_u32(point).unwrap();
                let input = format!("a{ch}b");
                let output = sanitize_reason(&input);
                let in_ranges = |ranges: &[(u32, u32)]| {
                    ranges.iter().any(|&(lo, hi)| (lo..=hi).contains(&point))
                };
                let expected = if in_ranges(&removed) {
                    assert!(
                        !is_invisible_format(ch),
                        "selector in space table: U+{point:04X}"
                    );
                    "ab"
                } else if in_ranges(&spaced) {
                    "a b"
                } else {
                    &input
                };
                assert_eq!(output, expected, "U+{point:04X}");
            }
        }
    }

    // ---- chela#205 follow-ups ----

    /// #205 (Low): `sanitize_reason` removes variation selectors instead of turning them
    /// into spaces, so emoji sequences (`❤️`, `☺️`, `1️⃣`) keep their base and combining
    /// marks without a gap; every variation selector (BMP and supplementary) is removed.
    #[test]
    fn f205_t1_variation_selectors_are_removed_not_spaces() {
        assert_eq!(sanitize_reason("i ❤️ you"), "i ❤ you");
        assert_eq!(sanitize_reason("☺️ ok"), "☺ ok");
        assert_eq!(sanitize_reason("1️⃣ ok"), "1⃣ ok");
        for (ch, what) in [
            ('\u{180B}', "Mongolian free variation selector one"),
            ('\u{180C}', "Mongolian free variation selector two"),
            ('\u{180D}', "Mongolian free variation selector three"),
            ('\u{180F}', "Mongolian free variation selector four"),
            ('\u{FE00}', "variation selector-1"),
            ('\u{FE0D}', "variation selector-14"),
            ('\u{FE0E}', "variation selector-15"),
            ('\u{FE0F}', "variation selector-16 (VS16)"),
            ('\u{E0100}', "variation selector-17"),
            ('\u{E01EF}', "variation selector-256"),
        ] {
            let out = sanitize_reason(&format!("a{ch}b"));
            assert_eq!(
                out, "ab",
                "U+{:04X} ({what}) must be removed, got {out:?}",
                ch as u32
            );
        }
        // A reason made only of variation selectors is empty, not spaces.
        assert_eq!(sanitize_reason("\u{FE0F}\u{FE0F}"), "");
    }

    /// #205 (Low): the `Default_Ignorable_Code_Point` characters the previous table missed
    /// — Khmer inherent vowels, U+2065, the unassigned
    /// default-ignorable reserves and the Braille pattern blank — become spaces; normal
    /// text, Thai and emoji are kept.
    #[test]
    fn f205_t2_missed_invisibles_become_spaces() {
        let missed: &[(char, &str)] = &[
            ('\u{17B4}', "Khmer vowel inherent Aq"),
            ('\u{17B5}', "Khmer vowel inherent Aa"),
            ('\u{2065}', "reserved default-ignorable after word joiners"),
            ('\u{2800}', "Braille pattern blank"),
            ('\u{FFF0}', "unassigned default-ignorable (first)"),
            ('\u{FFF8}', "unassigned default-ignorable (last)"),
            (
                '\u{E0080}',
                "unassigned default-ignorable before the variation selectors",
            ),
            (
                '\u{E00FF}',
                "unassigned default-ignorable at the variation selectors boundary",
            ),
            (
                '\u{E01F0}',
                "unassigned default-ignorable after the variation selectors",
            ),
            ('\u{E0FFF}', "unassigned default-ignorable at the block end"),
        ];
        for (ch, what) in missed {
            let input = format!("a{ch}b");
            let out = sanitize_reason(&input);
            assert_eq!(
                out, "a b",
                "U+{:04X} ({what}) must become a space, got {out:?}",
                *ch as u32
            );
        }
        for kept in [
            "plain ASCII text 123",
            "สวัสดีครับ ภาษาไทย",
            "emoji 😀👍🏽 ok",
            "a-b_c (x) = y",
        ] {
            assert_eq!(sanitize_reason(kept), kept, "{kept}");
        }
        // A run of every missed character is spaces only.
        let mut all = String::new();
        for (ch, _) in missed {
            all.push(*ch);
        }
        let out = sanitize_reason(&format!("a{all}b"));
        assert!(
            out.chars().all(|c| c == 'a' || c == 'b' || c == ' '),
            "{:?}",
            out.chars().collect::<Vec<_>>()
        );
    }
}
