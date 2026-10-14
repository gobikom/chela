//! chela#651 P1d (K7) plan registry, the single writer of plan state.
//!
//! Invariant (plan 651-p1d v2.2): every transition is one call here that, under
//! the registry lock, checks the state, records it, emits its event and wakes a
//! waiting gate, in that order. A proposal resolves exactly once and its
//! recorded resolution is what the gate returns. One plan is current at a time.
//! Lock order: verifier (reader) -> `Plans` -> emitter; `Plans` takes no other.

use std::collections::hash_map::RandomState;
use std::collections::HashMap;
use std::hash::BuildHasher;
use std::sync::mpsc::{self, Receiver, Sender};
use std::sync::{Mutex, MutexGuard};

use serde::Serialize;
use serde_json::{Map, Value};
use sha2::{Digest, Sha256};

use super::input::{canonical_json, RejectReason};
use crate::Event;

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct PlanStep {
    pub id: String,
    pub title: String,
}

/// How a proposal ended, recorded once and never changed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Resolution {
    Approved {
        approved: Vec<String>,
        skipped: Vec<String>,
    },
    Declined,
    Timeout,
    Interrupted,
    NoHuman,
}

impl Resolution {
    #[must_use]
    pub fn outcome(&self) -> &'static str {
        match self {
            Self::Approved { .. } => "approved",
            Self::Declined => "declined",
            Self::Timeout => "timeout",
            Self::Interrupted => "interrupted",
            Self::NoHuman => "no_human",
        }
    }
}

/// What the model reports about a step (`plan_step`, T5/T6).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StepUpdate {
    Started,
    Done,
    Failed,
}

/// A human decision the model reads after its tool batch (P1d-2): a retry or a
/// cancel of `step_id`, or a cancel of the whole plan when `step_id` is `None`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Note {
    pub plan_id: String,
    pub step_id: Option<String>,
    pub retry: bool,
}

/// Why the gate stopped waiting (`expire`): only these may end a proposal.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Cause {
    Timeout,
    Interrupted,
    NoHuman,
}

/// Built only by `StreamEmitter::plan_event_sink`, so a bare emit cannot be installed.
pub struct PlanSink {
    emit: Box<dyn Fn(&Event) + Send + Sync>,
    lost: Box<dyn Fn(&str) + Send + Sync>,
    log: Box<dyn Fn(&str) + Send + Sync>,
}

impl PlanSink {
    pub(crate) fn new(
        emit: Box<dyn Fn(&Event) + Send + Sync>,
        lost: Box<dyn Fn(&str) + Send + Sync>,
        log: Box<dyn Fn(&str) + Send + Sync>,
    ) -> Self {
        Self { emit, lost, log }
    }
}

/// Ids only, never a title (diagnostic lines).
pub(crate) fn describe(event: &Event) -> String {
    let Ok(value) = serde_json::to_value(event) else {
        return event.type_name().to_string();
    };
    let ids = ["type", "plan_id", "step_id", "outcome", "status"]
        .iter()
        .filter_map(|key| value.get(key).and_then(Value::as_str));
    ids.collect::<Vec<_>>().join(" ")
}

/// Hex sha256 of the canonical `{plan_id, steps}`: a proposal answer echoes it.
#[must_use]
pub fn plan_hash(plan_id: &str, steps: &[PlanStep]) -> String {
    let canonical = canonical_json(&serde_json::json!({ "plan_id": plan_id, "steps": steps }));
    Sha256::digest(canonical.as_bytes())
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

pub struct Proposed {
    pub plan_id: String,
    pub plan_hash: String,
    /// The resolving transition sends the recorded resolution here.
    pub wake: Receiver<Resolution>,
}

enum Phase {
    Proposed(Sender<Resolution>),
    Active,
}

struct Plan {
    id: String,
    hash: String,
    /// Each step and, once approved, its status (P1d-2 T5-T8).
    steps: Vec<(String, &'static str)>,
    phase: Phase,
}

impl Plan {
    fn step_ids(&self) -> Vec<String> {
        self.steps.iter().map(|(id, _)| id.clone()).collect()
    }
}

struct State {
    minted: u64,
    nonce: u32,
    current: Option<Plan>,
    resolved: HashMap<String, Resolution>,
    closed: bool,
    /// The transition being emitted, named by the poison branch.
    in_flight: Option<String>,
    /// Decisions for the model, removed only by the five rules (plan §Notes).
    notes: Vec<Note>,
}

pub struct Plans {
    state: Mutex<State>,
    sink: PlanSink,
}

impl Plans {
    #[must_use]
    pub fn new(sink: PlanSink) -> Self {
        let nonce = RandomState::new().hash_one(0_u8);
        Self {
            state: Mutex::new(State {
                minted: 0,
                nonce: u32::try_from(nonce & 0xffff_ffff).unwrap_or(0),
                current: None,
                resolved: HashMap::new(),
                closed: false,
                in_flight: None,
                notes: Vec::new(),
            }),
            sink,
        }
    }

    /// A poisoned lock means a transition may have lost its event: fail closed once.
    fn lock(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(|poisoned| {
            let mut state = poisoned.into_inner();
            self.state.clear_poison();
            let lost = state
                .in_flight
                .take()
                .unwrap_or_else(|| "a transition".into());
            (self.sink.lost)(&format!("{lost} (lock poisoned)"));
            state
        })
    }

    /// Emit under the lock, after the state is recorded.
    fn emit(&self, state: &mut State, event: &Event) {
        state.in_flight = Some(describe(event));
        #[cfg(test)]
        crate::test_seams::panic_if_armed(&crate::test_seams::PANIC_PLAN_RECORD);
        (self.sink.emit)(event);
        state.in_flight = None;
    }

    /// Record, emit `plan_resolved`, then wake the waiting gate.
    fn resolve(&self, state: &mut State, plan: Plan, resolution: Resolution) {
        state.resolved.insert(plan.id.clone(), resolution.clone());
        let (approved, skipped) = match &resolution {
            Resolution::Approved { approved, skipped } => (approved.clone(), skipped.clone()),
            _ => (Vec::new(), Vec::new()),
        };
        if let Resolution::Approved { approved, .. } = &resolution {
            let status = |id: &String| {
                if approved.contains(id) {
                    "approved"
                } else {
                    "skipped"
                }
            };
            state.current = Some(Plan {
                phase: Phase::Active,
                id: plan.id.clone(),
                hash: plan.hash,
                steps: plan
                    .steps
                    .iter()
                    .map(|(id, _)| (id.clone(), status(id)))
                    .collect(),
            });
        }
        let event = Event::PlanResolved {
            plan_id: plan.id,
            outcome: resolution.outcome().into(),
            approved,
            skipped,
        };
        self.emit(state, &event);
        if let Phase::Proposed(wake) = plan.phase {
            // A gate that already gave up has nothing to wake.
            let _ = wake.send(resolution);
        }
    }

    fn progress(&self, state: &mut State, plan_id: String, step_id: Option<&str>, status: &str) {
        let event = Event::PlanProgress {
            plan_id,
            step_id: step_id.map(Into::into),
            status: status.into(),
        };
        self.emit(state, &event);
    }

    fn end_active(&self, state: &mut State, plan_id: String, status: &str) {
        self.progress(state, plan_id, None, status);
    }

    /// T1. `None`: refused (closed, or a proposal is already pending); no id, no event.
    #[must_use]
    pub fn propose(&self, steps: &[PlanStep]) -> Option<Proposed> {
        let mut state = self.lock();
        if state.closed
            || matches!(
                state.current,
                Some(Plan {
                    phase: Phase::Proposed(_),
                    ..
                })
            )
        {
            return None;
        }
        state.minted += 1;
        let plan_id = format!("plan-{}-{:08x}", state.minted, state.nonce);
        let plan_hash = plan_hash(&plan_id, steps);
        if let Some(old) = state.current.take() {
            // Rule 1: a superseded plan's step notes go; its plan note stays.
            let before = state.notes.len();
            state
                .notes
                .retain(|n| n.plan_id != old.id || n.step_id.is_none());
            let dropped = before - state.notes.len();
            if dropped > 0 {
                (self.sink.log)(&format!(
                    "chela: {dropped} plan note(s) of {} superseded",
                    old.id
                ));
            }
            self.end_active(&mut state, old.id, "superseded");
        }
        let (wake, woken) = mpsc::channel();
        state.current = Some(Plan {
            id: plan_id.clone(),
            hash: plan_hash.clone(),
            steps: steps
                .iter()
                .map(|step| (step.id.clone(), "proposed"))
                .collect(),
            phase: Phase::Proposed(wake),
        });
        let event = Event::PlanProposed {
            plan_id: plan_id.clone(),
            plan_hash: plan_hash.clone(),
            steps: steps.to_vec(),
        };
        self.emit(&mut state, &event);
        Some(Proposed {
            plan_id,
            plan_hash,
            wake: woken,
        })
    }

    /// T4: the gate stops waiting. Returns the recorded resolution; resolves
    /// the proposal with `cause` only if it is still Proposed.
    pub fn expire(&self, plan_id: &str, cause: Cause) -> Resolution {
        let mut state = self.lock();
        if let Some(recorded) = state.resolved.get(plan_id) {
            return recorded.clone();
        }
        let resolution = match cause {
            Cause::Timeout => Resolution::Timeout,
            Cause::Interrupted => Resolution::Interrupted,
            Cause::NoHuman => Resolution::NoHuman,
        };
        if !state.current.as_ref().is_some_and(|p| p.id == plan_id) {
            // Never minted: no event backs any answer, so fail closed (#733).
            (self.sink.lost)(&format!("expire of unknown plan {plan_id}"));
            return Resolution::NoHuman;
        }
        let plan = state.current.take().expect("present: checked above");
        self.resolve(&mut state, plan, resolution.clone());
        resolution
    }

    /// T5/T6: the model reports a step of the Active plan. Refused, with no
    /// event: no Active plan (none, finished or closed), an unknown step, or a
    /// status the step cannot take.
    ///
    /// # Errors
    /// The tool error the model sees.
    pub fn step(&self, step_id: &str, update: StepUpdate) -> Result<(), String> {
        let mut state = self.lock();
        let plan = state
            .current
            .as_mut()
            .filter(|p| matches!(p.phase, Phase::Active));
        let Some(plan) = plan else {
            return Err("no approved plan is executing".into());
        };
        let Some(step) = plan.steps.iter_mut().find(|(id, _)| id == step_id) else {
            return Err(format!("step \"{step_id}\" is not in {}", plan.id));
        };
        let (to, allowed) = match update {
            StepUpdate::Started => ("started", matches!(step.1, "approved" | "retry_requested")),
            StepUpdate::Done => ("done", step.1 == "started"),
            StepUpdate::Failed => ("failed", step.1 == "started"),
        };
        if !allowed {
            return Err(format!(
                "step \"{step_id}\" is {}; it cannot become {to}",
                step.1
            ));
        }
        step.1 = to;
        let plan_id = plan.id.clone();
        self.progress(&mut state, plan_id, Some(step_id), to);
        Ok(())
    }

    /// Every queued note, in order (the kernel caps and renders them).
    pub fn take_notes(&self) -> Vec<Note> {
        std::mem::take(&mut self.lock().notes)
    }

    /// Rule 4: process teardown discards what no turn will read; the caller logs the count.
    pub fn discard_notes(&self) -> usize {
        std::mem::take(&mut self.lock().notes).len()
    }

    /// T10, idempotent: the reader is gone or the session is ending. No plan
    /// event can follow it. Queued notes stay for a turn still running.
    pub fn close(&self) {
        let mut state = self.lock();
        if std::mem::replace(&mut state.closed, true) {
            return;
        }
        match state.current.take() {
            Some(plan) if matches!(plan.phase, Phase::Active) => {
                self.end_active(&mut state, plan.id, "no_human");
            }
            Some(plan) => self.resolve(&mut state, plan, Resolution::NoHuman),
            None => {}
        }
    }

    /// Route one authenticated `plan_decision` payload: dispatch rows 1-12, first match wins.
    ///
    /// # Errors
    /// The `input_ack` rejection reason.
    pub fn decide(&self, payload: &Map<String, Value>) -> Result<(), RejectReason> {
        let field = |name: &str| payload.get(name).and_then(Value::as_str);
        let plan_id = field("plan_id").ok_or(RejectReason::Malformed)?;
        let mut state = self.lock();
        let Some(plan) = state.current.as_ref().filter(|p| p.id == plan_id) else {
            return Err(RejectReason::UnknownRequest);
        };
        let has = |name: &str| payload.contains_key(name);
        if matches!(plan.phase, Phase::Active) {
            // A present step_id that is not a known id string is unknown (row 9).
            let step_known = has("step_id").then(|| {
                field("step_id").is_some_and(|id| plan.steps.iter().any(|(s, _)| s == id))
            });
            return match (has("plan_hash"), step_known, field("decision")) {
                (true, ..) | (false, Some(false), _) => Err(RejectReason::UnknownRequest),
                (false, Some(true), Some(kind @ ("retry" | "cancel"))) if !has("decisions") => {
                    let step_id = field("step_id").expect("known: checked above").to_string();
                    self.decide_step(&mut state, &step_id, kind == "retry")
                }
                (false, None, Some("cancel")) if !has("decisions") => {
                    self.cancel_plan(&mut state);
                    Ok(())
                }
                _ => Err(RejectReason::Malformed),
            };
        }
        if !has("plan_hash") {
            return Err(RejectReason::Malformed);
        }
        if field("plan_hash") != Some(plan.hash.as_str()) {
            return Err(RejectReason::ActionMismatch);
        }
        let shape = (payload.get("decisions"), has("decision"), has("step_id"));
        let resolution = match (shape, field("decision")) {
            ((Some(Value::Object(decisions)), false, false), _) => {
                approved(&plan.step_ids(), decisions)?
            }
            ((None, true, false), Some("cancel")) => Resolution::Declined,
            _ => return Err(RejectReason::Malformed),
        };
        let plan = state.current.take().expect("present: checked above");
        self.resolve(&mut state, plan, resolution);
        Ok(())
    }

    /// T7 (retry a failed step) and T8 (cancel a step not yet terminal), each with a note.
    fn decide_step(
        &self,
        state: &mut State,
        step_id: &str,
        retry: bool,
    ) -> Result<(), RejectReason> {
        let plan = state.current.as_mut().expect("Active: checked by decide");
        let step = plan
            .steps
            .iter_mut()
            .find(|(id, _)| id == step_id)
            .expect("known");
        let (to, allowed) = if retry {
            ("retry_requested", step.1 == "failed")
        } else {
            (
                "cancelled",
                !matches!(step.1, "skipped" | "done" | "cancelled"),
            )
        };
        if !allowed {
            return Err(RejectReason::InvalidTransition);
        }
        step.1 = to;
        let (plan_id, step) = (plan.id.clone(), Some(step_id.to_string()));
        let note = Note {
            plan_id: plan_id.clone(),
            step_id: step,
            retry,
        };
        state.notes.push(note);
        self.progress(state, plan_id, Some(step_id), to);
        Ok(())
    }

    /// T9: the human cancels the Active plan. Rule 2: its step notes become one plan note.
    fn cancel_plan(&self, state: &mut State) {
        let plan = state.current.take().expect("Active: checked by decide");
        state.notes.retain(|n| n.plan_id != plan.id);
        let note = Note {
            plan_id: plan.id.clone(),
            step_id: None,
            retry: false,
        };
        state.notes.push(note);
        self.end_active(state, plan.id, "cancelled");
    }
}

/// Exactly the proposed steps, each `approve` or `skip`, at least one approved.
fn approved(
    step_ids: &[String],
    decisions: &Map<String, Value>,
) -> Result<Resolution, RejectReason> {
    if decisions.len() != step_ids.len() {
        return Err(RejectReason::Malformed);
    }
    let (mut approved, mut skipped) = (Vec::new(), Vec::new());
    for id in step_ids {
        match decisions.get(id).and_then(Value::as_str) {
            Some("approve") => approved.push(id.clone()),
            Some("skip") => skipped.push(id.clone()),
            _ => return Err(RejectReason::Malformed),
        }
    }
    if approved.is_empty() {
        return Err(RejectReason::Malformed);
    }
    Ok(Resolution::Approved { approved, skipped })
}

#[cfg(test)]
impl Plans {
    fn step_statuses(&self) -> Option<Vec<(String, &'static str)>> {
        let state = self.lock();
        let plan = state
            .current
            .as_ref()
            .filter(|p| matches!(p.phase, Phase::Active))?;
        Some(plan.steps.clone())
    }

    fn phase_of(&self, plan_id: &str) -> Option<&'static str> {
        self.lock()
            .current
            .as_ref()
            .filter(|p| p.id == plan_id)
            .map(|p| match p.phase {
                Phase::Proposed(_) => "proposed",
                Phase::Active => "active",
            })
    }

    fn recorded(&self, plan_id: &str) -> Option<Resolution> {
        self.lock().resolved.get(plan_id).cloned()
    }

    /// The named projection replay must rebuild: per-plan state and resolution.
    fn projection(&self) -> std::collections::BTreeMap<String, (&'static str, Option<Resolution>)> {
        let state = self.lock();
        let mut out: std::collections::BTreeMap<_, _> = state
            .resolved
            .iter()
            .map(|(id, r)| (id.clone(), ("finished", Some(r.clone()))))
            .collect();
        if let Some(plan) = &state.current {
            let phase = match plan.phase {
                Phase::Proposed(_) => "proposed",
                Phase::Active => "active",
            };
            out.insert(
                plan.id.clone(),
                (phase, state.resolved.get(&plan.id).cloned()),
            );
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_seams::{PANIC_PLAN_EMIT, PANIC_PLAN_RECORD, PANIC_SPOOL_WRITE};
    use crate::StreamEmitter;
    use std::collections::BTreeMap;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::{Arc, OnceLock, TryLockError, Weak};

    type Log = Arc<Mutex<Vec<String>>>;

    struct Rig {
        plans: Arc<Plans>,
        events: Arc<Mutex<Vec<Event>>>,
        lost: Log,
        logs: Log,
    }

    /// A recording sink that asserts every event is emitted under the
    /// `Plans` lock (invariant 5; mutant M-P18).
    fn new_rig() -> Rig {
        let events: Arc<Mutex<Vec<Event>>> = Arc::default();
        let (lost, logs): (Log, Log) = (Arc::default(), Arc::default());
        let me: Arc<OnceLock<Weak<Plans>>> = Arc::default();
        let (recorded, lost_lines, registry) = (events.clone(), lost.clone(), me.clone());
        let log_lines = logs.clone();
        let sink = PlanSink::new(
            Box::new(move |event| {
                let plans = registry.get().and_then(Weak::upgrade).expect("registry");
                assert!(
                    matches!(plans.state.try_lock(), Err(TryLockError::WouldBlock)),
                    "plan event emitted outside the Plans lock"
                );
                recorded.lock().unwrap().push(event.clone());
            }),
            Box::new(move |what| lost_lines.lock().unwrap().push(what.to_string())),
            Box::new(move |line| log_lines.lock().unwrap().push(line.to_string())),
        );
        let plans = Arc::new(Plans::new(sink));
        me.set(Arc::downgrade(&plans)).ok();
        Rig {
            plans,
            events,
            lost,
            logs,
        }
    }

    fn steps(ids: &[&str]) -> Vec<PlanStep> {
        ids.iter()
            .map(|id| PlanStep {
                id: (*id).to_string(),
                title: format!("do {id}"),
            })
            .collect()
    }

    fn frame(value: &Value) -> Map<String, Value> {
        value.as_object().expect("object").clone()
    }

    fn answer(p: &Proposed, decisions: &Value) -> Map<String, Value> {
        frame(&serde_json::json!({
            "plan_id": p.plan_id, "plan_hash": p.plan_hash, "decisions": decisions
        }))
    }

    fn approve(p: &Proposed) -> Map<String, Value> {
        answer(p, &serde_json::json!({"s1": "approve", "s2": "skip"}))
    }

    fn cancel(p: &Proposed) -> Map<String, Value> {
        frame(&serde_json::json!({
            "plan_id": p.plan_id, "plan_hash": p.plan_hash, "decision": "cancel"
        }))
    }

    fn cancel_plan(plan_id: &str) -> Map<String, Value> {
        frame(&serde_json::json!({"plan_id": plan_id, "decision": "cancel"}))
    }

    fn approved_s1() -> Resolution {
        Resolution::Approved {
            approved: vec!["s1".into()],
            skipped: vec!["s2".into()],
        }
    }

    fn resolution_of(outcome: &str, approved: &[String], skipped: &[String]) -> Resolution {
        match outcome {
            "approved" => Resolution::Approved {
                approved: approved.to_vec(),
                skipped: skipped.to_vec(),
            },
            "declined" => Resolution::Declined,
            "timeout" => Resolution::Timeout,
            "interrupted" => Resolution::Interrupted,
            "no_human" => Resolution::NoHuman,
            other => panic!("unknown outcome {other}"),
        }
    }

    type Projection = BTreeMap<String, (&'static str, Option<Resolution>)>;

    /// Replay: a fold of the recorded events into the named projection.
    fn fold(events: &[Event]) -> Projection {
        let mut out = Projection::new();
        for event in events {
            match event {
                Event::PlanProposed { plan_id, .. } => {
                    out.insert(plan_id.clone(), ("proposed", None));
                }
                Event::PlanResolved {
                    plan_id,
                    outcome,
                    approved,
                    skipped,
                } => {
                    let state = if outcome == "approved" {
                        "active"
                    } else {
                        "finished"
                    };
                    let resolution = resolution_of(outcome, approved, skipped);
                    out.insert(plan_id.clone(), (state, Some(resolution)));
                }
                Event::PlanProgress {
                    plan_id,
                    step_id: None,
                    ..
                } => {
                    out.get_mut(plan_id).expect("known plan").0 = "finished";
                }
                other => panic!("unexpected event {other:?}"),
            }
        }
        out
    }

    fn is_terminal(event: &Event, id: &str) -> bool {
        match event {
            Event::PlanResolved {
                plan_id, outcome, ..
            } => plan_id == id && outcome != "approved",
            Event::PlanProgress {
                plan_id,
                step_id: None,
                ..
            } => plan_id == id,
            _ => false,
        }
    }

    #[derive(Clone, Copy, Debug, PartialEq)]
    enum Call {
        Approve,
        Cancel,
        CancelPlan,
        Close,
        Wake,
    }

    #[derive(Clone, Copy, Debug)]
    enum Gate {
        Wake,
        Expire(Cause),
    }

    /// The ack the dispatch table gives for the plan's state right now.
    fn expected_ack(plans: &Plans, plan_id: &str, call: Call) -> Result<(), RejectReason> {
        match (plans.phase_of(plan_id), call) {
            (Some("proposed"), Call::Approve | Call::Cancel) => Ok(()),
            (Some("proposed"), _) => Err(RejectReason::Malformed),
            (Some("active"), Call::CancelPlan) => Ok(()),
            _ => Err(RejectReason::UnknownRequest),
        }
    }

    struct Outcome {
        plan_id: String,
        returned: Resolution,
        via_wake: bool,
        /// The event count right after the first `Close` call, for (d).
        closed_at: Option<usize>,
    }

    /// Plays one proposal's calls, then the gate's action, as the gate would.
    fn drive(rig: &Rig, proposed: &Proposed, calls: &[Call], gate: Gate) -> Outcome {
        let id = proposed.plan_id.clone();
        let mut returned = None;
        let mut closed_at = None;
        let wake_read = |rig: &Rig| {
            let recorded = rig.plans.recorded(&id);
            match proposed.wake.try_recv() {
                // (e): a wake after the resolving call is the recorded resolution.
                Ok(resolution) => {
                    assert_eq!(Some(&resolution), recorded.as_ref(), "(e) {calls:?}");
                    Some(resolution)
                }
                Err(_) => {
                    assert!(recorded.is_none(), "(e) resolved but not woken: {calls:?}");
                    None
                }
            }
        };
        for &call in calls {
            match call {
                Call::Wake if returned.is_none() => returned = wake_read(rig),
                Call::Wake => {}
                Call::Close => {
                    rig.plans.close();
                    closed_at.get_or_insert(rig.events.lock().unwrap().len());
                }
                decision => {
                    let expected = expected_ack(&rig.plans, &id, decision);
                    let (before, events) =
                        (rig.plans.projection(), rig.events.lock().unwrap().len());
                    let payload = match decision {
                        Call::Approve => approve(proposed),
                        Call::Cancel => cancel(proposed),
                        _ => cancel_plan(&id),
                    };
                    assert_eq!(
                        rig.plans.decide(&payload),
                        expected,
                        "{decision:?} in {calls:?}"
                    );
                    if expected.is_err() {
                        assert_eq!(rig.plans.projection(), before, "a refusal changes nothing");
                        assert_eq!(
                            rig.events.lock().unwrap().len(),
                            events,
                            "a refusal emits nothing"
                        );
                    }
                }
            }
        }
        let via_wake = returned.is_some() || matches!(gate, Gate::Wake);
        let returned = match (returned, gate) {
            (Some(resolution), _) => resolution,
            (None, Gate::Wake) => {
                wake_read(rig).unwrap_or_else(|| rig.plans.expire(&id, Cause::Timeout))
            }
            (None, Gate::Expire(cause)) => rig.plans.expire(&id, cause),
        };
        Outcome {
            plan_id: id,
            returned,
            via_wake,
            closed_at,
        }
    }

    /// Every ordering of every subset of `calls`.
    fn arrangements(calls: &[Call]) -> Vec<Vec<Call>> {
        let mut out = vec![Vec::new()];
        for (at, &call) in calls.iter().enumerate() {
            let rest: Vec<Call> = calls
                .iter()
                .enumerate()
                .filter(|&(i, _)| i != at)
                .map(|(_, &c)| c)
                .collect();
            for tail in arrangements(&rest) {
                if !tail.is_empty() || out.iter().all(|seen: &Vec<Call>| seen != &vec![call]) {
                    let mut ordering = vec![call];
                    ordering.extend(tail);
                    if !out.contains(&ordering) {
                        out.push(ordering);
                    }
                }
            }
        }
        out
    }

    /// (a)-(d), (f) after teardown; (b) per gate return; (e) is checked in `drive`.
    fn check(rig: &Rig, outcomes: &[Outcome], closed_at: Option<usize>, case: &str) {
        let events = rig.events.lock().unwrap().clone();
        for outcome in outcomes {
            let id = &outcome.plan_id;
            let resolved: Vec<&Event> = events
                .iter()
                .filter(|e| matches!(e, Event::PlanResolved { plan_id, .. } if plan_id == id))
                .collect();
            assert_eq!(resolved.len(), 1, "(a) {case}");
            let Event::PlanResolved {
                outcome: o,
                approved,
                skipped,
                ..
            } = resolved[0]
            else {
                unreachable!()
            };
            assert_eq!(
                outcome.returned,
                resolution_of(o, approved, skipped),
                "(b) {case}"
            );
            let terminal = events.iter().filter(|e| is_terminal(e, id)).count();
            assert_eq!(terminal, 1, "(f) {case}");
        }
        assert_eq!(fold(&events), rig.plans.projection(), "(c) {case}");
        if let Some(at) = closed_at {
            assert_eq!(events.len(), at, "(d) no event after close: {case}");
        }
    }

    fn teardown(rig: &Rig, closed_at: &mut Option<usize>) {
        rig.plans.close();
        closed_at.get_or_insert(rig.events.lock().unwrap().len());
    }

    /// The authority for the top Invariant (plan 651-p1d, enumerated test):
    /// every ordering of plan 1's calls and its gate action, then optionally
    /// a second revision with stale plan-1 decisions, then teardown.
    #[test]
    fn every_interleaving_returns_the_single_recorded_resolution() {
        let phase1 = arrangements(&[
            Call::Approve,
            Call::Cancel,
            Call::CancelPlan,
            Call::Close,
            Call::Wake,
        ]);
        // Every ordering of every subset of five calls: 1+5+20+60+120+120.
        assert_eq!(phase1.len(), 326);
        let gates = [
            Gate::Wake,
            Gate::Expire(Cause::Timeout),
            Gate::Expire(Cause::Interrupted),
            Gate::Expire(Cause::NoHuman),
        ];
        let phase2: Vec<Option<(Vec<Call>, Gate)>> = std::iter::once(None)
            .chain(
                arrangements(&[Call::Approve, Call::Close])
                    .into_iter()
                    .flat_map(|calls| {
                        [Gate::Wake, Gate::Expire(Cause::Timeout)].map(|g| Some((calls.clone(), g)))
                    }),
            )
            .collect();
        let mut cases = 0;
        for calls in &phase1 {
            for &gate in &gates {
                for second in &phase2 {
                    let rig = new_rig();
                    let case = format!("{calls:?} {gate:?} then {second:?}");
                    let first = rig
                        .plans
                        .propose(&steps(&["s1", "s2"]))
                        .expect("open registry");
                    let mut outcomes = vec![drive(&rig, &first, calls, gate)];
                    let mut closed_at = outcomes[0].closed_at;
                    if let Some((calls2, gate2)) = second {
                        let before = rig.events.lock().unwrap().len();
                        match rig.plans.propose(&steps(&["s1", "s2"])) {
                            None => {
                                // 3b: refused after close; no id, no event.
                                assert!(closed_at.is_some(), "{case}");
                                assert_eq!(rig.events.lock().unwrap().len(), before, "{case}");
                            }
                            Some(rev2) => {
                                // 3c: stale plan-1 decisions are unknown and emit nothing.
                                let mid = rig.events.lock().unwrap().len();
                                for stale in [approve(&first), cancel_plan(&first.plan_id)] {
                                    assert_eq!(
                                        rig.plans.decide(&stale),
                                        Err(RejectReason::UnknownRequest),
                                        "{case}"
                                    );
                                }
                                assert_eq!(rig.events.lock().unwrap().len(), mid, "{case}");
                                let outcome = drive(&rig, &rev2, calls2, *gate2);
                                closed_at = closed_at.or(outcome.closed_at);
                                outcomes.push(outcome);
                            }
                        }
                    }
                    teardown(&rig, &mut closed_at);
                    check(&rig, &outcomes, closed_at, &case);
                    cases += 1;
                }
            }
        }
        assert!(cases > 1000, "{cases} orderings");
    }

    #[test]
    fn case_2_a_resolving_call_wakes_the_gate_without_expire() {
        for call in [Call::Approve, Call::Cancel, Call::Close] {
            let rig = new_rig();
            let p = rig.plans.propose(&steps(&["s1", "s2"])).expect("open");
            // M-P16 / M-P20: the gate must be woken, not left to time out.
            let outcome = drive(&rig, &p, &[call, Call::Wake], Gate::Expire(Cause::Timeout));
            assert!(outcome.via_wake, "{call:?}");
            assert_ne!(outcome.returned, Resolution::Timeout, "{call:?}");
        }
    }

    #[test]
    fn case_3_a_new_revision_supersedes_the_active_plan_once() {
        let rig = new_rig();
        let first = rig.plans.propose(&steps(&["s1", "s2"])).expect("open");
        assert_eq!(rig.plans.decide(&approve(&first)), Ok(()));
        let second = rig.plans.propose(&steps(&["s1", "s2"])).expect("open");
        // B15: the same steps again are a new revision with a new hash.
        assert_ne!(second.plan_id, first.plan_id);
        assert_ne!(second.plan_hash, first.plan_hash);
        assert!(rig.events.lock().unwrap().contains(&Event::PlanProgress {
            plan_id: first.plan_id.clone(),
            step_id: None,
            status: "superseded".into(),
        }));
        // 3b: close, then propose is refused with no event.
        rig.plans.close();
        let after = rig.events.lock().unwrap().len();
        assert!(rig.plans.propose(&steps(&["s1"])).is_none());
        assert_eq!(rig.events.lock().unwrap().len(), after);
        let outcomes = [
            Outcome {
                plan_id: first.plan_id,
                returned: approved_s1(),
                via_wake: true,
                closed_at: None,
            },
            Outcome {
                plan_id: second.plan_id,
                returned: Resolution::NoHuman,
                via_wake: true,
                closed_at: None,
            },
        ];
        check(&rig, &outcomes, Some(after), "case 3");
    }

    #[test]
    fn case_4_and_b21_the_first_transition_wins_the_lock() {
        let rig = new_rig();
        let p = rig.plans.propose(&steps(&["s1", "s2"])).expect("open");
        assert_eq!(
            rig.plans.expire(&p.plan_id, Cause::NoHuman),
            Resolution::NoHuman
        );
        rig.plans.close();
        assert_eq!(
            rig.plans.decide(&approve(&p)),
            Err(RejectReason::UnknownRequest)
        );
        // B21: decide -> expire returns the recorded approval, not the cause.
        let rig = new_rig();
        let p = rig.plans.propose(&steps(&["s1", "s2"])).expect("open");
        assert_eq!(rig.plans.decide(&approve(&p)), Ok(()));
        for cause in [Cause::NoHuman, Cause::Timeout, Cause::Interrupted] {
            assert_eq!(rig.plans.expire(&p.plan_id, cause), approved_s1());
        }
        // expire -> decide: timeout stands; the late decision is unknown.
        let rig = new_rig();
        let p = rig.plans.propose(&steps(&["s1", "s2"])).expect("open");
        assert_eq!(
            rig.plans.expire(&p.plan_id, Cause::Timeout),
            Resolution::Timeout
        );
        assert_eq!(
            rig.plans.decide(&approve(&p)),
            Err(RejectReason::UnknownRequest)
        );
    }

    #[test]
    fn b19_b20_b23_close_ends_whatever_is_current_and_nothing_follows() {
        // B19: reader end mid-proposal is no_human, never timeout.
        let rig = new_rig();
        let p = rig.plans.propose(&steps(&["s1", "s2"])).expect("open");
        rig.plans.close();
        assert_eq!(p.wake.try_recv(), Ok(Resolution::NoHuman));
        // B23 / M-P22: approve, then close before the gate wakes: the gate
        // still returns approved; the plan ends with plan_progress{no_human}.
        let rig = new_rig();
        let p = rig.plans.propose(&steps(&["s1", "s2"])).expect("open");
        assert_eq!(rig.plans.decide(&approve(&p)), Ok(()));
        rig.plans.close();
        assert_eq!(p.wake.try_recv(), Ok(approved_s1()));
        let events = rig.events.lock().unwrap().clone();
        assert!(matches!(&events[1], Event::PlanResolved { outcome, .. } if outcome == "approved"));
        assert_eq!(
            events[2],
            Event::PlanProgress {
                plan_id: p.plan_id.clone(),
                step_id: None,
                status: "no_human".into(),
            }
        );
        // B20: nothing after close, idempotently.
        rig.plans.close();
        assert_eq!(
            rig.plans.decide(&approve(&p)),
            Err(RejectReason::UnknownRequest)
        );
        assert_eq!(rig.events.lock().unwrap().len(), 3);
    }

    #[test]
    fn b1_to_b4_and_row_8_answers_bind_to_one_revision_once() {
        let rig = new_rig();
        let p = rig.plans.propose(&steps(&["s1", "s2"])).expect("open");
        // B3 (M-P2): a wrong hash is action_mismatch and stays pending.
        let mut forged = approve(&p);
        forged.insert("plan_hash".into(), Value::from("0".repeat(64)));
        assert_eq!(rig.plans.decide(&forged), Err(RejectReason::ActionMismatch));
        // Row 4: a present plan_hash that is not this revision's string differs.
        for hash in [Value::Null, Value::from(7)] {
            forged.insert("plan_hash".into(), hash);
            assert_eq!(rig.plans.decide(&forged), Err(RejectReason::ActionMismatch));
        }
        forged.remove("plan_hash");
        assert_eq!(rig.plans.decide(&forged), Err(RejectReason::Malformed));
        // B4: a bad map, both bodies, a step_id: malformed, still pending.
        for bad in [
            serde_json::json!({"s1": "approve"}),
            serde_json::json!({"s1": "approve", "s2": "skip", "s3": "skip"}),
            serde_json::json!({"s1": "approve", "s3": "skip"}),
            serde_json::json!({"s1": "aprove", "s2": "skip"}),
            serde_json::json!({"s1": "skip", "s2": "skip"}),
            serde_json::json!(["s1"]),
        ] {
            assert_eq!(
                rig.plans.decide(&answer(&p, &bad)),
                Err(RejectReason::Malformed),
                "{bad}"
            );
        }
        // Row 7: a second body, or a step_id, of any JSON type is malformed.
        for (key, value) in [
            ("decision", Value::from("cancel")),
            ("decision", Value::Null),
            ("decision", Value::from(7)),
            ("step_id", Value::from("s1")),
            ("step_id", Value::Null),
        ] {
            let mut extra = approve(&p);
            extra.insert(key.into(), value.clone());
            assert_eq!(
                rig.plans.decide(&extra),
                Err(RejectReason::Malformed),
                "{key}={value}"
            );
        }
        assert_eq!(
            rig.plans.decide(&frame(&serde_json::json!({}))),
            Err(RejectReason::Malformed)
        );
        assert_eq!(rig.plans.phase_of(&p.plan_id), Some("proposed"));
        // B2 (M-P3): an id never minted is unknown.
        let mut other = approve(&p);
        other.insert("plan_id".into(), Value::from("plan-99-00000000"));
        assert_eq!(rig.plans.decide(&other), Err(RejectReason::UnknownRequest));
        // B1 (M-P1): the first valid answer wins; a second is unknown.
        assert_eq!(rig.plans.decide(&approve(&p)), Ok(()));
        // Row 8 (M-P10): a proposal answer never acts on an Active plan.
        assert_eq!(
            rig.plans.decide(&approve(&p)),
            Err(RejectReason::UnknownRequest)
        );
        assert_eq!(
            rig.plans.decide(&cancel(&p)),
            Err(RejectReason::UnknownRequest)
        );
        // Rows 9-12 on the Active plan.
        let active = |extra: &Value| {
            let mut payload = frame(extra);
            payload.insert("plan_id".into(), Value::from(p.plan_id.clone()));
            rig.plans.decide(&payload)
        };
        assert_eq!(
            active(&serde_json::json!({"step_id": "s9", "decision": "retry"})),
            Err(RejectReason::UnknownRequest)
        );
        // Row 9: a present step_id that is not a known id string, whatever its type.
        for step_id in [Value::Null, Value::from(5)] {
            let frame = serde_json::json!({"step_id": step_id, "decision": "cancel"});
            assert_eq!(active(&frame), Err(RejectReason::UnknownRequest), "{frame}");
        }
        // Rows 10 (P1d-2): a retry needs a failed step; a cancel needs a step
        // that is not terminal (s2 was skipped).
        assert_eq!(
            active(&serde_json::json!({"step_id": "s1", "decision": "retry"})),
            Err(RejectReason::InvalidTransition)
        );
        assert_eq!(
            active(&serde_json::json!({"step_id": "s2", "decision": "cancel"})),
            Err(RejectReason::InvalidTransition)
        );
        assert_eq!(
            active(&serde_json::json!({"step_id": "s1", "decision": "cancel"})),
            Ok(())
        );
        assert_eq!(
            active(&serde_json::json!({"step_id": "s1", "decision": "cancel"})),
            Err(RejectReason::InvalidTransition)
        );
        assert_eq!(
            active(&serde_json::json!({"decision": "retry"})),
            Err(RejectReason::Malformed)
        );
        assert_eq!(
            active(&serde_json::json!({"decision": "cancel", "decisions": {}})),
            Err(RejectReason::Malformed)
        );
        assert_eq!(
            rig.events.lock().unwrap().len(),
            3,
            "proposed, resolved and the one cancelled step"
        );
        assert!(rig.plans.propose(&steps(&["s1"])).is_some());
        assert!(rig.lost.lock().unwrap().is_empty());
    }

    /// T1 refusal: while a proposal is pending (the turn is blocked in it),
    /// a second propose is refused; the first still resolves exactly once.
    #[test]
    fn a_proposal_while_another_is_pending_is_refused() {
        let rig = new_rig();
        let p = rig.plans.propose(&steps(&["s1", "s2"])).expect("open");
        let (before, events) = (rig.plans.projection(), rig.events.lock().unwrap().len());
        assert!(rig.plans.propose(&steps(&["s1"])).is_none());
        assert_eq!(rig.plans.projection(), before);
        assert_eq!(rig.events.lock().unwrap().len(), events);
        assert_eq!(rig.plans.decide(&approve(&p)), Ok(()));
        let outcome = drive(&rig, &p, &[Call::Wake], Gate::Wake);
        rig.plans.close();
        check(&rig, &[outcome], None, "pending propose");
    }

    /// #733: `expire` of an id this registry never minted has no event behind
    /// any answer, so it fails closed instead of inventing an outcome.
    #[test]
    fn expire_of_an_unknown_plan_fails_closed() {
        let rig = new_rig();
        assert_eq!(
            rig.plans.expire("plan-9-00000000", Cause::Timeout),
            Resolution::NoHuman
        );
        let lost = rig.lost.lock().unwrap().clone();
        assert_eq!(
            lost,
            vec!["expire of unknown plan plan-9-00000000".to_string()]
        );
        assert!(rig.events.lock().unwrap().is_empty());
    }

    #[test]
    fn plan_ids_carry_a_per_process_nonce() {
        let (a, b) = (new_rig(), new_rig());
        let (pa, pb) = (
            a.plans.propose(&steps(&["s1"])).expect("open"),
            b.plans.propose(&steps(&["s1"])).expect("open"),
        );
        assert!(pa.plan_id.starts_with("plan-1-") && pa.plan_id.len() == "plan-1-".len() + 8);
        assert_ne!(
            pa.plan_id, pb.plan_id,
            "a restarted process does not reuse ids"
        );
        assert_eq!(pa.plan_hash, plan_hash(&pa.plan_id, &steps(&["s1"])));
    }

    /// P1d-2 calls on an approved plan, for the enumerated extension.
    #[derive(Clone, Copy, Debug, PartialEq)]
    enum Act {
        Start,
        Fail,
        Retry,
        CancelStep,
        CancelPlan,
        Close,
        TakeNotes,
    }

    /// An independent model of the plan table (T5-T10) and the five note rules.
    #[derive(Default)]
    struct Oracle {
        ended: bool,
        closed: bool,
        s1: &'static str,
        notes: Vec<&'static str>,
        delivered: Vec<&'static str>,
        /// The plan ended by close (or never by T9).
        closed_first: bool,
    }

    impl Oracle {
        /// `true` when the call is accepted.
        fn apply(&mut self, act: Act) -> bool {
            let active = !self.ended;
            match act {
                Act::Start if active && matches!(self.s1, "approved" | "retry_requested") => {
                    self.s1 = "started";
                }
                Act::Fail if active && self.s1 == "started" => self.s1 = "failed",
                Act::Retry if active && self.s1 == "failed" => {
                    self.s1 = "retry_requested";
                    self.notes.push("retry");
                }
                Act::CancelStep if active && !matches!(self.s1, "done" | "cancelled") => {
                    self.s1 = "cancelled";
                    self.notes.push("cancel_step");
                }
                Act::CancelPlan if active => {
                    self.ended = true;
                    self.notes.retain(|n| *n == "cancel_plan");
                    self.notes.push("cancel_plan");
                }
                Act::Close => {
                    self.closed_first |= !self.ended;
                    self.closed = true;
                    self.ended = true;
                }
                Act::TakeNotes => self.delivered.append(&mut self.notes),
                _ => return false,
            }
            true
        }
    }

    fn note_kind(note: &Note) -> &'static str {
        match (&note.step_id, note.retry) {
            (Some(_), true) => "retry",
            (Some(_), false) => "cancel_step",
            (None, _) => "cancel_plan",
        }
    }

    fn plan_note(plan_id: &str) -> Note {
        Note {
            plan_id: plan_id.into(),
            step_id: None,
            retry: false,
        }
    }

    /// The enumerated extension (P1d-2): every ordering of every subset of the
    /// Active-plan calls agrees with the oracle on each result, the step
    /// statuses, the events and the notes; nothing follows close; a T9 plan
    /// note is never dropped; teardown discards exactly what is left.
    #[test]
    fn every_execution_ordering_matches_the_plan_table_and_note_rules() {
        let calls = [
            Act::Start,
            Act::Fail,
            Act::Retry,
            Act::CancelStep,
            Act::CancelPlan,
            Act::Close,
            Act::TakeNotes,
        ];
        let orderings = arrangements_of(&calls);
        assert_eq!(orderings.len(), 13700, "1+7+42+210+840+2520+5040+5040");
        for ordering in &orderings {
            let rig = new_rig();
            let p = rig.plans.propose(&steps(&["s1", "s2"])).expect("open");
            let both = answer(&p, &serde_json::json!({"s1": "approve", "s2": "approve"}));
            assert_eq!(rig.plans.decide(&both), Ok(()));
            let mut oracle = Oracle {
                s1: "approved",
                ..Oracle::default()
            };
            let mut closed_at = None;
            for &act in ordering {
                let decision = |kind: &str, step: bool| {
                    let mut body = serde_json::json!({"plan_id": p.plan_id, "decision": kind});
                    if step {
                        body["step_id"] = Value::from("s1");
                    }
                    rig.plans.decide(&frame(&body))
                };
                let accepted = match act {
                    Act::Start => rig.plans.step("s1", StepUpdate::Started).is_ok(),
                    Act::Fail => rig.plans.step("s1", StepUpdate::Failed).is_ok(),
                    Act::Retry => decision("retry", true).is_ok(),
                    Act::CancelStep => decision("cancel", true).is_ok(),
                    Act::CancelPlan => decision("cancel", false).is_ok(),
                    Act::Close => {
                        rig.plans.close();
                        closed_at.get_or_insert(rig.events.lock().unwrap().len());
                        true
                    }
                    Act::TakeNotes => {
                        let kinds: Vec<_> = rig.plans.take_notes().iter().map(note_kind).collect();
                        let expected = oracle.notes.clone();
                        assert_eq!(kinds, expected, "{ordering:?}");
                        true
                    }
                };
                assert_eq!(accepted, oracle.apply(act), "{act:?} in {ordering:?}");
                let statuses = rig.plans.step_statuses();
                if !oracle.ended {
                    assert_eq!(statuses.expect("active")[0].1, oracle.s1, "{ordering:?}");
                }
            }
            rig.plans.close();
            closed_at.get_or_insert(rig.events.lock().unwrap().len());
            let left = oracle.notes.len();
            assert_eq!(rig.plans.discard_notes(), left, "rule 4: {ordering:?}");
            // A T9 the registry accepted always reaches the model or the teardown count.
            if oracle.ended && !oracle.closed_first {
                let notes = oracle.delivered.iter().chain(&oracle.notes);
                assert_eq!(
                    notes.filter(|n| **n == "cancel_plan").count(),
                    1,
                    "{ordering:?}"
                );
            }
            let events = rig.events.lock().unwrap().clone();
            assert_eq!(
                events.len(),
                closed_at.expect("closed"),
                "(d) nothing after close: {ordering:?}"
            );
            let terminal = events.iter().filter(|e| is_terminal(e, &p.plan_id)).count();
            assert_eq!(terminal, 1, "(f) {ordering:?}");
            // Replay: the per-step events rebuild the last status of s1.
            let replayed = events.iter().rev().find_map(|e| match e {
                Event::PlanProgress {
                    step_id: Some(s),
                    status,
                    ..
                } if s == "s1" => Some(status.clone()),
                _ => None,
            });
            assert_eq!(
                replayed.as_deref().unwrap_or("approved"),
                oracle.s1,
                "(c) {ordering:?}"
            );
        }
    }

    fn arrangements_of(calls: &[Act]) -> Vec<Vec<Act>> {
        let mut out = vec![Vec::new()];
        for (at, &call) in calls.iter().enumerate() {
            let rest: Vec<Act> = calls
                .iter()
                .enumerate()
                .filter(|&(i, _)| i != at)
                .map(|(_, &c)| c)
                .collect();
            for tail in arrangements_of(&rest) {
                let mut ordering = vec![call];
                ordering.extend(tail);
                out.push(ordering);
            }
        }
        out
    }

    /// REQUIRED case 1 (mutant M-P23): a T9 while a turn still runs, then the
    /// reader closes: the plan note is still delivered (close keeps the queue).
    #[test]
    fn case_1_close_keeps_the_plan_note_for_the_running_turn() {
        let rig = new_rig();
        let p = rig.plans.propose(&steps(&["s1", "s2"])).expect("open");
        assert_eq!(rig.plans.decide(&approve(&p)), Ok(()));
        assert_eq!(rig.plans.decide(&cancel_plan(&p.plan_id)), Ok(()));
        rig.plans.close();
        let notes = rig.plans.take_notes();
        assert_eq!(notes, vec![plan_note(&p.plan_id)]);
        assert_eq!(rig.plans.discard_notes(), 0);
    }

    /// REQUIRED case 6: retry s1, close with a turn running: the note is
    /// delivered, the plan is finished, and `plan_step` is refused with no event.
    #[test]
    fn case_6_a_retry_note_survives_close_but_the_step_cannot_run() {
        let rig = new_rig();
        let p = rig.plans.propose(&steps(&["s1", "s2"])).expect("open");
        assert_eq!(rig.plans.decide(&approve(&p)), Ok(()));
        assert_eq!(rig.plans.step("s1", StepUpdate::Started), Ok(()));
        assert_eq!(rig.plans.step("s1", StepUpdate::Failed), Ok(()));
        let retry =
            frame(&serde_json::json!({"plan_id": p.plan_id, "step_id": "s1", "decision": "retry"}));
        assert_eq!(rig.plans.decide(&retry), Ok(()));
        rig.plans.close();
        let notes = rig.plans.take_notes();
        assert_eq!(
            notes,
            vec![Note {
                plan_id: p.plan_id.clone(),
                step_id: Some("s1".into()),
                retry: true
            }]
        );
        let events = rig.events.lock().unwrap().len();
        assert!(rig.plans.step("s1", StepUpdate::Started).is_err());
        assert_eq!(
            rig.events.lock().unwrap().len(),
            events,
            "refused: no event"
        );
    }

    /// B11, B12: invalid step transitions are refused with no event, and every
    /// `plan_step` without an executing plan or on an unknown step is an error.
    #[test]
    fn b11_b12_invalid_step_transitions_change_nothing() {
        let rig = new_rig();
        assert!(
            rig.plans.step("s1", StepUpdate::Started).is_err(),
            "no plan"
        );
        let p = rig.plans.propose(&steps(&["s1", "s2"])).expect("open");
        assert!(
            rig.plans.step("s1", StepUpdate::Started).is_err(),
            "still proposed"
        );
        assert_eq!(rig.plans.decide(&approve(&p)), Ok(()));
        let before = rig.events.lock().unwrap().len();
        for (step, update) in [
            ("s9", StepUpdate::Started),
            ("s2", StepUpdate::Started),
            ("s1", StepUpdate::Done),
            ("s1", StepUpdate::Failed),
        ] {
            assert!(rig.plans.step(step, update).is_err(), "{step} {update:?}");
        }
        assert_eq!(rig.events.lock().unwrap().len(), before);
        assert_eq!(rig.plans.step("s1", StepUpdate::Started), Ok(()));
        assert_eq!(rig.plans.step("s1", StepUpdate::Done), Ok(()));
        assert!(
            rig.plans.step("s1", StepUpdate::Started).is_err(),
            "done is terminal"
        );
        let cancel = frame(
            &serde_json::json!({"plan_id": p.plan_id, "step_id": "s1", "decision": "cancel"}),
        );
        assert_eq!(
            rig.plans.decide(&cancel),
            Err(RejectReason::InvalidTransition)
        );
        rig.plans.close();
        assert!(
            rig.plans.step("s1", StepUpdate::Started).is_err(),
            "after close"
        );
    }

    /// B15 and B17 (rules 1 and 2): a superseded plan's step notes are dropped
    /// and logged; a T9 replaces its step notes with exactly one plan note.
    #[test]
    fn b15_b17_supersede_drops_step_notes_and_t9_keeps_one_plan_note() {
        let rig = new_rig();
        let p = rig.plans.propose(&steps(&["s1", "s2"])).expect("open");
        let both = answer(&p, &serde_json::json!({"s1": "approve", "s2": "approve"}));
        assert_eq!(rig.plans.decide(&both), Ok(()));
        let cancel = |id: &str, step: &str| {
            frame(&serde_json::json!({"plan_id": id, "step_id": step, "decision": "cancel"}))
        };
        assert_eq!(rig.plans.decide(&cancel(&p.plan_id, "s1")), Ok(()));
        let next = rig.plans.propose(&steps(&["s1", "s2"])).expect("open");
        assert_eq!(rig.plans.take_notes(), Vec::<Note>::new(), "rule 1");
        let logs = rig.logs.lock().unwrap().clone();
        assert_eq!(
            logs,
            vec![format!("chela: 1 plan note(s) of {} superseded", p.plan_id)]
        );
        assert_eq!(rig.plans.decide(&both_of(&next)), Ok(()));
        assert_eq!(rig.plans.decide(&cancel(&next.plan_id, "s1")), Ok(()));
        assert_eq!(rig.plans.decide(&cancel(&next.plan_id, "s2")), Ok(()));
        assert_eq!(rig.plans.decide(&cancel_plan(&next.plan_id)), Ok(()));
        assert_eq!(
            rig.plans.take_notes(),
            vec![plan_note(&next.plan_id)],
            "rule 2"
        );
    }

    /// B24: approve, then T9 before the gate wakes. The gate still reads the
    /// recorded approval, and the plan note is queued for after the batch.
    #[test]
    fn b24_approve_then_t9_before_the_wake_returns_approved_and_queues_the_note() {
        let rig = new_rig();
        let p = rig.plans.propose(&steps(&["s1", "s2"])).expect("open");
        assert_eq!(rig.plans.decide(&approve(&p)), Ok(()));
        assert_eq!(rig.plans.decide(&cancel_plan(&p.plan_id)), Ok(()));
        assert_eq!(p.wake.try_recv(), Ok(approved_s1()));
        assert_eq!(rig.plans.take_notes(), vec![plan_note(&p.plan_id)]);
    }

    fn both_of(p: &Proposed) -> Map<String, Value> {
        answer(p, &serde_json::json!({"s1": "approve", "s2": "approve"}))
    }

    #[derive(Clone, Default)]
    struct Shared(Arc<Mutex<Vec<u8>>>);

    impl std::io::Write for Shared {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(buf);
            Ok(buf.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    /// A real emitter: stdout over a shared buffer, or a temp session dir
    /// whose failure hook records that it ran.
    struct Real {
        emitter: StreamEmitter,
        out: Shared,
        dir: Option<std::path::PathBuf>,
        hook_ran: Arc<AtomicBool>,
    }

    impl Real {
        fn failed_closed(&self) -> bool {
            match self.dir {
                Some(_) => self.emitter.spool_failed() && self.hook_ran.load(Ordering::SeqCst),
                None => self.emitter.delivery_failed(),
            }
        }
    }

    impl Drop for Real {
        fn drop(&mut self) {
            if let Some(dir) = &self.dir {
                let _ = std::fs::remove_dir_all(dir);
            }
        }
    }

    fn real_emitter(session_dir: bool, name: &str) -> Real {
        let (out, hook_ran) = (Shared::default(), Arc::new(AtomicBool::new(false)));
        if !session_dir {
            let emitter = StreamEmitter::new(Box::new(out.clone()), "t");
            return Real {
                emitter,
                out,
                dir: None,
                hook_ran,
            };
        }
        let dir = std::env::temp_dir().join(format!("chela-plans-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let emitter = StreamEmitter::session_spool(&dir, None, "t").expect("spool");
        let ran = hook_ran.clone();
        emitter.set_spool_failure_hook(Box::new(move || ran.store(true, Ordering::SeqCst)));
        Real {
            emitter,
            out,
            dir: Some(dir),
            hook_ran,
        }
    }

    fn real_plans(emitter: &StreamEmitter) -> (Plans, Log) {
        let diag: Log = Arc::default();
        let lines = diag.clone();
        let sink = emitter.plan_event_sink(Box::new(move |line| {
            lines.lock().unwrap().push(line.into())
        }));
        (Plans::new(sink), diag)
    }

    fn seam_name(seam: &'static std::thread::LocalKey<std::cell::Cell<bool>>) -> &'static str {
        if std::ptr::eq(seam, &PANIC_SPOOL_WRITE) {
            "spool"
        } else {
            "emit"
        }
    }

    /// Case 5 (M-P24): a panicking emit takes the delivery-failure path in
    /// both modes, and the gate still gets the recorded resolution. The
    /// session-dir variant also panics with the emitter lock held.
    #[test]
    fn case_5_a_lost_plan_event_fails_the_session_closed() {
        for (session_dir, seam) in [
            (false, &PANIC_PLAN_EMIT),
            (true, &PANIC_PLAN_EMIT),
            (true, &PANIC_SPOOL_WRITE),
        ] {
            let real = real_emitter(session_dir, &format!("case5-{}", seam_name(seam)));
            let (plans, diag) = real_plans(&real.emitter);
            let p = plans.propose(&steps(&["s1", "s2"])).expect("open");
            assert!(!real.failed_closed());
            seam.with(|armed| armed.set(true));
            assert_eq!(plans.decide(&approve(&p)), Ok(()));
            plans.close();
            assert_eq!(p.wake.try_recv(), Ok(approved_s1()), "no expire needed");
            assert!(real.failed_closed(), "session_dir={session_dir}");
            let lines = diag.lock().unwrap().clone();
            assert_eq!(lines.len(), 1, "{lines:?}");
            assert!(
                lines[0].contains(&format!("plan_resolved {} approved", p.plan_id)),
                "{lines:?}"
            );
            assert!(!lines[0].contains("do s1"), "ids only, never a title");
        }
    }

    /// M-P25: a panic between record and emit poisons the registry; the next
    /// lock fails closed once, names the lost transition, and the registry
    /// still closes and answers `expire` with the recorded resolution.
    #[test]
    fn a_poisoned_registry_fails_closed_once_and_keeps_working() {
        for session_dir in [false, true] {
            let real = real_emitter(session_dir, "poison");
            let (plans, diag) = real_plans(&real.emitter);
            let p = plans.propose(&steps(&["s1", "s2"])).expect("open");
            PANIC_PLAN_RECORD.with(|armed| armed.set(true));
            let panicked = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                plans.decide(&approve(&p))
            }));
            assert!(panicked.is_err());
            assert!(!real.failed_closed(), "not yet observed");
            plans.close();
            assert!(real.failed_closed(), "session_dir={session_dir}");
            assert_eq!(plans.expire(&p.plan_id, Cause::Timeout), approved_s1());
            let lines = diag.lock().unwrap().clone();
            assert_eq!(lines.len(), 1, "fires once: {lines:?}");
            assert!(
                lines[0].contains(&format!("plan_resolved {} approved", p.plan_id)),
                "{lines:?}"
            );
        }
    }

    /// M-P21: the production sink inside a transition never takes `Plans`
    /// (a re-lock would hang or panic); 5 s watchdog, no lost-event line.
    #[test]
    fn the_production_sink_never_takes_the_registry() {
        let real = real_emitter(false, "m21");
        let (plans, diag) = real_plans(&real.emitter);
        let out = real.out.clone();
        let (done, finished) = mpsc::channel();
        std::thread::spawn(move || {
            let p = plans.propose(&steps(&["s1", "s2"])).expect("open");
            let _ = done.send(plans.decide(&approve(&p)));
            plans.close();
        });
        assert_eq!(
            finished.recv_timeout(std::time::Duration::from_secs(5)),
            Ok(Ok(()))
        );
        assert!(diag.lock().unwrap().is_empty());
        let text = String::from_utf8(out.0.lock().unwrap().clone()).expect("utf8");
        for kind in ["plan_proposed", "plan_resolved"] {
            assert!(text.contains(&format!("\"type\":\"{kind}\"")), "{text}");
        }
    }
}
