//! chela#34: the `plan` snapshot event. A client that shows the agent's plan as a step
//! checklist gets the whole list every time it changes, a `revision` that only goes up, and
//! a final state at every turn end. This module holds the per-session state (revision, the
//! latest snapshot, the task and turn it belongs to); the emitter calls it so every
//! `turn_end` site closes open steps by construction. It also stamps `tool_call.step_id`
//! and turns a step the model reported through `plan_step` into an explicit status
//! (`plan_step_status`), which the inferred statuses no longer overwrite.

use std::borrow::Cow;
use std::sync::PoisonError;

use serde::Serialize;

use crate::{Event, StreamEmitter};

/// Wire schema version of the `plan` event.
pub const PLAN_SCHEMA: u32 = 1;
/// Steps beyond this are dropped and the event carries `truncated: true`.
pub const MAX_PLAN_STEPS: usize = 20;
/// Titles are cut to this many characters.
pub const MAX_STEP_TITLE_CHARS: usize = 120;
/// Stop reasons of a turn that ended without a failure; any other value closes open steps
/// as `failed`.
const CLEAN_STOPS: [&str; 3] = ["done", "assistant_stopped", "duplicate_skipped"];

/// The closed set of step statuses on the wire.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum StepStatus {
    Pending,
    InProgress,
    Done,
    Failed,
    Skipped,
}

impl StepStatus {
    fn is_open(self) -> bool {
        matches!(self, Self::Pending | Self::InProgress)
    }
}

/// One step of a `plan` snapshot.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct PlanStepWire {
    pub id: String,
    pub title: String,
    pub status: StepStatus,
}

struct Latest {
    steps: Vec<PlanStepWire>,
    truncated: bool,
    task: Option<u32>,
    /// The turn current when this snapshot was emitted; a replay repeats it.
    turn: u32,
}

/// Per-session plan state, shared by every clone of the emitter.
#[derive(Default)]
pub(crate) struct PlanState {
    revision: u64,
    task: Option<u32>,
    turn: u32,
    latest: Option<Latest>,
    /// A `task_start` or a `turn_start` has been seen; nothing is emitted before the first.
    /// A `turn_start` opens it too, as a fallback for a stream with no `task_start`
    /// (`--session-dir` mode emits one per prompt since chela#417).
    started: bool,
    /// The last `turn_end` closed the plan; nothing is emitted until the next `turn_start`.
    closed: bool,
    /// The latest offer made before any `task_start` (a restored plan); emitted at the first
    /// `turn_start`, so it is not lost.
    deferred: Option<(Vec<PlanStepWire>, bool)>,
    /// chela#417: a `task_start` held until the prompt's first `turn_start`.
    pending_task_start: Option<Event>,
    /// chela#34 Design B: statuses the model reported, as `(id, title, status)`; a status
    /// holds while the step still has that id and title.
    explicit: Vec<(String, String, StepStatus)>,
    /// The latest `plan_proposed` as `(plan_id, [(step id, title)])`, to find the title of a
    /// step a `plan_progress` names.
    proposed: Option<(String, Vec<(String, String)>)>,
}

/// The step status a `plan_progress` status stands for; any other value says nothing about
/// one step.
fn reported_status(status: &str) -> Option<StepStatus> {
    match status {
        "started" => Some(StepStatus::InProgress),
        "done" => Some(StepStatus::Done),
        "failed" => Some(StepStatus::Failed),
        "retry_requested" => Some(StepStatus::Pending),
        _ => None,
    }
}

/// Lay the reported statuses over `steps`. A reported status that is still open yields to an
/// inferred `done`; a reported `done`, `failed` or `skipped` always holds. A report whose id
/// or title no longer matches a step is dropped.
fn apply_explicit(explicit: &mut Vec<(String, String, StepStatus)>, steps: &mut [PlanStepWire]) {
    explicit.retain(|(id, title, _)| steps.iter().any(|s| &s.id == id && &s.title == title));
    explicit.retain(|(id, _, status)| {
        let step = steps.iter_mut().find(|s| &s.id == id);
        match step {
            Some(s) if status.is_open() && s.status == StepStatus::Done => false,
            Some(s) => {
                s.status = *status;
                true
            }
            None => false,
        }
    });
}

impl PlanState {
    fn event(&self, replay: bool) -> Option<Event> {
        let latest = self.latest.as_ref()?;
        Some(Event::Plan {
            schema: PLAN_SCHEMA,
            revision: self.revision,
            task: latest.task,
            turn: latest.turn,
            steps: latest.steps.clone(),
            truncated: latest.truncated,
            replay,
        })
    }
}

/// A title as it may appear on the wire: one control and bidi free line with credential
/// shapes masked, cut to [`MAX_STEP_TITLE_CHARS`] characters. A caller redacts known secret
/// values first; this cut comes after that redaction.
fn clean_title(title: &str, number: usize) -> String {
    let line = crate::scrub::scrub_one_line(title);
    let cut: String = line.trim().chars().take(MAX_STEP_TITLE_CHARS).collect();
    if cut.is_empty() {
        format!("Step {number}")
    } else {
        cut
    }
}

impl StreamEmitter {
    fn plan_state(&self) -> std::sync::MutexGuard<'_, PlanState> {
        self.plan.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Offer the current plan as `(title, status)` pairs in order. Emits a `plan` event with
    /// the next revision when the steps, the truncation flag or the owning task differ from
    /// the latest snapshot; nothing otherwise. An empty plan is emitted only to replace a
    /// non-empty one. Ids are `s1`, `s2`, ... by position.
    pub fn plan_snapshot(&self, items: Vec<(String, StepStatus)>) {
        let mut state = self.plan_state();
        let truncated = items.len() > MAX_PLAN_STEPS;
        let steps: Vec<PlanStepWire> = items
            .into_iter()
            .take(MAX_PLAN_STEPS)
            .enumerate()
            .map(|(i, (title, status))| PlanStepWire {
                id: format!("s{}", i + 1),
                title: clean_title(&title, i + 1),
                status,
            })
            .collect();
        if !state.started {
            state.deferred = Some((steps, truncated));
            return;
        }
        if state.closed {
            return;
        }
        self.plan_commit(&mut state, steps, truncated);
    }

    /// Advance the displayed plan for a live agent phase intent, ahead of task-state replay.
    pub fn plan_phase_step(&self, step: u32) {
        let mut state = self.plan_state();
        let Some(latest) = state.latest.as_ref() else {
            return;
        };
        if state.closed || latest.task != state.task {
            return;
        }
        let mut steps = latest.steps.clone();
        let truncated = latest.truncated;
        for (index, item) in steps.iter_mut().enumerate() {
            item.status = match (index as u32 + 1).cmp(&step) {
                std::cmp::Ordering::Less => StepStatus::Done,
                std::cmp::Ordering::Equal => StepStatus::InProgress,
                std::cmp::Ordering::Greater => StepStatus::Pending,
            };
        }
        self.plan_commit(&mut state, steps, truncated);
    }

    /// Record `steps` as the latest snapshot and emit it with the next revision, unless it
    /// equals the latest one (same steps, flag and task).
    fn plan_commit(&self, state: &mut PlanState, mut steps: Vec<PlanStepWire>, truncated: bool) {
        apply_explicit(&mut state.explicit, &mut steps);
        let same = match &state.latest {
            Some(l) => l.steps == steps && l.truncated == truncated && l.task == state.task,
            None => steps.is_empty(),
        };
        if same {
            return;
        }
        state.revision += 1;
        let (task, turn) = (state.task, state.turn);
        state.latest = Some(Latest {
            steps,
            truncated,
            task,
            turn,
        });
        if let Some(event) = state.event(false) {
            self.emit_lossy(&event);
        }
    }

    /// chela#34 Design B: the model reported `title`'s step as `status`. Matches the first
    /// step of the latest snapshot with that title; nothing when there is none, when the
    /// plan is closed, or when the step already has that status. Otherwise a new revision
    /// goes out as a `plan` snapshot, then a `plan_step_status` for the step.
    fn plan_report(&self, title: &str, status: StepStatus) {
        let mut state = self.plan_state();
        if state.closed {
            return;
        }
        let (turn, task) = (state.turn, state.task);
        let Some(latest) = state.latest.as_mut() else {
            return;
        };
        // The latest plan of an earlier task is history: a report never changes it.
        if latest.task != task {
            return;
        }
        // A title the snapshot repeats names no one step: the status stays inferred.
        if latest.steps.iter().filter(|s| s.title == title).count() != 1 {
            return;
        }
        let Some(step) = latest.steps.iter_mut().find(|s| s.title == title) else {
            return;
        };
        let (id, was) = (step.id.clone(), step.status);
        step.status = status;
        latest.turn = turn;
        state.explicit.retain(|(i, _, _)| *i != id);
        state.explicit.push((id.clone(), title.to_string(), status));
        if was == status {
            return;
        }
        state.revision += 1;
        if let Some(event) = state.event(false) {
            self.emit_lossy(&event);
        }
        self.emit_lossy(&Event::PlanStepStatus {
            schema: PLAN_SCHEMA,
            revision: state.revision,
            task: state.task,
            turn,
            id,
            status,
            source: "reported",
        });
    }

    /// The id of the step in progress: what a `tool_call` emitted now belongs to. A closed
    /// plan has none (the turn-end close left no open step).
    fn plan_current_step(&self) -> Option<String> {
        let state = self.plan_state();
        let latest = state.latest.as_ref()?;
        if latest.task != state.task {
            return None;
        }
        let step = latest
            .steps
            .iter()
            .find(|s| s.status == StepStatus::InProgress)?;
        Some(step.id.clone())
    }

    /// `event` with `step_id` set when it is a `tool_call` that carries none and a step is
    /// in progress; any other event unchanged.
    pub(crate) fn plan_stamp<'a>(&self, event: &'a Event) -> Cow<'a, Event> {
        match event {
            Event::ToolCall {
                id,
                name,
                input,
                step_id: None,
            } => match self.plan_current_step() {
                Some(step) => Cow::Owned(Event::ToolCall {
                    id: id.clone(),
                    name: name.clone(),
                    input: input.clone(),
                    step_id: Some(step),
                }),
                None => Cow::Borrowed(event),
            },
            _ => Cow::Borrowed(event),
        }
    }

    /// Re-emit the latest snapshot unchanged (same revision) with `replay: true`, for a
    /// client that just attached. Nothing when no plan was emitted yet.
    pub fn replay_plan(&self) {
        let state = self.plan_state();
        if let Some(event) = state.event(true) {
            self.emit_lossy(&event);
        }
    }

    /// chela#417: hold a `task_start` and emit it right before the next `turn_start`, once.
    /// A prompt that never reaches a turn (a duplicate, a goal-load refusal, a failure
    /// before the first iteration) so emits none; a held one is replaced by the next call.
    pub fn defer_task_start(&self, event: Event) {
        self.plan_state().pending_task_start = Some(event);
    }

    /// chela#417: drop a held `task_start` the prompt's turn never used.
    pub fn discard_deferred_task_start(&self) {
        self.plan_state().pending_task_start = None;
    }

    /// Called for every event before it is written: keeps the task and turn the plan belongs
    /// to, and closes open steps right before a `turn_end` (the validator allows only
    /// `task_end` and `process_end` after it).
    pub(crate) fn plan_observe(&self, event: &Event) {
        match event {
            Event::TaskStart { task_number, .. } => {
                let mut state = self.plan_state();
                state.task = Some(*task_number);
                state.started = true;
                // A reported status belongs to its task's plan.
                state.explicit.clear();
                state.proposed = None;
            }
            Event::TurnStart { turn } => {
                let pending = self.plan_state().pending_task_start.take();
                if let Some(task_start) = pending {
                    self.emit_lossy(&task_start);
                }
                let mut state = self.plan_state();
                state.turn = *turn;
                state.closed = false;
                if let Some((steps, truncated)) = state.deferred.take() {
                    self.plan_commit(&mut state, steps, truncated);
                }
                state.started = true;
            }
            Event::TurnEnd { stop_reason, .. } => self.plan_close(stop_reason),
            Event::PlanProposed { plan_id, steps, .. } => {
                let steps = steps
                    .iter()
                    .map(|s| (s.id.clone(), clean_title(&s.title, 0)))
                    .collect();
                let mut state = self.plan_state();
                // A new plan starts without the statuses reported for the last one.
                state.explicit.clear();
                state.proposed = Some((plan_id.clone(), steps));
            }
            Event::PlanProgress {
                plan_id,
                step_id: Some(step_id),
                status,
            } => {
                let title = match &self.plan_state().proposed {
                    Some((id, steps)) if id == plan_id => steps
                        .iter()
                        .find(|(s, _)| s == step_id)
                        .map(|(_, title)| title.clone())
                        // A title the proposal repeats names no one step.
                        .filter(|t| steps.iter().filter(|(_, other)| other == t).count() == 1),
                    _ => None,
                };
                if let (Some(title), Some(status)) = (title, reported_status(status)) {
                    self.plan_report(&title, status);
                }
            }
            _ => {}
        }
    }

    fn plan_close(&self, stop_reason: &str) {
        let mut state = self.plan_state();
        let to = if CLEAN_STOPS.contains(&stop_reason) {
            StepStatus::Skipped
        } else {
            StepStatus::Failed
        };
        state.closed = true;
        // The close settles every open step, so an open report must not come back.
        state.explicit.retain(|(_, _, s)| !s.is_open());
        let turn = state.turn;
        let mut changed = false;
        if let Some(latest) = state.latest.as_mut() {
            latest.turn = turn;
            for step in latest.steps.iter_mut().filter(|s| s.status.is_open()) {
                step.status = to;
                changed = true;
            }
        }
        if !changed {
            return;
        }
        state.revision += 1;
        if let Some(event) = state.event(false) {
            self.emit_lossy(&event);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::StepStatus::{Done, Failed, InProgress, Pending, Skipped};
    use super::*;
    use std::sync::{Arc, Mutex};

    #[derive(Clone, Default)]
    struct Capture(Arc<Mutex<Vec<u8>>>);
    impl std::io::Write for Capture {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(buf);
            Ok(buf.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    impl Capture {
        fn events(&self) -> Vec<serde_json::Value> {
            String::from_utf8(self.0.lock().unwrap().clone())
                .unwrap()
                .lines()
                .map(|l| serde_json::from_str(l).unwrap())
                .collect()
        }
        fn plans(&self) -> Vec<serde_json::Value> {
            self.events()
                .into_iter()
                .filter(|e| e["type"] == "plan")
                .collect()
        }
    }

    fn fresh() -> (StreamEmitter, Capture) {
        let sink = Capture::default();
        (StreamEmitter::new(Box::new(sink.clone()), "t"), sink)
    }

    fn held_task_start(n: u32) -> Event {
        Event::TaskStart {
            task_number: n,
            prompt: None,
            prompt_truncated: false,
            model: Some("m".into()),
            wake_source: None,
        }
    }

    fn kinds(sink: &Capture) -> Vec<String> {
        sink.events()
            .iter()
            .map(|e| e["type"].as_str().unwrap().to_string())
            .collect()
    }

    /// chela#417: a held task_start is written right before the first turn_start, once,
    /// and a plan offered before it carries the task.
    #[test]
    fn a_held_task_start_goes_out_right_before_the_first_turn_start() {
        let (emitter, sink) = fresh();
        emitter.defer_task_start(held_task_start(4));
        assert!(sink.events().is_empty(), "nothing before the turn opens");
        emitter.plan_snapshot(vec![("a".into(), Pending)]);
        emitter.emit_lossy(&Event::TurnStart { turn: 1 });
        emitter.emit_lossy(&Event::TurnStart { turn: 2 });
        assert_eq!(
            kinds(&sink),
            ["task_start", "plan", "turn_start", "turn_start"]
        );
        assert_eq!(sink.plans()[0]["task"], 4);
    }

    /// chela#417: a prompt that never opens a turn (duplicate, goal-load refusal, an
    /// error before the first iteration) emits error + turn_end and no task_start, and
    /// the held one does not leak into the next prompt.
    #[test]
    fn a_prompt_that_never_opens_a_turn_emits_no_task_start() {
        let (emitter, sink) = fresh();
        emitter.defer_task_start(held_task_start(1));
        emitter.emit_lossy(&Event::Error {
            code: "turn_error".into(),
            fatal: false,
            message: "goal load failed".into(),
            class: None,
        });
        emitter.emit_lossy(&Event::TurnEnd {
            stop_reason: "error".into(),
            cost_usd: None,
            context_exhausted: false,
            usage: None,
        });
        emitter.discard_deferred_task_start();
        emitter.defer_task_start(held_task_start(1));
        emitter.emit_lossy(&Event::TurnStart { turn: 1 });
        assert_eq!(
            kinds(&sink),
            ["error", "turn_end", "task_start", "turn_start"]
        );
    }

    /// An emitter inside a session: task 1, turn 1 started.
    fn live() -> (StreamEmitter, Capture) {
        let (emitter, sink) = fresh();
        task_start(&emitter, 1);
        emitter.emit_lossy(&Event::TurnStart { turn: 1 });
        (emitter, sink)
    }

    fn items(list: &[(&str, StepStatus)]) -> Vec<(String, StepStatus)> {
        list.iter().map(|(t, s)| ((*t).to_string(), *s)).collect()
    }

    fn turn_end(reason: &str) -> Event {
        Event::TurnEnd {
            stop_reason: reason.into(),
            cost_usd: None,
            context_exhausted: false,
            usage: None,
        }
    }

    /// The exact wire shape: schema, revision, task null before any task, turn, steps.
    #[test]
    fn plan_wire_shape() {
        let (emitter, sink) = live();
        emitter.plan_snapshot(items(&[("Read", InProgress), ("Edit", Pending)]));
        assert_eq!(
            sink.plans()[0]["steps"],
            serde_json::json!([
                {"id": "s1", "title": "Read", "status": "in_progress"},
                {"id": "s2", "title": "Edit", "status": "pending"},
            ])
        );
        let e = &sink.plans()[0];
        assert_eq!(e["schema"], 1);
        assert_eq!(e["revision"], 1);
        assert_eq!((e["task"].as_u64(), e["turn"].as_u64()), (Some(1), Some(1)));
        assert!(e.get("truncated").is_none() && e.get("replay").is_none());
    }

    /// Revision rises on every change and never on an unchanged offer.
    #[test]
    fn revision_is_monotone_and_unchanged_offers_emit_nothing() {
        let (emitter, sink) = live();
        emitter.plan_snapshot(items(&[("a", Pending)]));
        emitter.plan_snapshot(items(&[("a", Pending)]));
        emitter.plan_snapshot(items(&[("a", InProgress)]));
        emitter.plan_snapshot(items(&[("a", InProgress)]));
        emitter.plan_snapshot(items(&[("a", Done)]));
        let revisions: Vec<u64> = sink
            .plans()
            .iter()
            .map(|e| e["revision"].as_u64().unwrap())
            .collect();
        assert_eq!(revisions, [1, 2, 3]);
    }

    /// An empty plan is emitted only to replace a non-empty one.
    #[test]
    fn empty_plan_only_replaces_a_plan() {
        let (emitter, sink) = live();
        emitter.plan_snapshot(vec![]);
        assert!(sink.plans().is_empty());
        emitter.plan_snapshot(items(&[("a", Pending)]));
        emitter.plan_snapshot(vec![]);
        assert_eq!(sink.plans().len(), 2);
        assert_eq!(sink.plans()[1]["steps"], serde_json::json!([]));
    }

    /// At most 20 steps, the rest dropped with `truncated: true`; titles cut at 120
    /// characters on a character boundary.
    #[test]
    fn caps_steps_and_titles() {
        let (emitter, sink) = live();
        let long = "é".repeat(300);
        let mut list: Vec<(String, StepStatus)> =
            (0..25).map(|i| (format!("step {i}"), Pending)).collect();
        list[0].0 = long;
        emitter.plan_snapshot(list);
        let e = &sink.plans()[0];
        assert_eq!(e["steps"].as_array().unwrap().len(), MAX_PLAN_STEPS);
        assert_eq!(e["steps"][19]["id"], "s20");
        assert_eq!(e["truncated"], true);
        let title = e["steps"][0]["title"].as_str().unwrap();
        assert_eq!(title.chars().count(), MAX_STEP_TITLE_CHARS);
        assert!(title.chars().all(|c| c == 'é'));
        // Exactly 20 is not truncated.
        let (emitter, sink) = live();
        emitter.plan_snapshot((0..20).map(|i| (format!("s{i}"), Pending)).collect());
        assert!(sink.plans()[0].get("truncated").is_none());
    }

    /// Titles are one plain line: control characters, newlines and bidi controls are gone,
    /// a credential shape is masked, and a title that ends up empty is named by position.
    #[test]
    fn titles_are_plain_masked_lines() {
        let (emitter, sink) = live();
        let canary = "sk-ant-api03-ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789abcdefghij";
        emitter.plan_snapshot(items(&[
            ("line one\nline two\t\u{0}\u{202e}x\u{200b}y", Pending),
            (&format!("use key {canary} now"), Pending),
            ("\n\u{200b} ", Pending),
        ]));
        let raw = String::from_utf8(sink.0.lock().unwrap().clone()).unwrap();
        assert!(!raw.contains(canary), "{raw}");
        let steps = sink.plans()[0]["steps"].clone();
        for step in steps.as_array().unwrap() {
            let title = step["title"].as_str().unwrap();
            assert!(
                title.chars().all(|c| !c.is_control()
                    && !matches!(c, '\u{200b}'..='\u{200f}' | '\u{202a}'..='\u{202e}')),
                "{title:?}"
            );
        }
        assert_eq!(steps[2]["title"], "Step 3");
    }

    fn task_start(emitter: &StreamEmitter, n: u32) {
        emitter.emit_lossy(&Event::TaskStart {
            task_number: n,
            prompt: None,
            prompt_truncated: false,
            model: None,
            wake_source: None,
        });
    }

    /// r2 item 1: after a `turn_end` nothing is emitted until the next `turn_start`, so a
    /// callback or state change that lands after the close cannot re-open the closed steps.
    #[test]
    fn nothing_after_turn_end_until_turn_start() {
        let (emitter, sink) = fresh();
        task_start(&emitter, 1);
        emitter.emit_lossy(&Event::TurnStart { turn: 1 });
        emitter.plan_snapshot(items(&[("a", InProgress), ("b", Pending)]));
        emitter.emit_lossy(&turn_end("done"));
        let before = sink.plans().len();
        emitter.plan_snapshot(items(&[("a", Done), ("b", InProgress)]));
        emitter.plan_snapshot(items(&[("a", Done), ("b", Done)]));
        assert_eq!(sink.plans().len(), before);
        assert_eq!(
            sink.plans().last().unwrap()["steps"][0]["status"],
            "skipped"
        );
        emitter.emit_lossy(&Event::TurnStart { turn: 2 });
        emitter.plan_snapshot(items(&[("a", Done), ("b", Done)]));
        assert_eq!(sink.plans().len(), before + 1);
    }

    /// r2 item 2: a plan offered before any `task_start` (a restored plan) is held, then
    /// emitted at the first `turn_start` with the task and turn set.
    #[test]
    fn plan_before_task_start_is_held_until_turn_start() {
        let (emitter, sink) = fresh();
        emitter.plan_snapshot(items(&[("a", Pending)]));
        emitter.plan_snapshot(items(&[("a", InProgress)]));
        assert!(sink.plans().is_empty());
        emitter.replay_plan();
        assert!(sink.plans().is_empty());
        task_start(&emitter, 1);
        assert!(sink.plans().is_empty());
        emitter.emit_lossy(&Event::TurnStart { turn: 1 });
        let plans = sink.plans();
        assert_eq!(plans.len(), 1);
        assert_eq!(
            (plans[0]["task"].as_u64(), plans[0]["turn"].as_u64()),
            (Some(1), Some(1))
        );
        assert_eq!(plans[0]["steps"][0]["status"], "in_progress");
        let types: Vec<String> = sink
            .events()
            .iter()
            .map(|e| e["type"].as_str().unwrap().to_string())
            .collect();
        assert_eq!(types, ["task_start", "plan", "turn_start"]);
    }

    /// r4: with no `task_start` at all (`--session-dir` mode), the first `turn_start` opens
    /// the gate: later offers go out at once with `task: null`, and `turn_end` closes them.
    #[test]
    fn no_task_start_turn_start_opens_the_gate() {
        let (emitter, sink) = fresh();
        emitter.emit_lossy(&Event::TurnStart { turn: 1 });
        emitter.plan_snapshot(items(&[("a", Pending)]));
        assert_eq!(sink.plans().len(), 1);
        emitter.plan_snapshot(items(&[("a", InProgress)]));
        assert_eq!(sink.plans().len(), 2);
        emitter.emit_lossy(&turn_end("done"));
        let plans = sink.plans();
        assert_eq!(plans.len(), 3);
        assert!(plans.iter().all(|p| p["task"].is_null()));
        assert_eq!(plans[2]["steps"][0]["status"], "skipped");
        assert_eq!(plans[2]["revision"], 3);
    }

    /// r2 item 4: a replay repeats the snapshot's own `turn`, not the turn current at replay.
    #[test]
    fn replay_carries_the_snapshot_turn() {
        let (emitter, sink) = fresh();
        task_start(&emitter, 1);
        emitter.emit_lossy(&Event::TurnStart { turn: 1 });
        emitter.plan_snapshot(items(&[("a", Done)]));
        emitter.emit_lossy(&Event::TurnStart { turn: 5 });
        emitter.replay_plan();
        let plans = sink.plans();
        assert_eq!(plans[0]["turn"], 1);
        assert_eq!(plans[1]["turn"], 1);
        assert_eq!(plans[1]["replay"], true);
    }

    /// `task` and `turn` come from the events that pass through the emitter.
    #[test]
    fn snapshot_carries_task_and_turn() {
        let (emitter, sink) = fresh();
        emitter.emit_lossy(&Event::TaskStart {
            task_number: 3,
            prompt: None,
            prompt_truncated: false,
            model: None,
            wake_source: None,
        });
        emitter.emit_lossy(&Event::TurnStart { turn: 4 });
        emitter.plan_snapshot(items(&[("a", Pending)]));
        let e = &sink.plans()[0];
        assert_eq!((e["task"].as_u64(), e["turn"].as_u64()), (Some(3), Some(4)));
    }

    /// A clean turn end closes open steps as `skipped`, an error or interrupt as `failed`,
    /// done steps stay done, and the closing snapshot comes BEFORE the `turn_end`.
    #[test]
    fn turn_end_closes_open_steps_before_turn_end() {
        for (reason, closed) in [
            ("done", Skipped),
            ("assistant_stopped", Skipped),
            ("duplicate_skipped", Skipped),
            ("error", Failed),
            ("interrupted", Failed),
            ("panic", Failed),
            ("done_failure", Failed),
            ("context_exhausted", Failed),
            ("something_new", Failed),
        ] {
            let (emitter, sink) = live();
            emitter.plan_snapshot(items(&[("a", Done), ("b", InProgress), ("c", Pending)]));
            emitter.emit_lossy(&turn_end(reason));
            let events = sink.events();
            let types: Vec<&str> = events.iter().map(|e| e["type"].as_str().unwrap()).collect();
            assert_eq!(
                types,
                ["task_start", "turn_start", "plan", "plan", "turn_end"],
                "{reason}"
            );
            let last = &events[3];
            assert_eq!(last["revision"], 2, "{reason}");
            let want = serde_json::to_value(closed).unwrap();
            assert_eq!(last["steps"][0]["status"], "done", "{reason}");
            assert_eq!(last["steps"][1]["status"], want, "{reason}");
            assert_eq!(last["steps"][2]["status"], want, "{reason}");
        }
    }

    /// Nothing is emitted at turn end when no step is open or no plan exists.
    #[test]
    fn turn_end_without_open_steps_emits_no_plan() {
        let (emitter, sink) = live();
        emitter.emit_lossy(&turn_end("done"));
        emitter.emit_lossy(&Event::TurnStart { turn: 2 });
        emitter.plan_snapshot(items(&[("a", Done)]));
        emitter.emit_lossy(&turn_end("done"));
        assert_eq!(sink.plans().len(), 1);
    }

    /// A plan that picks up again after a turn end gets a new, higher revision.
    #[test]
    fn plan_resumes_after_a_closed_turn() {
        let (emitter, sink) = live();
        emitter.plan_snapshot(items(&[("a", InProgress)]));
        emitter.emit_lossy(&turn_end("assistant_stopped"));
        emitter.emit_lossy(&Event::TurnStart { turn: 2 });
        emitter.plan_snapshot(items(&[("a", InProgress)]));
        let revisions: Vec<u64> = sink
            .plans()
            .iter()
            .map(|e| e["revision"].as_u64().unwrap())
            .collect();
        assert_eq!(revisions, [1, 2, 3]);
        assert_eq!(sink.plans()[2]["steps"][0]["status"], "in_progress");
    }

    /// Replay repeats the latest snapshot with the same revision and `replay: true`, and
    /// does not change the revision; with no plan it emits nothing.
    #[test]
    fn replay_repeats_the_latest_snapshot() {
        let (emitter, sink) = live();
        emitter.replay_plan();
        assert!(sink.plans().is_empty());
        emitter.plan_snapshot(items(&[("a", InProgress)]));
        emitter.replay_plan();
        emitter.replay_plan();
        emitter.plan_snapshot(items(&[("a", Done)]));
        let plans = sink.plans();
        assert_eq!(plans.len(), 4);
        for replay in &plans[1..3] {
            assert_eq!(replay["revision"], 1);
            assert_eq!(replay["replay"], true);
            assert_eq!(replay["steps"], plans[0]["steps"]);
        }
        assert_eq!(plans[3]["revision"], 2);
        assert!(plans[3].get("replay").is_none());
    }

    /// A plan title that reaches the wire unscrubbed (an `Event::Plan` built elsewhere) is
    /// scrubbed again by the emitter's final pass.
    #[test]
    fn wire_safe_scrubs_plan_titles_again() {
        let (emitter, sink) = fresh();
        let canary = "sk-ant-api03-ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789abcdefghij";
        emitter.emit_lossy(&Event::Plan {
            schema: PLAN_SCHEMA,
            revision: 1,
            task: Some(1),
            turn: 1,
            steps: vec![PlanStepWire {
                id: "s1".into(),
                title: format!("a\nb {canary}\u{202e}"),
                status: Pending,
            }],
            truncated: false,
            replay: false,
        });
        let raw = String::from_utf8(sink.0.lock().unwrap().clone()).unwrap();
        assert!(!raw.contains(canary) && !raw.contains('\u{202e}'), "{raw}");
        assert!(!sink.plans()[0]["steps"][0]["title"]
            .as_str()
            .unwrap()
            .contains('\n'));
    }

    /// The task is part of the content: the same steps under a new task are a new snapshot.
    #[test]
    fn same_steps_under_a_new_task_are_a_new_revision() {
        let (emitter, sink) = live();
        emitter.plan_snapshot(items(&[("a", Done)]));
        emitter.emit_lossy(&Event::TaskStart {
            task_number: 2,
            prompt: None,
            prompt_truncated: false,
            model: None,
            wake_source: None,
        });
        emitter.plan_snapshot(items(&[("a", Done)]));
        assert_eq!(sink.plans().len(), 2);
        assert_eq!(sink.plans()[1]["task"], 2);
    }

    /// The closed status set, and the fixture documented in docs/DESIGN.md, parse with the
    /// real types' names.
    #[test]
    fn status_set_is_closed() {
        let names: Vec<String> = [Pending, InProgress, Done, Failed, Skipped]
            .iter()
            .map(|s| {
                serde_json::to_value(s)
                    .unwrap()
                    .as_str()
                    .unwrap()
                    .to_string()
            })
            .collect();
        assert_eq!(
            names,
            ["pending", "in_progress", "done", "failed", "skipped"]
        );
    }

    /// The documented fixture (`tests/golden/plan_events.jsonl`, the input a client tests
    /// against) is byte-exactly what the emitter writes for this session, `ts` aside.
    #[test]
    fn fixture_matches_the_emitter() {
        let (emitter, sink) = fresh();
        emitter.emit_lossy(&Event::TaskStart {
            task_number: 1,
            prompt: None,
            prompt_truncated: false,
            model: None,
            wake_source: None,
        });
        emitter.emit_lossy(&Event::TurnStart { turn: 1 });
        emitter.plan_snapshot(items(&[
            ("Read the module", Pending),
            ("Change the parser", Pending),
            ("Run the tests", Pending),
        ]));
        emitter.plan_snapshot(items(&[
            ("Read the module", InProgress),
            ("Change the parser", Pending),
            ("Run the tests", Pending),
        ]));
        emitter.plan_snapshot(items(&[
            ("Read the module", Done),
            ("Change the parser", InProgress),
            ("Run the tests", Pending),
        ]));
        emitter.replay_plan();
        emitter.emit_lossy(&turn_end("interrupted"));
        let text = String::from_utf8(sink.0.lock().unwrap().clone()).unwrap();
        let normalized: String = text
            .lines()
            .map(|line| {
                let value: serde_json::Value = serde_json::from_str(line).unwrap();
                let ts = value["ts"].as_str().unwrap();
                format!("{}\n", line.replace(ts, "*"))
            })
            .collect();
        let fixture = include_str!("../tests/golden/plan_events.jsonl");
        assert_eq!(normalized, fixture);
        // Every line parses and the plan lines hold the documented fields only.
        for line in fixture.lines() {
            let value: serde_json::Value = serde_json::from_str(line).unwrap();
            if value["type"] == "plan" {
                let mut keys: Vec<&str> = value
                    .as_object()
                    .unwrap()
                    .keys()
                    .map(String::as_str)
                    .collect();
                keys.retain(|k| !["seq", "ts", "agent", "type"].contains(k));
                for key in keys {
                    assert!(
                        [
                            "schema",
                            "revision",
                            "task",
                            "turn",
                            "steps",
                            "truncated",
                            "replay"
                        ]
                        .contains(&key),
                        "{key}"
                    );
                }
            }
        }
    }
    fn tool_call(id: &str) -> Event {
        Event::ToolCall {
            id: id.into(),
            name: "bash".into(),
            input: "{}".into(),
            step_id: None,
        }
    }

    fn calls(sink: &Capture) -> Vec<serde_json::Value> {
        sink.events()
            .into_iter()
            .filter(|e| e["type"] == "tool_call")
            .collect()
    }

    fn statuses(sink: &Capture) -> Vec<serde_json::Value> {
        sink.events()
            .into_iter()
            .filter(|e| e["type"] == "plan_step_status")
            .collect()
    }

    fn proposed(emitter: &StreamEmitter, plan_id: &str, steps: &[(&str, &str)]) {
        emitter.emit_lossy(&Event::PlanProposed {
            plan_id: plan_id.into(),
            plan_hash: "ab".repeat(32),
            steps: steps
                .iter()
                .map(|(id, title)| crate::session_spool::plans::PlanStep {
                    id: (*id).into(),
                    title: (*title).into(),
                })
                .collect(),
        });
    }

    fn progress(emitter: &StreamEmitter, plan_id: &str, step: Option<&str>, status: &str) {
        emitter.emit_lossy(&Event::PlanProgress {
            plan_id: plan_id.into(),
            step_id: step.map(Into::into),
            status: status.into(),
        });
    }

    /// chela#34: a `tool_call` carries the id of the step in progress, and only then.
    #[test]
    fn tool_call_carries_the_step_in_progress() {
        let (emitter, sink) = live();
        emitter.emit_lossy(&tool_call("c0"));
        emitter.plan_snapshot(items(&[("a", Pending), ("b", Pending)]));
        emitter.emit_lossy(&tool_call("c1"));
        emitter.plan_snapshot(items(&[("a", InProgress), ("b", Pending)]));
        emitter.emit_lossy(&tool_call("c2"));
        emitter.plan_snapshot(items(&[("a", Done), ("b", InProgress)]));
        emitter.emit_lossy(&tool_call("c3"));
        emitter.plan_snapshot(items(&[("a", Done), ("b", Done)]));
        emitter.emit_lossy(&tool_call("c4"));
        let got = calls(&sink);
        assert_eq!(got.len(), 5);
        assert!(got[0].get("step_id").is_none(), "no plan yet");
        assert!(got[1].get("step_id").is_none(), "nothing in progress");
        assert_eq!(got[2]["step_id"], "s1");
        assert_eq!(got[3]["step_id"], "s2");
        assert!(got[4].get("step_id").is_none(), "every step is done");
    }

    /// The first step in plan order wins when two are in progress, a `step_id` already on
    /// the event is kept, and a closed plan stamps nothing.
    #[test]
    fn step_id_boundaries() {
        let (emitter, sink) = live();
        emitter.plan_snapshot(items(&[("a", Done), ("b", InProgress), ("c", InProgress)]));
        emitter.emit_lossy(&tool_call("c1"));
        emitter.emit_lossy(&Event::ToolCall {
            id: "c2".into(),
            name: "bash".into(),
            input: "{}".into(),
            step_id: Some("sX".into()),
        });
        emitter.emit_lossy(&turn_end("done"));
        emitter.emit_lossy(&tool_call("c3"));
        let got = calls(&sink);
        assert_eq!(got[0]["step_id"], "s2");
        assert_eq!(got[1]["step_id"], "sX");
        assert!(got[2].get("step_id").is_none());
    }

    /// A replay does not stamp or change anything about later calls; a step shown in a
    /// replayed snapshot is the step later calls belong to.
    #[test]
    fn step_id_follows_the_latest_snapshot_after_a_replay() {
        let (emitter, sink) = live();
        emitter.plan_snapshot(items(&[("a", InProgress)]));
        emitter.replay_plan();
        emitter.emit_lossy(&tool_call("c1"));
        assert_eq!(calls(&sink)[0]["step_id"], "s1");
    }

    /// chela#34 Design B: a step the model reports through `plan_step` becomes an explicit
    /// status: a new revision, then one `plan_step_status` carrying that revision.
    #[test]
    fn a_reported_step_status_is_explicit() {
        let (emitter, sink) = live();
        emitter.plan_snapshot(items(&[("Read", InProgress), ("Edit", Pending)]));
        proposed(&emitter, "p1", &[("x", "Read"), ("y", "Edit")]);
        progress(&emitter, "p1", Some("y"), "failed");
        let plans = sink.plans();
        assert_eq!(plans.len(), 2);
        assert_eq!(plans[1]["revision"], 2);
        assert_eq!(plans[1]["steps"][1]["status"], "failed");
        let reported = statuses(&sink);
        assert_eq!(reported.len(), 1);
        for (key, want) in [
            ("schema", serde_json::json!(1)),
            ("revision", serde_json::json!(2)),
            ("task", serde_json::json!(1)),
            ("turn", serde_json::json!(1)),
            ("id", serde_json::json!("s2")),
            ("status", serde_json::json!("failed")),
            ("source", serde_json::json!("reported")),
        ] {
            assert_eq!(reported[0][key], want, "{key}");
        }
        assert_eq!(
            kinds(&sink),
            [
                "task_start",
                "turn_start",
                "plan",
                "plan_proposed",
                "plan",
                "plan_step_status",
                "plan_progress"
            ]
        );
    }

    /// Each reported status maps to one step status; anything else says nothing.
    #[test]
    fn reported_statuses_map_to_the_closed_set() {
        for (reported, want) in [
            ("started", "in_progress"),
            ("done", "done"),
            ("failed", "failed"),
            ("retry_requested", "pending"),
        ] {
            let (emitter, sink) = live();
            // The inferred offer leaves the step in the other open state, so each maps.
            let from = if want == "pending" {
                InProgress
            } else {
                Pending
            };
            emitter.plan_snapshot(items(&[("Read", from)]));
            proposed(&emitter, "p1", &[("x", "Read")]);
            progress(&emitter, "p1", Some("x"), reported);
            let last = sink.plans().pop().unwrap();
            assert_eq!(last["steps"][0]["status"], want, "{reported}");
            assert_eq!(statuses(&sink)[0]["status"], want, "{reported}");
        }
        for ignored in ["cancelled", "superseded", "no_human", "", "DONE"] {
            let (emitter, sink) = live();
            emitter.plan_snapshot(items(&[("Read", Pending)]));
            proposed(&emitter, "p1", &[("x", "Read")]);
            progress(&emitter, "p1", Some("x"), ignored);
            assert_eq!(sink.plans().len(), 1, "{ignored}");
            assert!(statuses(&sink).is_empty(), "{ignored}");
        }
    }

    /// Nothing is reported for a plan-level progress, another plan, an unknown step id, a
    /// title that is not a step of the snapshot, a status the step already has, or a closed
    /// plan.
    #[test]
    fn reports_that_match_no_step_change_nothing() {
        let (emitter, sink) = live();
        emitter.plan_snapshot(items(&[("Read", InProgress)]));
        proposed(&emitter, "p1", &[("x", "Read"), ("z", "Other")]);
        progress(&emitter, "p1", None, "failed");
        progress(&emitter, "p2", Some("x"), "failed");
        progress(&emitter, "p1", Some("nope"), "failed");
        progress(&emitter, "p1", Some("z"), "failed");
        progress(&emitter, "p1", Some("x"), "started");
        assert_eq!(sink.plans().len(), 1);
        assert!(statuses(&sink).is_empty());
        emitter.emit_lossy(&turn_end("done"));
        let before = (sink.plans().len(), statuses(&sink).len());
        progress(&emitter, "p1", Some("x"), "failed");
        assert_eq!((sink.plans().len(), statuses(&sink).len()), before);
        // No plan at all: nothing either.
        let (emitter, sink) = live();
        proposed(&emitter, "p1", &[("x", "Read")]);
        progress(&emitter, "p1", Some("x"), "failed");
        assert!(sink.plans().is_empty() && statuses(&sink).is_empty());
    }

    /// A step title is matched as it is on the wire (scrubbed, one line).
    #[test]
    fn titles_match_as_sent() {
        let (emitter, sink) = live();
        emitter.plan_snapshot(items(&[("Read\nit", Pending), ("b", Pending)]));
        proposed(&emitter, "p1", &[("x", "Read\nit"), ("y", "b")]);
        progress(&emitter, "p1", Some("x"), "started");
        let last = sink.plans().pop().unwrap();
        assert_eq!(last["steps"][0]["status"], "in_progress");
        assert_eq!(last["steps"][1]["status"], "pending");
    }

    /// A title that repeats in the snapshot, or in the proposal, names no one step: the
    /// report is refused and every status stays inferred (no wrong step is marked).
    #[test]
    fn a_repeated_title_is_never_reported() {
        let (emitter, sink) = live();
        emitter.plan_snapshot(items(&[
            ("Run tests", Pending),
            ("Edit", InProgress),
            ("Run tests", Pending),
        ]));
        proposed(
            &emitter,
            "p1",
            &[("a", "Run tests"), ("b", "Edit"), ("c", "Run tests")],
        );
        progress(&emitter, "p1", Some("c"), "done");
        progress(&emitter, "p1", Some("a"), "done");
        assert_eq!(sink.plans().len(), 1);
        assert!(statuses(&sink).is_empty());
        // The unique title still maps.
        progress(&emitter, "p1", Some("b"), "failed");
        assert_eq!(sink.plans().pop().unwrap()["steps"][1]["status"], "failed");
        // Repeated in the snapshot only: the proposal names it once.
        let (emitter, sink) = live();
        emitter.plan_snapshot(items(&[("Same", Pending), ("Same", Pending)]));
        proposed(&emitter, "p1", &[("a", "Same")]);
        progress(&emitter, "p1", Some("a"), "done");
        assert_eq!(sink.plans().len(), 1);
        assert!(statuses(&sink).is_empty());
        // Repeated in the proposal only: the snapshot has it once.
        let (emitter, sink) = live();
        emitter.plan_snapshot(items(&[("Same", Pending), ("Other", Pending)]));
        proposed(&emitter, "p1", &[("a", "Same"), ("b", "Same")]);
        progress(&emitter, "p1", Some("a"), "done");
        assert_eq!(sink.plans().len(), 1);
        assert!(statuses(&sink).is_empty());
    }

    /// I1: a reported status does not outlive its plan: a later task, or a new proposal,
    /// that reuses a title at the same position starts from the inferred status.
    #[test]
    fn reported_statuses_do_not_cross_tasks_or_plans() {
        let (emitter, sink) = live();
        emitter.plan_snapshot(items(&[("A", InProgress), ("B", Pending)]));
        proposed(&emitter, "p1", &[("x", "A"), ("y", "B")]);
        progress(&emitter, "p1", Some("y"), "done");
        emitter.emit_lossy(&turn_end("done"));
        task_start(&emitter, 2);
        emitter.emit_lossy(&Event::TurnStart { turn: 1 });
        emitter.plan_snapshot(items(&[("A", InProgress), ("B", Pending)]));
        let last = sink.plans().pop().unwrap();
        assert_eq!(last["task"], 2);
        assert_eq!(last["steps"][1]["status"], "pending");
        // A new proposal in the same task also drops the old reports.
        let (emitter, sink) = live();
        emitter.plan_snapshot(items(&[("A", InProgress), ("B", Pending)]));
        proposed(&emitter, "p1", &[("x", "A"), ("y", "B")]);
        progress(&emitter, "p1", Some("y"), "done");
        proposed(&emitter, "p2", &[("x", "A"), ("y", "B")]);
        emitter.plan_snapshot(items(&[("A", InProgress), ("B", InProgress)]));
        assert_eq!(
            sink.plans().pop().unwrap()["steps"][1]["status"],
            "in_progress"
        );
        // And a report naming the old plan is ignored.
        progress(&emitter, "p1", Some("y"), "failed");
        assert_eq!(
            sink.plans().pop().unwrap()["steps"][1]["status"],
            "in_progress"
        );
    }

    /// I4: a plan-mode proposal and report in a new task, before that task has a plan of its
    /// own, change nothing: the latest plan is the previous task's, so no snapshot, no
    /// `plan_step_status`, and no `step_id` is taken from it.
    #[test]
    fn a_report_never_touches_the_previous_tasks_plan() {
        let (emitter, sink) = live();
        emitter.plan_snapshot(items(&[("A", InProgress), ("B", Pending)]));
        emitter.emit_lossy(&turn_end("done"));
        task_start(&emitter, 2);
        emitter.emit_lossy(&Event::TurnStart { turn: 1 });
        let (plans, before) = (sink.plans().len(), sink.events().len());
        proposed(&emitter, "p2", &[("x", "A"), ("y", "B")]);
        progress(&emitter, "p2", Some("y"), "done");
        progress(&emitter, "p2", Some("x"), "started");
        emitter.emit_lossy(&tool_call("c1"));
        assert_eq!(sink.plans().len(), plans, "no snapshot of task 1 again");
        assert!(statuses(&sink).is_empty());
        assert!(calls(&sink)[0].get("step_id").is_none());
        assert_eq!(
            sink.events().len(),
            before + 4,
            "only the four events themselves"
        );
        // A step still in progress when the next task starts (no close between) is not the
        // new task's step either.
        let (emitter2, sink2) = live();
        emitter2.plan_snapshot(items(&[("A", InProgress)]));
        task_start(&emitter2, 2);
        emitter2.emit_lossy(&tool_call("c9"));
        assert!(calls(&sink2)[0].get("step_id").is_none());
        // Once task 2 has its own plan, reports apply to it.
        emitter.plan_snapshot(items(&[("A", Pending), ("B", Pending)]));
        progress(&emitter, "p2", Some("y"), "done");
        let last = sink.plans().pop().unwrap();
        assert_eq!(
            (last["task"].as_u64(), last["steps"][1]["status"].as_str()),
            (Some(2), Some("done"))
        );
        assert_eq!(statuses(&sink)[0]["task"], 2);
    }

    /// M1: an open report ends with the turn's close and does not return next turn; a
    /// terminal one stays.
    #[test]
    fn an_open_report_does_not_survive_the_turn_end() {
        let (emitter, sink) = live();
        emitter.plan_snapshot(items(&[("A", Pending), ("B", Pending), ("C", Pending)]));
        proposed(&emitter, "p1", &[("a", "A"), ("b", "B"), ("c", "C")]);
        progress(&emitter, "p1", Some("b"), "started");
        progress(&emitter, "p1", Some("c"), "failed");
        emitter.emit_lossy(&turn_end("done"));
        emitter.emit_lossy(&Event::TurnStart { turn: 2 });
        emitter.plan_snapshot(items(&[("A", InProgress), ("B", Pending), ("C", Pending)]));
        let last = sink.plans().pop().unwrap();
        assert_eq!(last["steps"][0]["status"], "in_progress");
        assert_eq!(last["steps"][1]["status"], "pending");
        assert_eq!(last["steps"][2]["status"], "failed");
    }

    /// M2: a later report of a step replaces the earlier one (one entry per step), so
    /// the latest report is the one that yields to an inferred `done`.
    #[test]
    fn a_later_report_replaces_the_earlier_one() {
        let (emitter, sink) = live();
        emitter.plan_snapshot(items(&[("A", InProgress)]));
        proposed(&emitter, "p1", &[("x", "A")]);
        progress(&emitter, "p1", Some("x"), "failed");
        progress(&emitter, "p1", Some("x"), "retry_requested");
        assert_eq!(emitter.plan_state().explicit.len(), 1);
        emitter.plan_snapshot(items(&[("A", Done)]));
        assert_eq!(sink.plans().pop().unwrap()["steps"][0]["status"], "done");
    }

    /// An explicit terminal status survives a later inferred offer; an explicit open
    /// status yields to an inferred `done`; a changed title drops the report.
    #[test]
    fn explicit_statuses_hold_against_inferred_offers() {
        let (emitter, sink) = live();
        emitter.plan_snapshot(items(&[("a", InProgress), ("b", Pending)]));
        proposed(&emitter, "p1", &[("x", "a"), ("y", "b")]);
        progress(&emitter, "p1", Some("x"), "failed");
        progress(&emitter, "p1", Some("y"), "started");
        let n = sink.plans().len();
        // The same inferred offer again: no new revision, the report holds.
        emitter.plan_snapshot(items(&[("a", InProgress), ("b", Pending)]));
        assert_eq!(sink.plans().len(), n);
        // Inference moves on: `a` stays failed, `b` (reported started) is done.
        emitter.plan_snapshot(items(&[("a", Done), ("b", Done)]));
        let last = sink.plans().pop().unwrap();
        assert_eq!(last["steps"][0]["status"], "failed");
        assert_eq!(last["steps"][1]["status"], "done");
        // `b`'s open report was dropped for good: a later in_progress offer shows.
        emitter.plan_snapshot(items(&[("a", Done), ("b", InProgress)]));
        assert_eq!(
            sink.plans().pop().unwrap()["steps"][1]["status"],
            "in_progress"
        );
        // A new plan with a different title at s1 drops the failed report.
        emitter.plan_snapshot(items(&[("a2", InProgress), ("b", InProgress)]));
        assert_eq!(
            sink.plans().pop().unwrap()["steps"][0]["status"],
            "in_progress"
        );
    }

    /// A report is part of the snapshot a replay repeats, and the turn-end close leaves a
    /// reported `failed` or `done` alone.
    #[test]
    fn replay_and_close_keep_reported_statuses() {
        let (emitter, sink) = live();
        emitter.plan_snapshot(items(&[("a", InProgress), ("b", Pending)]));
        proposed(&emitter, "p1", &[("x", "a")]);
        progress(&emitter, "p1", Some("x"), "failed");
        emitter.replay_plan();
        let replay = sink.plans().pop().unwrap();
        assert_eq!(replay["replay"], true);
        assert_eq!(replay["steps"][0]["status"], "failed");
        assert_eq!(replay["revision"], 2);
        emitter.emit_lossy(&turn_end("done"));
        let closed = sink.plans().pop().unwrap();
        assert_eq!(closed["steps"][0]["status"], "failed");
        assert_eq!(closed["steps"][1]["status"], "skipped");
    }

    /// A report carries the turn current when it was made, on the snapshot and on the
    /// `plan_step_status`, and a replay repeats it.
    #[test]
    fn a_report_carries_the_current_turn() {
        let (emitter, sink) = live();
        emitter.plan_snapshot(items(&[("a", InProgress)]));
        emitter.emit_lossy(&Event::TurnStart { turn: 3 });
        proposed(&emitter, "p1", &[("x", "a")]);
        progress(&emitter, "p1", Some("x"), "failed");
        assert_eq!(sink.plans().pop().unwrap()["turn"], 3);
        assert_eq!(statuses(&sink)[0]["turn"], 3);
        emitter.replay_plan();
        assert_eq!(sink.plans().pop().unwrap()["turn"], 3);
    }

    /// The documented fixture for the step events (`tests/golden/plan_step_events.jsonl`):
    /// byte for byte what the emitter writes for this session, `ts` aside.
    #[test]
    fn step_fixture_matches_the_emitter() {
        let titles = ["Read the module", "Change the parser", "Run the tests"];
        let (emitter, sink) = fresh();
        task_start(&emitter, 1);
        emitter.emit_lossy(&Event::TurnStart { turn: 1 });
        let offer = |a, b, c| {
            emitter.plan_snapshot(items(&[(titles[0], a), (titles[1], b), (titles[2], c)]));
        };
        let call = |id: &str, name: &str, input: &str| {
            emitter.emit_lossy(&Event::ToolCall {
                id: id.into(),
                name: name.into(),
                input: input.into(),
                step_id: None,
            });
        };
        let result = |id: &str, output: &str| {
            emitter.emit_lossy(&Event::ToolResult {
                id: id.into(),
                output: output.into(),
                is_error: false,
                status: None,
            });
        };
        offer(Pending, Pending, Pending);
        offer(InProgress, Pending, Pending);
        call(
            "c1",
            "propose_plan",
            r#"{"steps":[{"id":"a","title":"Read the module"},{"id":"b","title":"Change the parser"},{"id":"c","title":"Run the tests"}]}"#,
        );
        proposed(
            &emitter,
            "plan-1-0a1b2c3d",
            &[("a", titles[0]), ("b", titles[1]), ("c", titles[2])],
        );
        result("c1", "approved");
        call("c2", "read_file", r#"{"path":"src/lib.rs"}"#);
        result("c2", "ok");
        offer(Done, InProgress, Pending);
        call("c3", "plan_step", r#"{"step_id":"b","status":"failed"}"#);
        progress(&emitter, "plan-1-0a1b2c3d", Some("b"), "failed");
        result("c3", "Recorded step b.");
        call("c4", "bash", r#"{"command":"git status"}"#);
        result("c4", "clean");
        emitter.emit_lossy(&turn_end("interrupted"));
        let text = String::from_utf8(sink.0.lock().unwrap().clone()).unwrap();
        let normalized: String = text
            .lines()
            .map(|line| {
                let value: serde_json::Value = serde_json::from_str(line).unwrap();
                let ts = value["ts"].as_str().unwrap();
                format!("{}\n", line.replace(ts, "*"))
            })
            .collect();
        assert_eq!(
            normalized,
            include_str!("../tests/golden/plan_step_events.jsonl")
        );
    }
}
