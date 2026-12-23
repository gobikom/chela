//! chela#34: the `plan` snapshot event. A client that shows the agent's plan as a step
//! checklist gets the whole list every time it changes, a `revision` that only goes up, and
//! a final state at every turn end. This module holds the per-session state (revision, the
//! latest snapshot, the task and turn it belongs to); the emitter calls it so every
//! `turn_end` site closes open steps by construction.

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

    /// Record `steps` as the latest snapshot and emit it with the next revision, unless it
    /// equals the latest one (same steps, flag and task).
    fn plan_commit(&self, state: &mut PlanState, steps: Vec<PlanStepWire>, truncated: bool) {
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
}
