//! Blocking runner for the `agent` tool (chela#750). Written fresh.
//!
//! One call = one isolated `chela -p` child process: the definition body as its system
//! prompt, `--tools` the intersection of the definition and the parent's final enabled
//! set (never `agent`), the parent's policy flags (`--policy`, `--trusted-path`,
//! `--profile`, all rendered and spawned only by the parent's [`Ceiling`], chela#1388 I2), no
//! approval channel (a child has no human
//! to ask, so a tool that needs approval is denied at once; an attended parent's child also
//! gets `--approval-parent-tools` and a refusing gate, chela#1202), its own events log linked by
//! `CHELA_PARENT_CALL_ID`. The child's final
//! text comes back as the tool result; a crash, a stall, a caller cap or an empty result is
//! an error. No default wall-clock cap: a child is killed only when its events log shows no
//! progress for [`STALL`] (heartbeats do not count), or when the caller set `timeout_secs`.

use std::collections::{BTreeSet, HashMap};
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::{Child, Stdio};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, OnceLock, PoisonError};
use std::time::{Duration, Instant, SystemTime};

use chela_kernel::capability::{
    Ceiling, CeilingViolation, Granted, Request, SpawnError, SpawnRequest, Spawner,
};
use chela_kernel::interrupt::CancellationToken;
#[cfg(unix)]
use chela_kernel::worker::{IrreversibleGrant, IRREVERSIBLE_GRANT_ENV};
use chela_kernel::{RuntimeError, ToolError};
use chela_providers::process_group::TrackedGroup;
use chela_transport::scrub::{child_output, ChildLine};
#[path = "subagent_orphans.rs"]
mod orphans;
#[path = "subagent_reap.rs"]
pub(crate) mod reap;
use reap::{ReapGuard, ReapOwner};
use serde::Deserialize;
use serde_json::json;

use crate::agent_defs::{allowed_for, resolve_model, route_model, AgentDef, AgentRegistry};
use crate::budget::{Kind, ProactiveBudget};
use crate::spawn_gate::{decide, Chosen, Decision, Down, GateInput};
use chela_context::worker_result::{
    task_id_for, truncate_at_char_boundary, CostSummary, IrreversibleRequest, WorkerResult,
    WorkerStatus, SUMMARY_MAX, WORKER_RESULT_SCHEMA,
};

/// A child with no tool_call / tool_result / turn_end / message event for this long is killed.
pub const STALL: Duration = Duration::from_secs(600);
/// Default minimum for an explicitly supplied caller timeout.
pub const AGENT_MIN_TIMEOUT_SECS: u64 = 1800;
/// chela#999: background children that may run at once in one session.
pub const MAX_BACKGROUND_AGENTS: usize = 4;
/// chela#999: accepted background calls that may wait for a slot.
pub const MAX_BACKGROUND_QUEUE: usize = 8;
/// chela#999 b2: the most items one fan-out call may hold.
pub const MAX_FANOUT: usize = MAX_BACKGROUND_AGENTS + MAX_BACKGROUND_QUEUE;
/// The events log is scanned once per this many polls (the file is read incrementally).
const SCAN_EVERY: u32 = 10;
const STDERR_TAIL: u64 = 2048;
/// The parent reads at most this much of the child's events log for the fatal message.
const EVENTS_TAIL: u64 = 64 * 1024;
/// A fatal line longer than the window is read back to its start, up to this many bytes.
const FATAL_LINE_CAP: u64 = 1024 * 1024;
const CUT_END_REASON: &str = "The error message was too long to show.";
const FATAL_LOOKBACK_CHUNK: u64 = 8 * 1024;
/// chela#912: the parent reads at most this much of the child's full final text.
const FULL_TEXT_CAP: usize = 256 * 1024;
pub(crate) const POLL: Duration = Duration::from_millis(25);

/// chela#1041: the refusal while a (latched) hard STOP holds; removing the file does not lift it.
const HARD_STOP_MSG: &str = "proactive_hard_stop: a hard STOP is in force; background agents stay stopped until the operator runs /proactive resume with no hard STOP file present, or restarts chela";
/// Bound on reaping a killed leader. An unbounded `wait` hangs the turn when SIGKILL misses.
const REAP_GRACE: Duration = Duration::from_millis(500);
static SEQ: AtomicU64 = AtomicU64::new(0);
#[cfg(test)]
static TEST_LOG: Mutex<Vec<String>> = Mutex::new(Vec::new());

fn push_note(notes: &NoteInbox, line: String) {
    notes
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .push(line);
}

fn agents_log(line: String) {
    chela_transport::feprintln!("{line}");
    #[cfg(test)]
    TEST_LOG
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .push(line);
}

/// Lifecycle notes the binary turns into `subagent_start` / `subagent_end` events
/// (chela-tools does not depend on chela-transport).
#[derive(Debug, Clone)]
pub enum SubagentNote {
    Start {
        call_id: String,
        subagent_type: String,
        model: String,
        child_agent_id: String,
    },
    End {
        call_id: String,
        status: &'static str,
        duration_secs: f64,
        cost_usd: Option<f64>,
        child_log: Option<String>,
        reason: Option<SubagentEndReason>,
    },
    /// chela#999 PR-2: one start was charged to the session budget (before its `Start`).
    BudgetCharge {
        call_id: String,
        kind: &'static str,
        spent: u32,
        max: u32,
    },
    /// The session budget refused a start for the first time.
    Decision {
        attempt_id: String,
        source: &'static str,
        decision: Decision,
    },
    BudgetExhausted {
        reason: String,
    },
    /// chela#65 item 8b: a running helper's counts (throttled; lossy on the wire). Only
    /// a count, a fixed kind word and the elapsed time: never a tool name or argument.
    Progress {
        call_id: String,
        tools: usize,
        last_tool_kind: &'static str,
        elapsed: Duration,
    },
}

/// Uncut diagnostics for the parent to redact before choosing a display line.
#[derive(Debug, Clone)]
pub enum SubagentEndReason {
    Message(String),
    Fatal(String),
    Stderr { exit: String, text: String },
}

/// chela#65 item 8b: at most one `Progress` note per helper per this long.
const PROGRESS_INTERVAL: Duration = Duration::from_secs(2);

/// chela#65 item 8b: the fixed word for a tool, the ONLY place a helper's tool name is
/// read for the wire. Unknown names never come back verbatim.
#[must_use]
pub fn tool_kind(name: &str) -> &'static str {
    match name {
        "read_file" | "read_files" | "content_peek" | "content_load" => "read",
        "grep_search" | "glob_search" => "search",
        "edit_file" | "write_file" | "content_store" => "edit",
        "bash" => "command",
        "http_fetch" | "web_search" | "x_search" => "web",
        _ if name.starts_with("mcp__") => "connector",
        _ => "other",
    }
}

/// What `child_tools` hands back when a progress note is due.
#[derive(Debug, Clone, PartialEq)]
pub struct ProgressSample {
    pub tools: usize,
    pub last_tool_kind: &'static str,
    pub elapsed: Duration,
}

/// The proposal row id [`SubagentContext::gate`] records for an unattended write-capable
/// child (what `chela_policy::ProposalSink::record` returns).
pub type ProposalId = i64;

/// The typed outcome of one in-process run through [`SubagentContext::run_granted`]
/// (chela#43 P3-d1; parent plan R0 §2): never a bare string.
// The plan fixes `Ran(WorkerResult)` inline (as X3's `Collected::Result`); boxing it would
// change the API P3-d2 consumes, and one outcome per ledger dispatch is never hot.
#[allow(clippy::large_enum_variant)]
#[derive(Debug, Clone, PartialEq)]
pub enum InprocOutcome {
    /// The child ran: its `WorkerStatus` and reason come from its exit (`Completed` when it
    /// exited normally, `Stopped` when cancelled, `Error` with reason `timeout` for a
    /// stall or caller cap, `Error` with reason `panic` when the runner panicked, ...).
    Ran(WorkerResult),
    /// An unattended write-capable child at the gate: the proposal was recorded under
    /// this id and no child was spawned.
    Proposed(ProposalId),
    /// A gate or launch refusal before any child ran; the reason is log text (no secrets).
    Refused(String),
}

#[derive(Clone)]
pub struct SubagentContext {
    pub chela_bin: PathBuf,
    pub parent_model: String,
    pub parent_agent_id: String,
    /// The parent's FINAL capabilities (enabled tools, policy and scope flags, approval set):
    /// the only source of a child's `--tools` and capability flags (an attended parent's
    /// adds `--approval-parent-tools`, #1202). The runner adds none of its own.
    pub ceiling: Ceiling,
    pub registry: AgentRegistry,
    /// No-progress limit ([`STALL`] in production; tests shrink it).
    pub stall: Duration,
    /// Operator floor for explicit model caps. Missing model caps remain unset.
    pub caller_timeout_floor: Duration,
    /// Where the child's events log lives; `None` = `<chela home>/logs` (tests point it elsewhere).
    pub logs_dir: Option<PathBuf>,
    /// An extra token (tests). The process-wide session token is always honoured too.
    pub cancel: Option<CancellationToken>,
    pub on_note: Option<NoteSink>,
    /// Background agents: running count and finished-but-unreported notices.
    pub background: Arc<Background>,
    /// chela#999 PR-2: the `--proactive` session budget; `None` outside that mode.
    pub budget: Option<Arc<ProactiveBudget>>,
    pub attendance: Option<SpawnAttendance>,
}

pub type NoteSink = Arc<dyn Fn(SubagentNote) -> Result<(), ToolError> + Send + Sync>;

#[derive(Clone, Default)]
pub struct SpawnReplay(Arc<Mutex<Option<(String, String)>>>);

impl SpawnReplay {
    pub fn grant(&self, call_id: String, input: &str) {
        *self.0.lock().unwrap_or_else(PoisonError::into_inner) = Some((call_id, input.into()));
    }

    pub fn clear(&self) {
        self.0.lock().unwrap_or_else(PoisonError::into_inner).take();
    }

    fn take(&self, call_id: &str, input: &str) -> bool {
        let mut grant = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        if grant
            .as_ref()
            .is_some_and(|(id, raw)| id == call_id && raw == input)
        {
            grant.take();
            true
        } else {
            false
        }
    }
}

#[derive(Clone)]
pub struct SpawnAttendance {
    pub replay: SpawnReplay,
    pub attendance: Arc<dyn chela_policy::Attendance>,
    pub sink: Arc<dyn chela_policy::ProposalSink>,
}

/// Background agents (chela#750 B9). `running` counts threads still waiting on a child;
/// `done` holds a rendered notice for each one that finished and was not yet reported.
/// chela#999: at most `max_active` children run at once and at most `queue_max` wait.
pub struct Background {
    state: Mutex<BackgroundState>,
    changed: Condvar,
    max_active: usize,
    queue_max: usize,
    /// chela#999 PR-1 v2: a `hard` STOP is present (HARD-STOP-LEVEL). Written only by
    /// [`Self::set_halted`]; read without the state lock (`await_slot` holds it).
    halted: AtomicBool,
    /// chela#759 AGENT-PROGRESS-DISPLAY-ONLY: the display's hook and its note inbox (set
    /// once by the binary), called outside the state lock; after the hook panics once it
    /// is not called again and no rows are shown.
    on_display: OnceLock<(ChildHook, NoteInbox)>,
    display_failed: AtomicBool,
}

/// chela#759: one running child, foreground or background (display only).
#[derive(Debug, Clone)]
pub struct ChildProgress {
    pub label: String,
    pub background: bool,
    pub tools: usize,
    pub last_tool: Option<String>,
    pub started: Instant,
}

/// chela#759: a finished child; `status` is the `End` note's fixed word.
#[derive(Debug, Clone)]
pub struct ChildDone {
    pub label: String,
    pub background: bool,
    pub tools: usize,
    pub took: Duration,
    pub cost: Option<f64>,
    pub status: &'static str,
}

/// chela#759: what the display hook is told.
#[derive(Debug, Clone)]
pub enum ChildEvent {
    Changed,
    Done(ChildDone),
    /// R2 I2: a diagnostic was queued in the note inbox; the hook has the renderer write
    /// it ABOVE any pinned agent rows (a busy renderer keeps it queued, never raw).
    Note,
}

pub type ChildHook = Arc<dyn Fn(ChildEvent) + Send + Sync>;
/// R2 I2: the renderer's queue for diagnostics (plain data: pushing cannot fail).
pub type NoteInbox = Arc<Mutex<Vec<String>>>;

/// R2 I2: the one line shown when the display hook fails; the agent rows go with it.
pub const DISPLAY_FAILED_NOTE: &str =
    "[agents] live agent progress failed and is off for this session";

impl Default for Background {
    fn default() -> Self {
        Self::with_limits(MAX_BACKGROUND_AGENTS, MAX_BACKGROUND_QUEUE)
    }
}

#[derive(Default)]
struct BackgroundState {
    running: usize,
    /// chela#1011 UX4: one entry per running background agent, keyed by call id.
    entries: HashMap<String, BgEntry>,
    /// chela#759: every running child (foreground too), keyed by call id; display only.
    live: HashMap<String, ChildProgress>,
    /// chela#65 item 8b: per child, when and what the last progress note said.
    sent: HashMap<String, (Instant, usize, &'static str)>,
    done: Vec<String>,
    /// chela#999: children holding a slot, and accepted calls waiting for one.
    active: usize,
    queued: usize,
    credit_stop: Option<(String, RuntimeError)>,
}

impl BackgroundState {
    fn ready(&self) -> bool {
        !self.done.is_empty() || self.credit_stop.is_some()
    }
}

/// chela#1011 UX4: what a running background entry is.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BgKind {
    Agent,
    Monitor,
}

/// chela#1011 UX4: one running background agent or monitor, read-only (tray, `/bg`,
/// chela#999 `/proactive status`).
#[derive(Debug, Clone)]
pub struct BgEntry {
    /// Call id (agent) or monitor id.
    pub id: String,
    pub kind: BgKind,
    /// Agent: registry name. Monitor: its description, redacted when it has a redactor.
    pub label: String,
    pub started: Instant,
    pub last_activity: Instant,
    /// chela#782 part 2: wall-clock start in unix milliseconds for a monitor target;
    /// agents have no target.
    pub started_unix_ms: Option<u64>,
}

/// chela#759 R4 S1: ends a child's live row as `error` if its run unwinds after
/// `child_start`; after the run's own `end` the row is gone and this changes nothing.
struct LiveRow<'a>(&'a Background, &'a str, Instant);

impl Drop for LiveRow<'_> {
    fn drop(&mut self) {
        self.0.child_end(self.1, "error", self.2.elapsed(), None);
    }
}

impl Background {
    /// A cap of 0 running children is raised to 1, never read as unlimited.
    #[must_use]
    pub fn with_limits(max_active: usize, queue_max: usize) -> Self {
        Self {
            state: Mutex::default(),
            changed: Condvar::new(),
            max_active: max_active.max(1),
            queue_max,
            halted: AtomicBool::new(false),
            on_display: OnceLock::new(),
            display_failed: AtomicBool::new(false),
        }
    }

    /// chela#759: install the display hook and the renderer's note inbox (once).
    pub fn set_on_display(&self, hook: ChildHook, notes: NoteInbox) {
        let first = self.on_display.set((hook, notes)).is_ok();
        debug_assert!(first, "set_on_display called twice");
    }

    /// chela#759: the hook panicked once and is no longer called.
    #[must_use]
    pub fn display_failed(&self) -> bool {
        self.display_failed.load(Ordering::SeqCst)
    }

    /// chela#759: the running children, oldest first (display only: none once the display
    /// hook failed, so no rows stay pinned and nothing can be written under them).
    #[must_use]
    pub fn children(&self) -> Vec<ChildProgress> {
        if self.display_failed() {
            return Vec::new();
        }
        let mut live: Vec<ChildProgress> = self.lock().live.values().cloned().collect();
        live.sort_by_key(|c| c.started);
        live
    }

    /// `true` when the hook took the event (installed and did not panic). R2 I2: on
    /// the first panic one warning is queued (the safe path) and the rows stop.
    /// S1 (chela#1360): a `Note` still reaches the hook after a failure — its arm only
    /// drains the queue (panic-safe), and leaving it queued until an unrelated drain can
    /// drop it on Ctrl-C or exit — and the failure note itself is delivered at once.
    fn emit(&self, event: ChildEvent) -> bool {
        let Some((hook, notes)) = self.on_display.get() else {
            return false;
        };
        // Only a Note survives a failed display: a row update would re-pin a broken block.
        if self.display_failed() && !matches!(event, ChildEvent::Note) {
            return false;
        }
        let call = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| hook(event)));
        if call.is_err() && !self.display_failed.swap(true, Ordering::SeqCst) {
            push_note(notes, DISPLAY_FAILED_NOTE.to_string());
            // Deliver it now. The Note arm only drains the queue, so this cannot recurse
            // into the panic path: a panic here leaves the note queued.
            let _ = self.emit(ChildEvent::Note);
        }
        call.is_ok()
    }

    /// R1/R2 I2: a stderr diagnostic while agent rows may be pinned. With a display it is
    /// queued for the renderer (written above the rows, even after the hook failed); raw
    /// stderr only with no display, where nothing is pinned (as on main).
    pub(crate) fn log(&self, line: String) {
        match self.on_display.get() {
            Some((_, notes)) => {
                push_note(notes, line);
                self.emit(ChildEvent::Note);
            }
            None => agents_log(line),
        }
    }

    fn child_start(&self, id: &str, label: &str, background: bool) {
        let child = ChildProgress {
            label: label.to_string(),
            background,
            tools: 0,
            last_tool: None,
            started: Instant::now(),
        };
        self.lock().live.insert(id.to_string(), child);
        self.emit(ChildEvent::Changed);
    }

    /// Updates the row; returns a sample when a `Progress` note is due (chela#65 item 8b).
    fn child_tools(&self, id: &str, tools: usize, last: Option<String>) -> Option<ProgressSample> {
        self.child_tools_at(id, tools, last, Instant::now())
    }

    /// [`Self::child_tools`] with the clock passed in (tests drive the throttle with it).
    fn child_tools_at(
        &self,
        id: &str,
        tools: usize,
        last: Option<String>,
        now: Instant,
    ) -> Option<ProgressSample> {
        let mut state = self.lock();
        let c = state.live.get_mut(id)?;
        let changed = c.tools != tools || last.is_some() && c.last_tool != last;
        c.tools = tools;
        c.last_tool = last.or(c.last_tool.take());
        let kind = c.last_tool.as_deref().map_or("other", tool_kind);
        let elapsed = now.saturating_duration_since(c.started);
        let due = tools > 0
            && state.sent.get(id).is_none_or(|(at, n, k)| {
                (*n, *k) != (tools, kind) && now.saturating_duration_since(*at) >= PROGRESS_INTERVAL
            });
        if due {
            state.sent.insert(id.to_string(), (now, tools, kind));
        }
        drop(state);
        if changed {
            self.emit(ChildEvent::Changed);
        }
        due.then_some(ProgressSample {
            tools,
            last_tool_kind: kind,
            elapsed,
        })
    }

    fn child_end(&self, id: &str, status: &'static str, took: Duration, cost: Option<f64>) {
        let mut state = self.lock();
        state.sent.remove(id);
        let Some(c) = state.live.remove(id) else {
            return;
        };
        drop(state);
        let (label, background, tools) = (c.label, c.background, c.tools);
        self.emit(ChildEvent::Done(ChildDone {
            label,
            background,
            tools,
            took,
            cost,
            status,
        }));
    }

    /// chela#999 PR-1 v2: the wake thread writes the STOP level here on every poll.
    /// While on, running children are killed, queued calls are cancelled and
    /// [`Self::admit`] refuses new calls.
    pub fn set_halted(&self, on: bool) {
        self.halted.store(on, Ordering::SeqCst);
        if on {
            self.changed.notify_all();
        }
    }

    /// chela#999 PR-1 v2: a `hard` STOP is present (see [`Self::set_halted`]).
    #[must_use]
    pub fn halted(&self) -> bool {
        self.halted.load(Ordering::SeqCst)
    }

    fn lock(&self) -> MutexGuard<'_, BackgroundState> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Something is running, or finished and not yet reported.
    #[must_use]
    pub fn outstanding(&self) -> bool {
        let state = self.lock();
        state.running > 0 || state.ready()
    }

    pub(crate) fn take_credit_stop(&self) -> Option<RuntimeError> {
        let (id, stop) = self.lock().credit_stop.take()?;
        self.log(format!(
            "[agents] credit stop from background agent {id} applied"
        ));
        Some(stop)
    }

    /// Drain every finished notice. Completions that arrive together leave together, so
    /// the model is woken once for them.
    pub fn take(&self) -> Vec<String> {
        std::mem::take(&mut self.lock().done)
    }

    /// chela#999 PR-1: a finished notice is waiting (the wake thread's
    /// `BackgroundDone` probe; the notice itself stays for `take`).
    pub fn has_done(&self) -> bool {
        self.lock().ready()
    }

    /// Block up to `timeout` for a finished notice. True when one is waiting. An agent
    /// that ends without a notice (a fan-out member) does not end the wait.
    pub fn wait(&self, timeout: Duration) -> bool {
        let (state, _) = self
            .changed
            .wait_timeout_while(self.lock(), timeout, |state| {
                !state.ready() && state.running != 0
            })
            .unwrap_or_else(PoisonError::into_inner);
        state.ready()
    }

    /// Wait for workers to publish their terminal events after the exit sweep.
    pub fn wait_for_exit_reports(&self, timeout: Duration) {
        drop(
            self.changed
                .wait_timeout_while(self.lock(), timeout, |state| state.running != 0),
        );
    }

    /// chela#1011 UX4: the running background agents, oldest first.
    #[must_use]
    pub fn snapshot(&self) -> Vec<BgEntry> {
        self.snapshot_with_queued().0
    }

    /// chela#782: the running background agents, oldest first, and how many accepted
    /// helpers are not in that list (waiting for a slot, starting, or just ending),
    /// read under one lock so `bg_state`'s two fields agree.
    #[must_use]
    pub fn snapshot_with_queued(&self) -> (Vec<BgEntry>, usize) {
        let state = self.lock();
        let mut entries: Vec<BgEntry> = state.entries.values().cloned().collect();
        entries.sort_by_key(|e| e.started);
        let unlisted = state.queued + state.active.saturating_sub(entries.len());
        (entries, unlisted)
    }

    /// chela#1011 UX4: note progress of a running agent (no-op for an unknown id).
    pub fn touch(&self, id: &str) {
        if let Some(entry) = self.lock().entries.get_mut(id) {
            entry.last_activity = Instant::now();
        }
    }

    /// chela#1011 UX4: a background agent's worker is about to run (past the queue
    /// and the gate), so the tray shows it. Removed by [`Reservation`]'s drop.
    fn track(&self, id: &str, label: &str) {
        let now = Instant::now();
        let entry = BgEntry {
            id: id.to_string(),
            kind: BgKind::Agent,
            label: label.to_string(),
            started: now,
            last_activity: now,
            started_unix_ms: None,
        };
        self.lock().entries.insert(id.to_string(), entry);
    }

    fn forget(&self, id: &str) {
        self.lock().entries.remove(id);
    }

    /// Reserve an active slot or a place in the queue.
    fn admit(self: &Arc<Self>) -> Result<Reservation, ToolError> {
        if self.halted() {
            return Err(ToolError::new(HARD_STOP_MSG));
        }
        let mut state = self.lock();
        let started = if state.active < self.max_active {
            state.active += 1;
            true
        } else if state.queued < self.queue_max {
            state.queued += 1;
            false
        } else {
            return Err(self.cap_error());
        };
        state.running += 1;
        Ok(Reservation {
            background: Arc::clone(self),
            started,
            notice: None,
            round: None,
            outcome: None,
            credit_stop: None,
            entry: None,
        })
    }

    fn cap_error(&self) -> ToolError {
        let (max, queue) = (self.max_active, self.queue_max);
        ToolError::new(format!("background_agent_limit: {max} background agents are running and {queue} are queued; wait for one to finish (its notice arrives on its own) or run this call in the foreground"))
    }

    /// Undo [`Self::admit`] when the worker thread could not start.
    fn unadmit(
        &self,
        started: bool,
        notice: Option<String>,
        stop: Option<Box<(String, RuntimeError)>>,
    ) {
        let mut state = self.lock();
        let line = stop.map(|stop| Self::record_credit_stop(&mut state, stop.0, stop.1));
        if let Some(notice) = notice {
            state.done.push(notice);
        }
        state.running = state.running.saturating_sub(1);
        if started {
            state.active = state.active.saturating_sub(1);
        } else {
            state.queued = state.queued.saturating_sub(1);
        }
        self.changed.notify_all();
        drop(state);
        // R2 I2: logged after the state lock is released.
        if let Some(line) = line {
            self.log(line);
        }
    }

    /// The line to log (by the caller, once the state lock is released).
    fn record_credit_stop(state: &mut BackgroundState, id: String, stop: RuntimeError) -> String {
        if state.credit_stop.is_none() {
            let line = format!("[agents] background agent {id} hit a credit stop");
            state.credit_stop = Some((id, stop));
            line
        } else {
            format!(
                "[agents] background agent {id} credit stop dropped: {} (one already pending)",
                stop.kind()
            )
        }
    }

    #[cfg(test)]
    fn finish(&self, id: String, result: Result<String, RuntimeError>) {
        let mut state = self.lock();
        let line = match result {
            Ok(notice) => {
                state.done.push(notice);
                None
            }
            Err(stop) => Some(Self::record_credit_stop(&mut state, id, stop)),
        };
        state.running = state.running.saturating_sub(1);
        self.changed.notify_all();
        drop(state);
        if let Some(line) = line {
            self.log(line);
        }
    }

    /// A queued call waits for a slot. False when `cancelled` fired first.
    fn await_slot(&self, mut cancelled: impl FnMut() -> bool) -> bool {
        let mut state = self.lock();
        loop {
            // Cancel first: the cancel that kills a running child also frees its slot.
            if cancelled() {
                return false;
            }
            if state.active < self.max_active {
                state.queued = state.queued.saturating_sub(1);
                state.active += 1;
                return true;
            }
            state = self
                .changed
                .wait_timeout(state, Duration::from_millis(200))
                .unwrap_or_else(PoisonError::into_inner)
                .0;
        }
    }
}

struct Reservation {
    background: Arc<Background>,
    started: bool,
    notice: Option<String>,
    /// chela#999 b2: a fan-out member (its round and item index) and how it ended.
    round: Option<(Arc<Round>, usize)>,
    outcome: Option<ItemOutcome>,
    credit_stop: Option<Box<(String, RuntimeError)>>,
    /// chela#1011 UX4: the tray entry this slot's worker inserted; forgotten on every
    /// exit (ok, error, panic, refused while queued, failed spawn) by the drop below.
    entry: Option<String>,
}

impl Drop for Reservation {
    fn drop(&mut self) {
        if let Some(id) = self.entry.take() {
            self.background.forget(&id);
        }
        // A round member never pushes its own notice: only the last one pushes the round's.
        // The round lock is released before `unadmit` takes the state lock.
        let notice = match self.round.take() {
            Some((round, index)) => round.finish(index, self.outcome.take()),
            None => self.notice.take(),
        };
        self.background
            .unadmit(self.started, notice, self.credit_stop.take());
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum ItemStatus {
    Ok,
    Error,
    Refused,
    Proposed,
}

/// How one fan-out item ended. `cost` is exact, or `None` when unknown or partial.
struct ItemOutcome {
    status: ItemStatus,
    text: String,
    cost: Option<f64>,
}

impl ItemOutcome {
    /// An item that never ran a child costs an exact 0.
    fn not_run(status: ItemStatus, text: String) -> Self {
        Self {
            status,
            text,
            cost: Some(0.0),
        }
    }
}

/// chela#999 b2: one fan-out call. `members` items reached `start_background`; the rest were
/// decided during the call. The last member's drop renders the one combined notice.
struct Round {
    id: String,
    kind: String,
    members: usize,
    state: Mutex<(usize, Vec<Option<ItemOutcome>>)>,
}

impl Round {
    /// Record a member's outcome; the round's notice once every member has ended.
    fn finish(&self, index: usize, outcome: Option<ItemOutcome>) -> Option<String> {
        let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        state.1[index] = Some(outcome.unwrap_or(ItemOutcome {
            status: ItemStatus::Error,
            text: "the subagent never reported (a panic or a failed thread start)".into(),
            cost: None,
        }));
        state.0 += 1;
        (state.0 == self.members).then(|| self.render(&state.1))
    }

    fn render(&self, items: &[Option<ItemOutcome>]) -> String {
        let count = |s| items.iter().flatten().filter(|o| o.status == s).count();
        // Fail closed (PR-2): one unknown member cost makes the total unknown.
        let cost = items
            .iter()
            .flatten()
            .try_fold(0.0, |sum, o| o.cost.map(|c| sum + c))
            .map_or_else(|| "unknown".to_string(), |c| format!("${c:.2}"));
        let mut out = format!(
            "Fan-out round {} ({}) finished: spawned={} ok={} failed={} refused={} proposed={} cost={cost}",
            self.id,
            self.kind,
            self.members,
            count(ItemStatus::Ok),
            count(ItemStatus::Error),
            count(ItemStatus::Refused),
            count(ItemStatus::Proposed),
        );
        for (i, o) in items.iter().enumerate() {
            if let Some(o) = o {
                let status = format!("{:?}", o.status).to_lowercase();
                out.push_str(&format!(
                    "\n### Item {} ({}#{i}): {status}\n{}",
                    i + 1,
                    self.id,
                    o.text
                ));
            }
        }
        out
    }
}

/// An admitted background attempt: a held slot, or a proposal made at admit time.
enum Reserved {
    Slot(Reservation),
    Proposed(i64),
}

impl Reservation {
    fn wait(&mut self, cancelled: impl FnMut() -> bool) {
        if !self.started {
            self.started = self.background.await_slot(cancelled);
        }
    }
}

#[derive(Clone, Deserialize, serde::Serialize)]
#[serde(deny_unknown_fields)]
pub struct AgentInput {
    pub(crate) subagent_type: String,
    #[allow(dead_code)]
    pub(crate) description: String,
    pub(crate) prompt: String,
    #[serde(default)]
    pub(crate) run_in_background: bool,
    pub(crate) model: Option<String>,
    /// Optional total cap in seconds; absent = no total cap (only the stall rule applies).
    pub(crate) timeout_secs: Option<u64>,
    /// chela#999 b2: fan-out, one background child per item sharing `prompt`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) items: Option<Vec<String>>,
}

impl AgentInput {
    fn chosen(&self) -> Chosen {
        if self.subagent_type == "fork" {
            Chosen::Fork
        } else {
            Chosen::Subagent
        }
    }
}

fn proposal_payload(input: &AgentInput) -> Result<String, serde_json::Error> {
    // Match the policy's Value serialization without changing approved input at replay.
    serde_json::to_value(AgentInput {
        // Approved output belongs to /proposals, not to a background wake turn.
        run_in_background: false,
        ..input.clone()
    })
    .map(|value| value.to_string())
}

fn proposal_notice(id: i64) -> String {
    format!("proposed, not executed (proposal #{id})")
}

/// The result of one run through [`SubagentContext::run_parsed_with`]: the exact result the
/// agent-tool path (`run_blocking`) returns and the typed ledger-path outcome
/// ([`InprocOutcome`]) for the same run.
struct RunOut {
    tool: Result<String, ToolError>,
    inproc: InprocOutcome,
}

impl RunOut {
    /// A refusal before any child ran: `message` is the tool error text and the typed
    /// `Refused` reason alike.
    fn refused(message: String) -> Self {
        Self {
            tool: Err(ToolError::new(message.clone())),
            inproc: InprocOutcome::Refused(message),
        }
    }

    /// A child ran: `tool` is what the string path reports and `result` the typed
    /// `Ran(WorkerResult)`.
    fn ran(tool: Result<String, ToolError>, result: WorkerResult) -> Self {
        Self {
            tool,
            inproc: InprocOutcome::Ran(result),
        }
    }
}

/// A `CostSummary` from the child's cost report; `None` (no report, or a report from a
/// child that did not exit by itself — chela#1059) is unknown (`usd: None`), never `$0`.
fn child_cost_summary(cost: Option<&ChildCost>) -> CostSummary {
    let sat = |v: u64| u32::try_from(v).unwrap_or(u32::MAX);
    match cost {
        Some(c) => CostSummary {
            input_tokens: sat(c.input_tokens),
            output_tokens: sat(c.output_tokens),
            cache_creation_tokens: 0,
            cache_read_tokens: 0,
            usd: c.usd,
            unpriced_calls: c.unpriced_calls,
            usage_missing_calls: c.usage_missing_calls,
        },
        None => CostSummary {
            input_tokens: 0,
            output_tokens: 0,
            cache_creation_tokens: 0,
            cache_read_tokens: 0,
            usd: None,
            unpriced_calls: 0,
            usage_missing_calls: 0,
        },
    }
}

/// The `task_id` the child's own `--result` writer computes for this prompt in the current
/// directory (`task_id_for(prompt, cwd)`). chela#162 (Q5): an unknown cwd is an error, as in
/// the child, which then writes no record; never the id of an empty cwd.
fn worker_task_id(prompt: &str) -> Result<String, String> {
    let cwd =
        std::env::current_dir().map_err(|e| format!("cannot read the current directory: {e}"))?;
    Ok(task_id_for(prompt, &cwd.to_string_lossy()))
}

/// The typed `Ran` result for one in-process child (`run_granted`): `summary` is capped at
/// 500 characters by [`WorkerResult::capped`] and the full child text (up to
/// [`FULL_TEXT_CAP`]) rides in `artifacts` when the child wrote one.
#[allow(clippy::too_many_arguments)]
fn ran_result(
    task_id: String,
    status: WorkerStatus,
    exit_reason: String,
    exit_code: i32,
    summary: String,
    full: Option<String>,
    cost: CostSummary,
    duration_secs: f64,
    truncated: bool,
    irreversible_requests: Vec<IrreversibleRequest>,
) -> WorkerResult {
    let (exit_reason, reason_cut) = truncate_at_char_boundary(&exit_reason, SUMMARY_MAX);
    let truncated = truncated || reason_cut;
    let result = WorkerResult {
        schema: WORKER_RESULT_SCHEMA,
        task_id,
        session_id: None,
        status,
        exit_reason: exit_reason.to_owned(),
        exit_code,
        summary,
        artifacts: full.into_iter().collect(),
        decisions: Vec::new(),
        irreversible_requests,
        pending: Vec::new(),
        git: None,
        chain_depth: 0,
        context_pct_at_exit: 0,
        cost,
        duration_secs,
        truncated,
        persisted: false,
    };
    result.capped()
}

fn zero_exit_status(
    supervised: bool,
    requests: &[IrreversibleRequest],
    status: Option<&str>,
) -> WorkerStatus {
    if supervised && !requests.is_empty() {
        match status {
            Some("blocked") => return WorkerStatus::Blocked,
            Some("stopped") => return WorkerStatus::Stopped,
            _ => {}
        }
    }
    WorkerStatus::Completed
}

#[cfg(test)]
#[test]
fn p5c2b2b_stopped_requires_supervision_and_reports() {
    let report = IrreversibleRequest {
        tool: "bash".into(),
        action: "git_push".into(),
        command: "git push origin topic".into(),
        approvable: true,
        unapprovable_reason: None,
    };
    for (supervised, reports, expected) in [
        (true, std::slice::from_ref(&report), WorkerStatus::Stopped),
        (true, &[][..], WorkerStatus::Completed),
        (
            false,
            std::slice::from_ref(&report),
            WorkerStatus::Completed,
        ),
    ] {
        assert_eq!(
            zero_exit_status(supervised, reports, Some("stopped")),
            expected
        );
    }
}

fn read_child_result(path: &Path) -> std::io::Result<String> {
    use crate::exec_kind::{open_result_file, read_bounded, RESULT_MAX};
    use std::io::{Error, ErrorKind};

    // Reject the whole file rather than forwarding a partially processed command.
    let file = open_result_file(path)?;
    let kind = file.metadata()?.file_type();
    if !kind.is_file() {
        return Err(Error::from(if kind.is_dir() {
            ErrorKind::IsADirectory
        } else {
            ErrorKind::InvalidData
        }));
    }
    let bytes = read_bounded(file, RESULT_MAX)?
        .ok_or_else(|| Error::new(ErrorKind::InvalidData, "result file exceeds byte limit"))?;
    String::from_utf8(bytes).map_err(|err| Error::new(ErrorKind::InvalidData, err))
}

#[derive(Deserialize)]
struct ChildResult {
    #[serde(default)]
    status: Option<String>,
    #[serde(default)]
    irreversible_requests: Vec<IrreversibleRequest>,
    // The one-shot --result writer already puts the structured turn error here.
    #[serde(default)]
    exit_reason: Option<String>,
    #[serde(default)]
    summary: String,
    #[serde(default)]
    cost: Option<ChildCost>,
    /// `WorkerResult::capped()` sets this when it cut anything: the 500-character summary,
    /// the decisions or pending lists, or a git-sanitized field (chela#912).
    #[serde(default)]
    truncated: bool,
}

#[derive(Deserialize)]
struct ChildCost {
    usd: Option<f64>,
    #[serde(default)]
    input_tokens: u64,
    #[serde(default)]
    output_tokens: u64,
    #[serde(default)]
    unpriced_calls: u32,
    #[serde(default)]
    usage_missing_calls: u32,
}

impl ChildCost {
    /// chela#869/#880: `subagent_end` carries only an exact child cost. A partial one (some
    /// calls unpriced or without usage) is left out, like an unknown one — the child's own
    /// log keeps the priced part and the counters.
    fn exact_usd(&self) -> Option<f64> {
        self.usd
            .filter(|_| self.unpriced_calls == 0 && self.usage_missing_calls == 0)
    }
}

/// The input checks shared by the agent-tool path ([`parse_input`]) and the ledger path
/// ([`SubagentContext::run_granted`]): one validating rule set for untrusted `AgentInput`
/// (chela#43 P3-d1 review M1).
///
/// # Errors
/// `timeout_secs == Some(0)`, or `items` that is empty, over [`MAX_FANOUT`], or paired with
/// `run_in_background: false`.
pub(crate) fn validate_input(parsed: &AgentInput) -> Result<(), ToolError> {
    if parsed.timeout_secs == Some(0) {
        return Err(ToolError::new(
            "invalid agent input: timeout_secs must be at least 1",
        ));
    }
    if let Some(items) = &parsed.items {
        if items.is_empty() || items.len() > MAX_FANOUT {
            return Err(ToolError::new(format!(
                "invalid agent input: items must hold 1 to {MAX_FANOUT} entries"
            )));
        }
        if !parsed.run_in_background {
            return Err(ToolError::new(
                "invalid agent input: items requires run_in_background: true",
            ));
        }
    }
    Ok(())
}

fn parse_input(input: &str) -> Result<AgentInput, ToolError> {
    let parsed: AgentInput = serde_json::from_str(input)
        .map_err(|e| ToolError::new(format!("invalid agent input: {e}")))?;
    validate_input(&parsed)?;
    Ok(parsed)
}

/// Read the operator's optional positive timeout floor, using the default on bad input.
#[must_use]
pub fn caller_timeout_floor(raw: Option<&std::ffi::OsStr>) -> Duration {
    if let Some(raw) = raw {
        let seconds = raw
            .to_str()
            .and_then(|value| value.trim().parse::<u64>().ok())
            .filter(|&seconds| seconds > 0);
        if let Some(seconds) = seconds {
            return Duration::from_secs(seconds);
        }
        chela_transport::feprintln!("[agents] CHELA_AGENT_MIN_TIMEOUT_SECS must be a positive integer; using {AGENT_MIN_TIMEOUT_SECS}");
    }
    Duration::from_secs(AGENT_MIN_TIMEOUT_SECS)
}

/// chela#999: read `CHELA_AGENT_MAX_BACKGROUND` (positive) and `CHELA_AGENT_BACKGROUND_QUEUE`
/// (0 or more), using the default on bad input.
#[must_use]
pub fn background_limits(
    max: Option<&std::ffi::OsStr>,
    queue: Option<&std::ffi::OsStr>,
) -> (usize, usize) {
    let read = |raw: Option<&std::ffi::OsStr>, name: &str, default: usize, min: usize| {
        let Some(raw) = raw else { return default };
        let value = raw.to_str().and_then(|v| v.trim().parse::<usize>().ok());
        if let Some(value) = value.filter(|&value| value >= min) {
            return value;
        }
        let kind = if min > 0 {
            "a positive"
        } else {
            "a non-negative"
        };
        chela_transport::feprintln!("[agents] {name} must be {kind} integer; using {default}");
        default
    };
    (
        read(max, "CHELA_AGENT_MAX_BACKGROUND", MAX_BACKGROUND_AGENTS, 1),
        read(
            queue,
            "CHELA_AGENT_BACKGROUND_QUEUE",
            MAX_BACKGROUND_QUEUE,
            0,
        ),
    )
}

fn effective_caller_cap(
    requested_secs: Option<u64>,
    floor: Duration,
    warn: impl FnOnce(u64, u64),
) -> Option<Duration> {
    let secs = requested_secs?;
    let requested = Duration::from_secs(secs);
    if requested < floor {
        warn(secs, floor.as_secs());
    }
    Some(requested.max(floor))
}

/// Bounded JSONL framing shared by the event log and ChelaPrint stdout. Lines over 256 KiB
/// (including the newline) are skipped through the next newline.
#[derive(Default)]
pub(crate) struct ProgressLines {
    offset: u64,
    partial: Vec<u8>,
    discard_line: bool,
}

impl ProgressLines {
    pub(crate) fn advance(
        &mut self,
        file: &std::fs::File,
        line: impl FnMut(&[u8]),
    ) -> std::io::Result<()> {
        self.scan(file, None, line)
    }

    fn scan(
        &mut self,
        mut file: &std::fs::File,
        end: Option<u64>,
        mut line: impl FnMut(&[u8]),
    ) -> std::io::Result<()> {
        const CHUNK: u64 = 256 * 1024;
        use std::io::{Seek, SeekFrom};
        file.seek(SeekFrom::Start(self.offset))?;
        let mut fresh = Vec::new();
        loop {
            let limit = end.map_or(CHUNK, |end| end.saturating_sub(self.offset).min(CHUNK));
            if limit == 0 {
                return Ok(());
            }
            fresh.clear();
            file.take(limit).read_to_end(&mut fresh)?;
            self.offset += fresh.len() as u64;
            self.frame(&fresh, &mut line);
            if end.is_none() || (fresh.len() as u64) < limit {
                return Ok(());
            }
        }
    }

    fn frame(&mut self, fresh: &[u8], mut line: impl FnMut(&[u8])) {
        const LINE_MAX: usize = 256 * 1024;
        for part in fresh.split_inclusive(|b| *b == b'\n') {
            if !self.discard_line {
                if self.partial.len() + part.len() > LINE_MAX {
                    self.partial.clear();
                    self.discard_line = true;
                } else {
                    self.partial.extend_from_slice(part);
                }
            }
            if part.ends_with(b"\n") {
                if !self.discard_line {
                    line(&self.partial);
                }
                self.partial.clear();
                self.discard_line = false;
            }
        }
    }
}

/// Incremental reader of the child's events log: `Some((tool calls so far, last tool name))`
/// when a new, dispatch-bound tool_call, tool_result, turn_end or message appears.
pub(crate) struct Progress {
    path: Option<PathBuf>,
    lines: ProgressLines,
    tools: usize,
    last_tool: Option<String>,
    child_agent_id: String,
    spawned_at: SystemTime,
}

impl Progress {
    pub(crate) fn new(child_agent_id: &str, spawned_at: SystemTime) -> Self {
        Self {
            path: None,
            lines: ProgressLines::default(),
            tools: 0,
            last_tool: None,
            child_agent_id: child_agent_id.to_string(),
            spawned_at,
        }
    }

    fn finish(&mut self, logs: &Path, pid: u32) -> Option<(usize, Option<String>)> {
        self.scan(logs, pid, true)
    }

    pub(crate) fn advance(&mut self, logs: &Path, pid: u32) -> Option<(usize, Option<String>)> {
        self.scan(logs, pid, false)
    }

    fn scan(&mut self, logs: &Path, pid: u32, drain: bool) -> Option<(usize, Option<String>)> {
        #[derive(Deserialize)]
        struct Ev {
            r#type: String,
            agent: String,
            #[serde(default, deserialize_with = "present_pid")]
            pid: Option<u32>,
            name: Option<String>,
        }
        fn present_pid<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Option<u32>, D::Error> {
            u32::deserialize(d).map(Some)
        }
        if self.path.is_none() {
            self.path =
                find_child_log(logs, &self.child_agent_id, pid, self.spawned_at).map(PathBuf::from);
        }
        let mut options = std::fs::OpenOptions::new();
        options.read(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.custom_flags(libc::O_NONBLOCK | libc::O_NOFOLLOW);
        }
        let file = options.open(self.path.as_ref()?).ok()?;
        let metadata = file.metadata().ok()?;
        if !metadata.is_file() {
            return None;
        }
        // A surviving writer must not extend the post-exit scan.
        let end = drain.then_some(metadata.len());
        #[cfg(test)]
        if drain {
            chela_policy::process_registry::seam("subagent-progress-after-snapshot");
        }
        let mut progressed = false;
        self.lines
            .scan(&file, end, |line| {
                // chela#512: the child's events log is a final output; read gated.
                let Some(ev) =
                    ChildLine::parse(line, "child-output").and_then(ChildLine::typed::<Ev>)
                else {
                    return;
                };
                if ev.agent != self.child_agent_id || ev.pid.is_some_and(|recorded| recorded != pid)
                {
                    return;
                }
                let kind = ev.r#type.as_str();
                progressed |= matches!(kind, "tool_call" | "tool_result" | "turn_end" | "message");
                if kind == "tool_call" {
                    self.tools += 1;
                    self.last_tool = ev.name.or(self.last_tool.take());
                }
            })
            .ok()?;
        progressed.then(|| (self.tools, self.last_tool.clone()))
    }
}

/// A private scratch dir under the OS temp dir (never inside the repo), removed on drop.
pub(crate) struct Scratch(pub(crate) PathBuf);

impl Scratch {
    #[cfg(not(unix))]
    pub(crate) fn new() -> std::io::Result<Self> {
        Err(std::io::Error::new(
            std::io::ErrorKind::Unsupported,
            "a private scratch dir is unsupported on this OS",
        ))
    }

    #[cfg(unix)]
    pub(crate) fn new() -> std::io::Result<Self> {
        use std::os::unix::fs::DirBuilderExt;
        let dir = std::env::temp_dir().join(format!(
            "chela-subagent-{}-{}",
            std::process::id(),
            SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::DirBuilder::new().mode(0o700).create(&dir)?;
        Ok(Self(dir))
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn safe_id(text: &str) -> String {
    text.chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '_' || c == '-' {
                c
            } else {
                '-'
            }
        })
        .collect()
}

/// Whether an idle session must store a sub-agent with these tools as a proposal. A policy or
/// `--approval-commands auto` can open a tool without a question, so the approval list alone
/// does not say it. A new built-in tool counts until someone lists it as harmless; an MCP
/// tool counts only when the policy asks about it.
fn write_capable(tools: &BTreeSet<String>, approval: &BTreeSet<String>) -> bool {
    tools.iter().any(|t| {
        let harmless = match t.as_str() {
            "write_file" | "edit_file" => false,
            "monitor_check" | "agent_list" | "agent_status" => true,
            t => t.starts_with("mcp__") || crate::COMMAND_FREE_TOOLS.contains(&t),
        };
        approval.contains(t) || !harmless
    })
}

impl SubagentContext {
    /// Tools this child holds but refuses, because the session does not simply allow them.
    /// Without an attended parent the set is not handed down, so it says nothing.
    fn approval_refusal_note(&self, tools: &BTreeSet<String>) -> Option<String> {
        let asked: Vec<&str> = tools
            .intersection(self.ceiling.approval_tools())
            .map(String::as_str)
            .collect();
        (self.ceiling.attended() && !asked.is_empty()).then(|| {
            format!(
                "this sub-agent could not use {}: the session does not allow these tools without asking, and a sub-agent cannot ask",
                asked.join(", ")
            )
        })
    }

    fn decision(&self, id: &str, decision: Decision) -> Result<(), ToolError> {
        self.on_note.as_ref().map_or(Ok(()), |sink| {
            sink(SubagentNote::Decision {
                attempt_id: id.into(),
                source: "model",
                decision,
            })
        })
    }

    /// Updates the child row and sends a throttled `Progress` note when one is due.
    fn progress_note(&self, call_id: &str, tools: usize, last: Option<String>) {
        if let Some(p) = self.background.child_tools(call_id, tools, last) {
            self.note(SubagentNote::Progress {
                call_id: call_id.to_string(),
                tools: p.tools,
                last_tool_kind: p.last_tool_kind,
                elapsed: p.elapsed,
            });
        }
    }

    fn note(&self, note: SubagentNote) {
        if let Some(sink) = &self.on_note {
            if let Err(error) = sink(note) {
                self.background
                    .log(format!("[agents] subagent note not delivered: {error}"));
            }
        }
    }

    /// No child may start: a hard STOP holds, or a cancel token is cancelled — the
    /// session/context `cancel` token, the process-wide session token, or the per-call
    /// token a ledger dispatch carries (`run_granted`).
    fn launch_refusal(
        &self,
        per_call: Option<&CancellationToken>,
    ) -> Option<(&'static str, ToolError)> {
        if self.background.halted() {
            Some(("stop", ToolError::new(HARD_STOP_MSG)))
        } else if self
            .cancel
            .as_ref()
            .is_some_and(CancellationToken::is_cancelled)
            || per_call.is_some_and(CancellationToken::is_cancelled)
            || chela_kernel::interrupt::session_token().is_some_and(CancellationToken::is_cancelled)
        {
            Some(("interrupted", ToolError::new("interrupted")))
        } else {
            None
        }
    }

    /// chela#1010: the error of a start refused because shutdown has begun.
    fn shutdown_error(&self) -> ToolError {
        ToolError::new(format!(
            "cannot start {}: {}",
            self.chela_bin.display(),
            chela_providers::process_group::shutdown_refusal()
        ))
    }

    /// [`Self::launch_refusal`], or the shutdown refusal. Checked before any charge or slot
    /// wait, so a call that arrives after shutdown began is refused with nothing spent.
    fn start_refusal(
        &self,
        per_call: Option<&CancellationToken>,
    ) -> Option<(&'static str, ToolError)> {
        self.launch_refusal(per_call).or_else(|| {
            chela_providers::process_group::shutting_down()
                .then(|| ("shutdown", self.shutdown_error()))
        })
    }

    fn refuse(
        &self,
        id: &str,
        chosen: Chosen,
        reason: &'static str,
        error: ToolError,
    ) -> ToolError {
        self.decision(
            id,
            Decision {
                chosen,
                downgraded_to: Down::Refused,
                reason,
            },
        )
        .err()
        .unwrap_or(error)
    }

    fn parse(&self, id: &str, raw: &str) -> Result<AgentInput, ToolError> {
        parse_input(raw).map_err(|err| self.refuse(id, Chosen::Subagent, "invalid_input", err))
    }

    /// Run one subagent to completion.
    ///
    /// # Errors
    /// Unknown type, background mode (not supported yet), a spawn failure, a non-zero
    /// exit, a timeout, an interrupt, or an empty result.
    pub fn run_blocking(&self, call_id: &str, input: &str) -> Result<String, ToolError> {
        let input = self.parse(call_id, input)?;
        if input.run_in_background {
            return Err(self.refuse(
                call_id,
                input.chosen(),
                "invalid_input",
                ToolError::new("run_blocking does not take run_in_background; use dispatch"),
            ));
        }
        self.foreground(call_id, input, false)
    }

    /// A start that panicked may have spent what nobody saw: an unknown cost.
    fn cost_lost(&self) {
        if let Some(budget) = &self.budget {
            budget.add_cost_from(None, None, "a subagent panicked");
        }
    }

    fn definition(&self, name: &str) -> Result<std::borrow::Cow<'_, AgentDef>, ToolError> {
        if name == "fork" {
            Ok(std::borrow::Cow::Owned(AgentDef {
                name: name.into(),
                description: String::new(),
                tools: None,
                model: None,
                body: String::new(),
                file_path: PathBuf::new(),
            }))
        } else {
            self.registry
                .resolve(name)
                .map(std::borrow::Cow::Borrowed)
                .map_err(ToolError::new)
        }
    }

    fn gate(&self, id: &str, input: &AgentInput, approved: bool) -> Result<Option<i64>, ToolError> {
        self.gate_with(id, input, approved, None, None)
    }

    /// [`Self::gate`] with the per-call cancel token a ledger dispatch carries
    /// (`run_granted`), and the grant's tools for the `write_capable` test (`grant_tools`:
    /// `None` uses the context ceiling's tools, `Some` the grant's — the tools the child
    /// will actually get). The other paths pass `None` for both.
    fn gate_with(
        &self,
        id: &str,
        input: &AgentInput,
        approved: bool,
        per_call: Option<&CancellationToken>,
        grant_tools: Option<&BTreeSet<String>>,
    ) -> Result<Option<i64>, ToolError> {
        let chosen = input.chosen();
        if let Some((reason, error)) = self.start_refusal(per_call) {
            return Err(self.refuse(id, chosen, reason, error));
        }
        let def = self.definition(&input.subagent_type);
        let attendance = self.attendance.as_ref();
        let parent_tools = grant_tools.unwrap_or_else(|| self.ceiling.tools());
        let mut decision = decide(&GateInput {
            halted: self.background.halted(),
            budget_refusal: self
                .budget
                .as_ref()
                .is_some_and(|b| b.would_refuse(Kind::Spawn).is_some()),
            cap_room: true,
            unattended: !approved && attendance.is_some_and(|a| a.attendance.unattended()),
            write_capable: def.as_ref().is_ok_and(|d| {
                let tools = allowed_for(d, parent_tools).0;
                write_capable(&tools, self.ceiling.approval_tools())
            }),
            chosen,
        });
        let mut charge = None;
        let mut exhausted = None;
        let result = (|| {
            let reject_budget = |r: crate::budget::Refusal, exhausted: &mut Option<String>| {
                if r.first {
                    *exhausted = Some(r.reason.clone());
                }
                ToolError::new(ProactiveBudget::limit_error(&r.reason))
            };
            match decision.reason {
                "stop" => return Err(ToolError::new(HARD_STOP_MSG)),
                "budget" => {
                    return Err(self
                        .budget
                        .as_ref()
                        .and_then(|b| b.confirm_refusal(Kind::Spawn))
                        .map_or_else(
                            || ToolError::new("spawn budget refused"),
                            |r| reject_budget(r, &mut exhausted),
                        ))
                }
                "cap" => return Err(self.background.cap_error()),
                _ => {}
            }
            if let Err(e) = def {
                decision.reason = "unknown_type";
                return Err(e);
            }
            if decision.downgraded_to == Down::Proposal {
                decision.reason = "proposal_failed";
                let payload = proposal_payload(input).map_err(|e| ToolError::new(e.to_string()))?;
                let id = attendance
                    .expect("unattended has a sink")
                    .sink
                    .record(
                        "agent",
                        &payload,
                        "spawn_gate",
                        "unattended write-capable spawn",
                    )
                    .map_err(|e| ToolError::new(format!("proposal not stored: {e}")))?;
                decision.reason = "unattended";
                return Ok(Some(id));
            }
            if let Some((reason, error)) = self.start_refusal(per_call) {
                decision.reason = reason;
                return Err(error);
            }
            if let Some(budget) = &self.budget {
                let spent = budget.charge(Kind::Spawn).map_err(|r| {
                    decision.reason = "budget";
                    reject_budget(r, &mut exhausted)
                })?;
                charge = Some(SubagentNote::BudgetCharge {
                    call_id: id.into(),
                    kind: "spawn",
                    spent: spent.spawns,
                    max: budget.limits().max_spawns,
                });
            }
            Ok(None)
        })();
        if result.is_err() {
            decision.downgraded_to = Down::Refused;
        }
        let charged = charge.is_some();
        let delivered = self.decision(id, decision);
        if let Some(reason) = exhausted {
            self.note(SubagentNote::BudgetExhausted { reason });
        }
        // A persisted charge is a fact whether or not the decision reached the sink.
        if let Some(note) = charge {
            self.note(note);
        }
        match (result, delivered) {
            (Ok(Some(pid)), Err(error)) => {
                self.background.log(format!(
                    "[agents] spawn decision for {id} not delivered, proposal #{pid} stands: {error}"
                ));
                Ok(Some(pid))
            }
            (Ok(None), Err(error)) if charged => Err(ToolError::new(format!(
                "{error}; spawn budget charge applied, no subagent started"
            ))),
            (_, Err(error)) => Err(error),
            (result, Ok(())) => result,
        }
    }

    fn foreground(&self, id: &str, input: AgentInput, approved: bool) -> Result<String, ToolError> {
        std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            match self.gate(id, &input, approved)? {
                None => self.run_parsed(id, input, approved, &mut None),
                Some(id) => Ok(proposal_notice(id)),
            }
        }))
        .unwrap_or_else(|_| {
            self.cost_lost();
            self.background
                .log(format!("[agents] subagent {id} worker panicked"));
            Err(ToolError::child_credit_status_unknown())
        })
    }

    /// Dispatch a foreground or background request.
    pub fn dispatch(self: &Arc<Self>, call_id: &str, input: &str) -> Result<String, ToolError> {
        let parsed = self.parse(call_id, input)?;
        if !parsed.run_in_background {
            let approved = self
                .attendance
                .as_ref()
                .is_some_and(|a| a.replay.take(call_id, input));
            return self.foreground(call_id, parsed, approved);
        }
        if parsed.items.is_some() {
            return self.fan_out(call_id, &parsed);
        }
        let slot = self
            .admit(call_id, parsed.chosen())
            .map_err(|(_, error)| error)?;
        let active = slot.started;
        let slot = match self.gate_admitted(call_id, &parsed, slot)? {
            Reserved::Proposed(id) => return Ok(proposal_notice(id)),
            Reserved::Slot(slot) => slot,
        };
        self.start_background(call_id, parsed, slot)?;
        Ok(
            json!({"agent_id": call_id, "status": if active { "running" } else { "queued" }})
                .to_string(),
        )
    }

    /// The background path's first step: a slot, or one `refused` decision (cap or stop).
    fn admit(&self, id: &str, chosen: Chosen) -> Result<Reservation, (&'static str, ToolError)> {
        self.background.admit().map_err(|error| {
            let reason = if self.background.halted() {
                "stop"
            } else {
                "cap"
            };
            (reason, self.refuse(id, chosen, reason, error))
        })
    }

    /// An active slot is gated now; a queued one at its start (B5 D1).
    fn gate_admitted(
        &self,
        id: &str,
        parsed: &AgentInput,
        slot: Reservation,
    ) -> Result<Reserved, ToolError> {
        if slot.started {
            if let Some(id) = self.gate(id, parsed, false)? {
                return Ok(Reserved::Proposed(id));
            }
        }
        Ok(Reserved::Slot(slot))
    }

    /// chela#999 b2: one attempt per item, in index order, through the background path.
    /// Members start only after the loop, so the round knows its size before any can end.
    fn fan_out(self: &Arc<Self>, call_id: &str, parsed: &AgentInput) -> Result<String, ToolError> {
        self.fan_out_with(call_id, parsed, Self::start_background)
    }

    fn fan_out_with(
        self: &Arc<Self>,
        call_id: &str,
        parsed: &AgentInput,
        start: impl Fn(&Arc<Self>, &str, AgentInput, Reservation) -> Result<(), ToolError>,
    ) -> Result<String, ToolError> {
        let items = parsed.items.as_deref().unwrap_or_default();
        let n = items.len();
        let (mut outcomes, mut starts) = (Vec::with_capacity(n), Vec::new());
        let (mut refused, mut proposed, mut spawned) = (Vec::new(), Vec::new(), Vec::new());
        let mut full: Option<(&'static str, String)> = None;
        for (i, item) in items.iter().enumerate() {
            let id = format!("{call_id}#{i}");
            let input = AgentInput {
                prompt: format!("{}\n\n## Item {}/{n}\n{item}", parsed.prompt, i + 1),
                items: None,
                ..parsed.clone()
            };
            let reserved = match &full {
                // B6 D3: after a failed admit the rest are refused alike, never re-admitted.
                Some((reason, text)) => {
                    Err(self.refuse(&id, input.chosen(), reason, ToolError::new(text.clone())))
                }
                None => match self.admit(&id, input.chosen()) {
                    Ok(slot) => self.gate_admitted(&id, &input, slot),
                    Err((reason, error)) => {
                        full = Some((reason, error.to_string()));
                        Err(error)
                    }
                },
            };
            outcomes.push(match reserved {
                Ok(Reserved::Slot(slot)) => {
                    starts.push((i, id, input, slot));
                    None
                }
                Ok(Reserved::Proposed(pid)) => {
                    proposed.push(json!({"index": i, "proposal_id": pid}));
                    Some(ItemOutcome::not_run(
                        ItemStatus::Proposed,
                        proposal_notice(pid),
                    ))
                }
                Err(error) => {
                    refused.push(json!({"index": i, "reason": error.to_string()}));
                    Some(ItemOutcome::not_run(ItemStatus::Refused, error.to_string()))
                }
            });
        }
        // k = 0: no round and no notice; this result is the whole answer.
        let round_id = (!starts.is_empty()).then(|| call_id.to_string());
        let round = Arc::new(Round {
            id: call_id.to_string(),
            kind: parsed.subagent_type.clone(),
            members: starts.len(),
            state: Mutex::new((0, outcomes)),
        });
        // Attached before the first start: a panic below still ends every member.
        for (i, _, _, slot) in &mut starts {
            slot.round = Some((Arc::clone(&round), *i));
        }
        for (i, id, input, slot) in starts {
            let status = if slot.started { "running" } else { "queued" };
            match start(self, &id, input, slot) {
                Ok(()) => spawned.push(json!({"agent_id": id, "status": status})),
                Err(error) => refused.push(json!({"index": i, "reason": error.to_string()})),
            }
        }
        Ok(json!({"round_id": round_id, "spawned": spawned, "refused": refused, "proposed": proposed}).to_string())
    }

    fn start_background(
        self: &Arc<Self>,
        call_id: &str,
        parsed: AgentInput,
        slot: Reservation,
    ) -> Result<(), ToolError> {
        let builder = std::thread::Builder::new().name(format!("subagent-{call_id}"));
        self.start_background_with(call_id, parsed, slot, |run| builder.spawn(run).map(drop))
    }

    fn start_background_with(
        self: &Arc<Self>,
        call_id: &str,
        parsed: AgentInput,
        slot: Reservation,
        spawn: impl FnOnce(Box<dyn FnOnce() + Send>) -> std::io::Result<()>,
    ) -> Result<(), ToolError> {
        let kind = parsed.subagent_type.clone();
        let chosen = parsed.chosen();
        let admitted = slot.started;
        let (ctx, id) = (Arc::clone(self), call_id.to_string());
        // Keep the reservation recoverable until the OS accepts the worker thread.
        let held = Arc::new(Mutex::new(Some(slot)));
        let worker = Arc::clone(&held);
        let started = spawn(Box::new(move || {
            let mut slot = worker.lock().unwrap().take().expect("worker reservation");
            let mut cost = Some(0.0);
            let mut credit_stop = None;
            let run = || {
                if !admitted {
                    let mut refusal = None;
                    slot.wait(|| {
                        refusal = ctx.start_refusal(None);
                        refusal.is_some()
                    });
                    if let Some((reason, error)) = refusal {
                        let error = ToolError::new(format!("cancelled while queued: {error}"));
                        let error = ctx.refuse(&id, chosen, reason, error);
                        return (ItemStatus::Refused, error.to_string());
                    }
                    match ctx.gate(&id, &parsed, false) {
                        Err(error) => return (ItemStatus::Refused, error.to_string()),
                        Ok(Some(id)) => return (ItemStatus::Proposed, proposal_notice(id)),
                        Ok(None) => {}
                    }
                }
                ctx.background.track(&id, &kind);
                slot.entry = Some(id.clone());
                match ctx.run_parsed(&id, parsed, false, &mut cost) {
                    Ok(text) => (ItemStatus::Ok, text),
                    Err(error) => {
                        credit_stop = error.credit_stop();
                        (ItemStatus::Error, error.to_string())
                    }
                }
            };
            let (status, text) = std::panic::catch_unwind(std::panic::AssertUnwindSafe(run))
                .unwrap_or_else(|payload| {
                    ctx.cost_lost();
                    credit_stop = ToolError::child_credit_status_unknown().credit_stop();
                    cost = None;
                    let message = payload
                        .downcast_ref::<&str>()
                        .copied()
                        .or_else(|| payload.downcast_ref::<String>().map(String::as_str))
                        .unwrap_or("non-string panic");
                    (ItemStatus::Error, format!("{id} panicked: {message}"))
                });
            slot.credit_stop = credit_stop.map(|stop| Box::new((id.clone(), stop)));
            if slot.round.is_some() {
                slot.outcome = Some(ItemOutcome { status, text, cost });
            } else if slot.credit_stop.is_none() {
                let status = match status {
                    ItemStatus::Ok | ItemStatus::Proposed => "ok",
                    ItemStatus::Error | ItemStatus::Refused => "error",
                };
                slot.notice = Some(format!(
                    "Background agent {id} ({kind}) finished: {status}\n{text}"
                ));
            }
            drop(slot);
        }));
        started.map_err(|error| {
            let error = ToolError::new(format!("cannot start a background thread: {error}"));
            let error = if admitted {
                error
            } else {
                self.refuse(call_id, chosen, "interrupted", error)
            };
            let mut slot = held.lock().unwrap().take().unwrap();
            slot.outcome = Some(ItemOutcome {
                status: ItemStatus::Error,
                text: error.to_string(),
                cost: None,
            });
            error
        })
    }

    /// Several calls at once (B8). Results are in the order of `calls`.
    pub fn dispatch_all(
        self: &Arc<Self>,
        calls: &[(String, String, String)],
    ) -> Vec<Result<String, ToolError>> {
        std::thread::scope(|scope| {
            let handles: Vec<_> = calls
                .iter()
                .map(|(id, _, input)| scope.spawn(move || self.dispatch(id, input)))
                .collect();
            handles
                .into_iter()
                .zip(calls)
                .map(|(handle, (id, _, _))| {
                    handle.join().unwrap_or_else(|_| {
                        self.background
                            .log(format!("[agents] subagent {id} worker panicked"));
                        self.cost_lost();
                        Err(ToolError::child_credit_status_unknown())
                    })
                })
                .collect()
        })
    }

    fn run_parsed(
        &self,
        call_id: &str,
        input: AgentInput,
        approved: bool,
        // chela#999 b2: set to the child's exact cost once it ran (`None` = unknown).
        spent: &mut Option<f64>,
    ) -> Result<String, ToolError> {
        self.run_parsed_if(
            chela_policy::process_registry::process_tree_supervision_supported(),
            call_id,
            input,
            approved,
            spent,
        )
    }

    /// chela#1178 T4: refuses before the scratch dir and the spawn when the OS cannot
    /// supervise the process tree, so no subagent runs outside the group kill that reaps it.
    /// `supported` is a parameter so a test can drive the refusal on Linux.
    fn run_parsed_if(
        &self,
        supported: bool,
        call_id: &str,
        input: AgentInput,
        approved: bool,
        spent: &mut Option<f64>,
    ) -> Result<String, ToolError> {
        self.run_parsed_with(
            supported, call_id, input, approved, spent, None, None, None, None,
        )
        .tool
    }

    /// A spawn refusal: logs it to `[agents]` and builds the refusal. Every refusal in
    /// [`Self::run_parsed_with`] goes through here, so no path can skip the log (chela#157).
    fn refused_logged(&self, message: String) -> RunOut {
        self.background.log(format!("[agents] {message}"));
        RunOut::refused(message)
    }

    /// The one shared run body (chela#43 P3-d1): the agent-tool path ([`Self::run_blocking`]
    /// via [`Self::run_parsed_if`], `grant` `None`: admit through `self.ceiling` here, as
    /// before) and the ledger path ([`Self::run_granted`], `grant` `Some`: the supervisor's
    /// grant, no admit and no carve here). `per_call` is the per-call cancel token,
    /// honoured by `launch_refusal`, the `spawn_with_retry` cancellation closure and
    /// [`Self::wait`] next to the session token and a hard STOP.
    ///
    /// Returns both projections of the run: the exact tool-path result and the typed
    /// ledger-path outcome ([`RunOut`]).
    #[allow(clippy::too_many_arguments)]
    fn run_parsed_with(
        &self,
        supported: bool,
        call_id: &str,
        input: AgentInput,
        approved: bool,
        spent: &mut Option<f64>,
        grant: Option<Granted>,
        per_call: Option<&CancellationToken>,
        progress: Option<&AtomicU64>,
        irreversible_grant: Option<&IrreversibleGrant>,
    ) -> RunOut {
        // The gate charged the spawn budget before this point: every refusal below, on
        // whichever path, keeps that charge and says so (chela#132).
        let charged = match self.budget {
            Some(_) => "; spawn budget charge applied, no subagent started",
            None => "",
        };
        if !supported {
            return self.refused_logged(format!(
                "subagents are refused on this OS: process-tree supervision is unsupported{charged}"
            ));
        }
        if let Some((_, error)) = self.launch_refusal(per_call) {
            return self.refused_logged(format!("{error}{charged}"));
        }
        if let Some(reason) = self.budget.as_ref().and_then(|b| b.cost_closed()) {
            return self.refused_logged(format!(
                "{}{charged}",
                ProactiveBudget::limit_error(&reason)
            ));
        }
        // The id the child's writer computes, read before the spawn: an unknown cwd starts none.
        let task_id = match worker_task_id(&input.prompt) {
            Ok(id) => id,
            Err(error) => return self.refused_logged(format!("{error}{charged}")),
        };
        let def = match self.definition(&input.subagent_type) {
            Ok(def) => def,
            Err(error) => return self.refused_logged(format!("{error}{charged}")),
        };
        // chela#157 (110.3): before the admit, so a refused model carves nothing.
        // The child gets the registry-resolved id that was checked, not the alias.
        let model = resolve_model(
            input.model.as_deref(),
            def.model.as_deref(),
            &self.parent_model,
        );
        let registry = crate::agent_defs::child_model_registry();
        let model = match route_model(&model, &self.parent_model, registry.as_ref()) {
            Ok(model) => model,
            Err(error) => return self.refused_logged(format!("{error}{charged}")),
        };
        // The ledger path's grant is the supervisor's sealed admit (one admit, one carve);
        // the agent-tool path admits here, as before.
        let supervised = grant.is_some();
        let grant = match grant {
            Some(grant) => grant,
            None => match self.ceiling.admit(&Request::default()) {
                Ok(grant) => grant,
                Err(v) => {
                    // chela#43 P3-a2b-2 (I2-budget): an exhausted task cap names its own remedy.
                    let remedy = match &v {
                        CeilingViolation::BudgetExhausted | CeilingViolation::Budget(_) => {
                            BUDGET_REMEDY
                        }
                        _ => CEILING_REMEDY,
                    };
                    let error =
                        format!("subagent refused by capability ceiling: {v} ({remedy}){charged}");
                    return self.refused_logged(error);
                }
            },
        };
        if let Some(warning) = grant.mailbox_off() {
            self.background.log(warning);
        }
        let (tools, dropped) = allowed_for(&def, grant.tools());
        let approval_note = self.approval_refusal_note(&tools);
        let launch = grant.narrow_tools(&tools).render();
        // chela#43 P3-a2b-2 (I2-budget): the carve admitted at render is refunded when this
        // launch drops without a successful spawn; the errors below say so (B5).
        let refunded = match launch.carve_micros() {
            Some(micros) => format!(
                "; task budget carve {} refunded",
                chela_context::paid_budget::micros_to_usd(micros)
            ),
            None => String::new(),
        };
        let child_agent_id = safe_id(&format!("{}-{}", self.parent_agent_id, def.name));
        let failed = |what: String| format!("{what}{charged}{refunded}");
        let scratch = match Scratch::new() {
            Ok(scratch) => scratch,
            Err(e) => return self.refused_logged(failed(format!("scratch dir: {e}"))),
        };
        let write = |name: &str, text: &str| -> Result<PathBuf, String> {
            let path = scratch.0.join(name);
            std::fs::write(&path, text)
                .map(|()| path)
                .map_err(|e| failed(format!("cannot write {name}: {e}")))
        };
        let prompt_file = match write("prompt.md", &input.prompt) {
            Ok(path) => path,
            Err(message) => return self.refused_logged(message),
        };
        let system_file = match write("system.md", &def.body) {
            Ok(path) => path,
            Err(message) => return self.refused_logged(message),
        };
        let result_path = scratch.0.join("result.json");
        let stderr_path = scratch.0.join("stderr.log");
        let full_text_path = scratch.0.join("full.txt");

        let stderr = match std::fs::File::create(&stderr_path) {
            Ok(stderr) => stderr,
            Err(e) => return self.refused_logged(failed(format!("cannot create stderr log: {e}"))),
        };
        let flags = [
            ("--prompt-file", prompt_file.into_os_string()),
            ("--result", result_path.clone().into_os_string()),
            ("--model", model.clone().into()),
            ("--system-prompt-file", system_file.into_os_string()),
        ];
        let mut env = vec![
            ("CHELA_EVENT_LOG".into(), "1".into()),
            (
                "CHELA_SUBAGENT_FULL_TEXT".into(),
                full_text_path.clone().into(),
            ),
            ("CHELA_PARENT_CALL_ID".into(), call_id.into()),
            ("CHELA_AGENT_ID".into(), child_agent_id.clone().into()),
            ("CHELA_SESSION_NAME".into(), child_agent_id.clone().into()),
        ];
        if let Some(grant) = irreversible_grant {
            env.push((IRREVERSIBLE_GRANT_ENV.into(), grant.render().into()));
        }
        let req = child_request(&self.chela_bin, flags, env, stderr);

        if let Some((_, error)) = self.launch_refusal(per_call) {
            return self.refused_logged(format!("{error}{charged}{refunded}"));
        }
        self.note(SubagentNote::Start {
            call_id: call_id.to_string(),
            subagent_type: def.name.clone(),
            model: model.clone(),
            child_agent_id: child_agent_id.clone(),
        });
        // chela#759: the same one site for foreground, parallel, background and fan-out.
        self.background
            .child_start(call_id, &def.name, input.run_in_background);
        let started = Instant::now();
        let spawned_at = SystemTime::now();
        // R4 S1: a panic from here on still unpins the row (a no-op after `end`).
        let _live = LiveRow(&self.background, call_id, started);
        // One closing note for every path, spawn failure included: a start with no end
        // would read as a pass still running (review F4).
        let end = |status: &'static str,
                   cost_usd: Option<f64>,
                   child_log: Option<String>,
                   reason: Option<SubagentEndReason>| {
            self.background
                .child_end(call_id, status, started.elapsed(), cost_usd);
            self.note(SubagentNote::End {
                call_id: call_id.to_string(),
                status,
                duration_secs: started.elapsed().as_secs_f64(),
                cost_usd,
                child_log,
                reason,
            });
        };
        let shutdown_refusal = || {
            let message = format!("{}{charged}{refunded}", self.shutdown_error());
            end(
                "error",
                None,
                None,
                Some(SubagentEndReason::Message(message.clone())),
            );
            self.refused_logged(message)
        };
        if chela_providers::process_group::shutting_down() {
            return shutdown_refusal();
        }
        let cancelled = || {
            self.launch_refusal(per_call).is_some()
                || chela_providers::process_group::shutting_down()
                || (!approved
                    && write_capable(&tools, self.ceiling.approval_tools())
                    && self
                        .attendance
                        .as_ref()
                        .is_some_and(|a| a.attendance.unattended()))
        };
        chela_policy::process_registry::seam("subagent-before-gate");
        let spawn = match chela_policy::process_registry::begin_group_spawn() {
            Ok(spawn) => spawn,
            Err(_) => return shutdown_refusal(),
        };
        let spawned = launch.spawn_with(req, |s| spawn_with_retry(s, cancelled));
        // chela#149 A2: keep the carve reserved through the wait, even across task resets.
        let child = match spawned {
            Ok(child) => child,
            Err(e) => {
                drop(spawn);
                let refuse = |message: String| {
                    end(
                        "error",
                        None,
                        None,
                        Some(SubagentEndReason::Message(message.clone())),
                    );
                    self.refused_logged(message)
                };
                let stop = || match chela_providers::process_group::shutting_down() {
                    true => Some(self.shutdown_error().to_string()),
                    false => self
                        .launch_refusal(per_call)
                        .map(|(_, error)| error.to_string()),
                };
                if let Some(error) = cancel_stop(&e, stop) {
                    return refuse(format!("{error}{charged}{refunded}"));
                }
                let e = match e {
                    SpawnError::Io(e) => e.to_string(),
                    cancel @ SpawnError::Cancelled => cancel.to_string(),
                    refused => {
                        let bin = self.chela_bin.display();
                        let error = format!("cannot start {bin}: refused: {refused}");
                        return refuse(failed(error));
                    }
                };
                return refuse(failed(format!(
                    "cannot start {}: {e}",
                    self.chela_bin.display()
                )));
            }
        };
        let pid = child.id();
        // chela#59: from the spawn on, ONE owner signals and reaps the leader.
        let owner = ReapOwner::with_fast_exit(child, true);
        // chela#1440: from the spawn on, a panic in this frame must not orphan the child.
        let mut panic_guard = ReapGuard::new(&owner);
        chela_policy::process_registry::seam("subagent-spawned");
        // Tracked from the spawn on, not from the wait (chela#1008): a one-shot exit's
        // sweep must not miss a child that is already running.
        // chela#1010: refused once shutdown has begun — the registration killed the
        // group; reap the leader and fail the call. The refusal text is
        // `shutdown_refusal()`, so the message equals `shutdown_error()`'s (chela#1212).
        let tracked = TrackedGroup::with_owner(pid, ReapOwner::sweep_handle(&owner));
        drop(spawn);
        let group = match tracked {
            Ok(group) => group,
            Err(refused) => {
                let note = owner.kill_and_reap();
                // The child started and was stopped, so the plain charge note ("no subagent
                // started") would be wrong here (chela#157).
                let stopped = match self.budget {
                    Some(_) => "; spawn budget charge applied, a subagent started and was stopped",
                    None => "",
                };
                let message = with_note(
                    format!(
                        "cannot start {}: {refused}{stopped}",
                        self.chela_bin.display()
                    ),
                    note,
                );
                end(
                    "error",
                    None,
                    None,
                    Some(SubagentEndReason::Message(message.clone())),
                );
                self.background.log(format!("[agents] {message}"));
                // The child was spawned before this refusal and then killed/reaped: it ran,
                // so the typed outcome is `Ran(Stopped, "shutdown")`, not `Refused` (review L4).
                return RunOut::ran(
                    Err(ToolError::new(message)),
                    ran_result(
                        task_id,
                        WorkerStatus::Stopped,
                        "shutdown".to_owned(),
                        -1,
                        String::new(),
                        None,
                        child_cost_summary(None),
                        started.elapsed().as_secs_f64(),
                        false,
                        Vec::new(),
                    ),
                );
            }
        };
        // Where main has it (after the spawn, so a refused or failed spawn prints no floor
        // note); R2 I2: through the note queue, above any pinned rows.
        let cap = effective_caller_cap(
            input.timeout_secs,
            self.caller_timeout_floor,
            |requested, floor| {
                self.background.log(format!(
                    "[agents] timeout_secs {requested} raised to floor {floor}"
                ));
            },
        );
        let outcome = self.wait(
            call_id,
            &owner,
            cap,
            group,
            &child_agent_id,
            spawned_at,
            per_call,
            progress,
        );
        panic_guard.disarm();
        // After the wait: the child creates its log during startup, so a lookup right
        // after spawn would usually find nothing.
        let child_log = find_child_log(&self.logs(), &child_agent_id, pid, spawned_at);
        let result_read = read_child_result(&result_path);
        let result: Option<ChildResult> = match &result_read {
            Ok(text) => match serde_json::from_str::<ChildResult>(text) {
                Ok(result) => Some(result),
                Err(err) => {
                    self.background.log(format!(
                        "[agents] child result {} unreadable: {:?} at line {} column {}",
                        result_path.display(),
                        err.classify(),
                        err.line(),
                        err.column()
                    ));
                    None
                }
            },
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => None,
            Err(err) => {
                self.background.log(format!(
                    "[agents] child result {} unreadable: {:?}",
                    result_path.display(),
                    err.kind()
                ));
                None
            }
        };
        let reported = result
            .as_ref()
            .and_then(|r| r.cost.as_ref())
            .and_then(ChildCost::exact_usd);
        // chela#999 PR-2: every end after a start reports its cost once, here. No result, no
        // cost object, or a partial one is an unknown cost (fail closed under a cap).
        // chela#1059 L3: a child that did not exit by itself may have left a forged report: its
        // figure still counts (spend never goes down) and the cost is also unknown.
        let exited_itself = matches!(&outcome, Wait::Exited(exit) if exit.code().is_some());
        // chela#1059 item 3: the forged figure must not flow upward either. The budget
        // charge below still counts it, but `spent` and the End note report unknown.
        let cost = reported.filter(|_| exited_itself);
        *spent = cost;
        // The typed `Ran` result's shared parts: the task id the child's own writer would
        // compute, its cost report (unknown when it did not exit by itself: a forged
        // report never flows upward, chela#1059 L3) and the wall time.
        let typed_cost = if exited_itself {
            child_cost_summary(result.as_ref().and_then(|r| r.cost.as_ref()))
        } else {
            child_cost_summary(None)
        };
        let irreversible_requests = result
            .as_ref()
            .filter(|_| exited_itself)
            .map_or_else(Vec::new, |r| r.irreversible_requests.clone());
        let duration_secs = started.elapsed().as_secs_f64();
        let ran_out = |tool: Result<String, ToolError>,
                       status: WorkerStatus,
                       exit_reason: String,
                       exit_code: i32,
                       summary: String,
                       full: Option<String>,
                       truncated: bool| {
            RunOut::ran(
                tool,
                ran_result(
                    task_id.clone(),
                    status,
                    exit_reason,
                    exit_code,
                    summary,
                    full,
                    typed_cost.clone(),
                    duration_secs,
                    truncated,
                    irreversible_requests.clone(),
                ),
            )
        };
        let finish = |status: &'static str, reason: Option<SubagentEndReason>| {
            if let Some(budget) = &self.budget {
                match result.as_ref().and_then(|r| r.cost.as_ref()) {
                    Some(c) => {
                        let tokens = c.input_tokens.saturating_add(c.output_tokens);
                        let cause = if c.usage_missing_calls > 0 {
                            "a child call reported no usage"
                        } else if c.unpriced_calls > 0 {
                            "a child call had no price"
                        } else {
                            "a child cost report had no USD figure"
                        };
                        budget.add_cost_from(c.usd, Some(tokens), cause);
                        if c.usage_missing_calls > 0 {
                            budget.add_cost_from(None, None, cause);
                        } else if c.unpriced_calls > 0 {
                            budget.add_cost_from(None, Some(0), cause);
                        }
                    }
                    None => budget.add_cost_from(None, None, "a child left no cost report"),
                }
                if !exited_itself {
                    budget.add_cost_from(None, None, "a child was stopped before it exited");
                }
            }
            end(status, cost, child_log.clone(), reason);
        };
        let fail = |status: &'static str,
                    message: String,
                    worker_status: WorkerStatus,
                    exit_reason: String,
                    exit_code: i32| {
            finish(status, Some(SubagentEndReason::Message(message.clone())));
            ran_out(
                Err(ToolError::new(message)),
                worker_status,
                exit_reason,
                exit_code,
                String::new(),
                None,
                false,
            )
        };
        if !matches!(&outcome, Wait::Exited(exit) if exit.success()) {
            let exited = matches!(&outcome, Wait::Exited(_));
            let exit_code = match &outcome {
                Wait::Exited(exit) => exit.code().unwrap_or(-1),
                _ => -1,
            };
            let (status, detail) = match outcome {
                Wait::Exited(exit) => (
                    "error",
                    exit.code().map_or_else(
                        || format!("killed by signal {}", crate::bash::exit_signal(&exit)),
                        |code| format!("exited {code}"),
                    ),
                ),
                Wait::Stalled(note) => (
                    "timeout",
                    with_note(
                        format!("stalled: no progress for {}s", self.stall.as_secs()),
                        note,
                    ),
                ),
                Wait::CapReached(cap, note) => (
                    "timeout",
                    with_note(
                        format!("timed out after {}s (caller cap)", cap.as_secs()),
                        note,
                    ),
                ),
                Wait::Cancelled(note) => {
                    return fail(
                        "interrupted",
                        with_note("interrupted".to_string(), note),
                        WorkerStatus::Stopped,
                        "interrupted".to_owned(),
                        -1,
                    );
                }
                Wait::Halted(note) => {
                    return fail(
                        "interrupted",
                        with_note(
                            "proactive_hard_stop: stopped by a hard STOP file".to_string(),
                            note,
                        ),
                        WorkerStatus::Stopped,
                        "proactive_hard_stop".to_owned(),
                        -1,
                    );
                }
                Wait::Failed(e) => {
                    let message = format!("waiting for the subagent failed: {e}");
                    return fail("error", message.clone(), WorkerStatus::Error, message, -1);
                }
            };
            let result_reason = result.as_ref().and_then(|r| r.exit_reason.as_deref());
            let events = child_log
                .as_deref()
                .map(|path| fatal_error(Path::new(path), &|l| self.background.log(l)));
            let event_reason = events
                .as_ref()
                .and_then(|event| event.as_ref().ok())
                .and_then(|(reason, _, _)| *reason);
            let fatal_cut = matches!(&events, Some(Ok((_, _, true))));
            if let Some(stop) = child_exit_stop(result_reason, events.as_ref(), exited) {
                let reason = stop.to_string();
                let cut = fatal_cut
                    && stop
                        .credit_stop()
                        .is_some_and(|e| e.kind() == "child_credit_status_unknown");
                finish(
                    "error",
                    Some(SubagentEndReason::Message(if cut {
                        CUT_END_REASON.into()
                    } else {
                        reason.clone()
                    })),
                );
                return ran_out(
                    Err(stop),
                    WorkerStatus::Error,
                    reason,
                    exit_code,
                    String::new(),
                    None,
                    false,
                );
            }
            let (stderr_tail, cut) = read_stderr_tail(&stderr_path);
            let fatal_text = events
                .as_ref()
                .and_then(|event| event.as_ref().ok())
                .and_then(|(_, message, _)| message.as_deref());
            if exit_code == chela_transport::ExitCode::Internal.code()
                && matches!(&result_read, Err(e) if e.kind() == std::io::ErrorKind::NotFound)
            {
                // A clipped first line is not evidence of a refusal.
                let lines = if cut {
                    stderr_tail.split_once('\n').map_or("", |(_, rest)| rest)
                } else {
                    &stderr_tail
                };
                if let Some((reason, message)) = hooks_refusal(&stderr_path, lines, fatal_text) {
                    let summary = if reason == "hooks_changed" && supervised {
                        "Hooks in config.json changed during the batch, so the task did not run. Restore them or keep the new ones. Find the ID with `chela tasks list`, run `chela tasks retry <id>`, then restart the batch."
                    } else {
                        message
                    };
                    finish("error", Some(SubagentEndReason::Message(summary.into())));
                    return ran_out(
                        Err(ToolError::new(message.to_string())),
                        WorkerStatus::Error,
                        reason.to_owned(),
                        exit_code,
                        summary.to_string(),
                        None,
                        false,
                    );
                }
            }
            // Keep ordinary tool-call error handling, but let the ledger supervisor
            // evaluate a report from a child whose typed block agrees with its exit.
            if exit_code == chela_transport::ExitCode::Blocked.code()
                && result.as_ref().is_some_and(|r| {
                    r.status.as_deref() == Some(WorkerStatus::Blocked.as_str())
                        && !irreversible_requests.is_empty()
                })
            {
                let blocked = result.as_ref().expect("typed blocked result");
                let message = format!("child {detail}");
                finish(status, Some(SubagentEndReason::Message(message.clone())));
                return ran_out(
                    Err(ToolError::new(message)),
                    WorkerStatus::Blocked,
                    result_reason
                        .filter(|r| !r.is_empty())
                        .unwrap_or("blocked")
                        .to_owned(),
                    exit_code,
                    blocked.summary.clone(),
                    None,
                    blocked.truncated,
                );
            }
            let exit_reason = || match fatal_text.filter(|text| !text.trim().is_empty()) {
                _ if fatal_cut => SubagentEndReason::Message(CUT_END_REASON.into()),
                Some(text) => SubagentEndReason::Fatal(text.into()),
                None if cut => SubagentEndReason::Message(CUT_END_REASON.into()),
                None => SubagentEndReason::Stderr {
                    exit: format!("child {detail}"),
                    text: stderr_tail.clone(),
                },
            };
            if exited && result_reason.is_none_or(str::is_empty) && !matches!(events, Some(Ok(_))) {
                let reason = if events.is_none() {
                    "missing"
                } else {
                    "unreadable"
                };
                let message =
                    format!("no readable exit reason in result.json and events log {reason}");
                self.background.log(format!(
                    "[chela] child {pid} ({status}): {message}; stopping parent turn"
                ));
                let error = ToolError::child_credit_status_unknown();
                finish(status, Some(exit_reason()));
                return ran_out(
                    Err(error),
                    WorkerStatus::Error,
                    message,
                    exit_code,
                    String::new(),
                    None,
                    false,
                );
            }
            if exited {
                let reason = exit_reason();
                let fatal = events.map_or(Ok(None), |event| event.map(|(_, message, _)| message));
                // chela#461: the typed result keeps the cause: the summary the child wrote
                // (only when it exited by itself, chela#1059), else its fatal event.
                let summary = (result.as_ref())
                    .filter(|_| exited_itself)
                    .map(|r| r.summary.clone())
                    .filter(|s| !s.trim().is_empty())
                    .or_else(|| fatal.clone().ok().flatten())
                    .unwrap_or_default();
                let diagnostic = exit_detail(stderr_tail.trim(), fatal);
                let typed_reason = result_reason
                    .filter(|r| !r.is_empty())
                    .map(str::to_owned)
                    .or_else(|| event_reason.map(str::to_owned))
                    .unwrap_or_else(|| detail.clone());
                let message = format!("child {detail}: {diagnostic}");
                finish(status, Some(reason));
                return ran_out(
                    Err(ToolError::new(message)),
                    WorkerStatus::Error,
                    typed_reason,
                    exit_code,
                    summary,
                    None,
                    false,
                );
            }
            return fail(
                status,
                detail,
                WorkerStatus::Error,
                "timeout".to_owned(),
                exit_code,
            );
        }
        // chela#912 (review #897 R2): distinguish a read or parse failure from a
        // genuinely empty summary — a swallowed error here makes the fell_back
        // warning unreachable and hides the cause behind one "empty result".
        let result = match result_read {
            Ok(text) => match serde_json::from_str::<ChildResult>(&text) {
                Ok(r) => r,
                Err(e) => {
                    let message = format!(
                        "result.json unparseable at {}: {:?} at line {} column {}",
                        result_path.display(),
                        e.classify(),
                        e.line(),
                        e.column()
                    );
                    return fail("error", message.clone(), WorkerStatus::Error, message, 0);
                }
            },
            Err(e) => {
                let message = format!("cannot read result.json at {}: {e}", result_path.display());
                return fail("error", message.clone(), WorkerStatus::Error, message, 0);
            }
        };
        // The full final text, when the child wrote it (capped at 256 KiB); else the
        // 500-character WorkerResult summary, flagged when it was cut. An absent file
        // is the normal fell-back case; any other read failure is named in the warning
        // below rather than looking like a save the child skipped.
        let mut read_error = None;
        // chela#912: a full text past the cap is cut, and the cut is named below (B6a R1:
        // even when the kept part is blank and the summary stands in).
        let mut full_cut = false;
        let full = match std::fs::read(&full_text_path) {
            Ok(b) => {
                full_cut = b.len() > FULL_TEXT_CAP;
                let text = String::from_utf8_lossy(&b[..b.len().min(FULL_TEXT_CAP)]);
                Some(text.into_owned()).filter(|t| !t.trim().is_empty())
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
            Err(e) => {
                read_error = Some(e);
                None
            }
        };
        let fell_back = full.is_none();
        let truncated = fell_back && result.truncated;
        // The full child text (capped at 256 KiB) is carried in the typed result's
        // `artifacts`; `summary` (the full text when the child wrote it, else its own
        // 500-char summary) is capped at 500 chars by `WorkerResult::capped`.
        let typed_full = full.clone();
        let summary = full.unwrap_or(result.summary);
        if summary.trim().is_empty() {
            // chela#897 R3 (silent-failure-hunter): the child's "no summary extractable"
            // diagnostic dies with the Scratch dir on this path — carry its stderr tail
            // the way the non-zero-exit path already does.
            let (tail, cut) = read_stderr_tail(&stderr_path);
            let message = if tail.trim().is_empty() {
                "empty result".to_string()
            } else {
                format!("empty result: {}", tail.trim())
            };
            let reason = if cut {
                CUT_END_REASON.to_string()
            } else if tail.is_empty() {
                "empty result".to_string()
            } else {
                format!("empty result: {tail}")
            };
            finish("error", Some(SubagentEndReason::Message(reason)));
            return ran_out(
                Err(ToolError::new(message.clone())),
                WorkerStatus::Error,
                message,
                0,
                String::new(),
                None,
                false,
            );
        }
        finish("ok", None);
        let mut out = format!("[subagent {} · {model}", def.name);
        if let Some(log) = &child_log {
            out.push_str(&format!(" · log {log}"));
        }
        out.push(']');
        if !dropped.is_empty() {
            out.push_str(&format!(
                "\n[warning: tools not available to this subagent and dropped: {}]",
                dropped.join(", ")
            ));
        }
        if let Some(note) = &approval_note {
            out.push_str(&format!("\n[warning: {note}]"));
        }
        if fell_back {
            // chela#878: the child's save warning dies with the Scratch dir — the parent names the fallback.
            // chela#897 R3 (silent-failure-hunter): a read failure is not a save failure —
            // an unreadable full text must not read as one the child skipped.
            // chela#897 R6: one builder for every arm, so the fallback always names a cause.
            out.push_str(&format!(
                "\n{}",
                fallback_warning(read_error.as_ref(), &stderr_path)
            ));
        }
        if full_cut {
            out.push_str("\n[warning: the subagent's full text was cut at 256 KiB]");
        }
        if truncated {
            out.push_str(
                "\n[warning: the subagent's result was truncated (summary cap, list caps, or a \
                 trimmed or sanitized git field)]",
            );
        }
        out.push('\n');
        out.push_str(summary.trim());
        // R1-8: a zero-exit ledger child can stop without completing. Keep the
        // legacy success mapping for ordinary subagents and results without reports.
        let status = zero_exit_status(supervised, &irreversible_requests, result.status.as_deref());
        ran_out(
            Ok(out),
            status,
            result
                .exit_reason
                .filter(|r| !r.is_empty())
                .unwrap_or_else(|| "done".to_owned()),
            0,
            summary,
            typed_full,
            full_cut || truncated,
        )
    }

    /// Run one admitted in-process child with the supervisor's `grant` and a per-call
    /// `cancel` token (chela#43 P3-d1, invariant I2): the same gate, scratch, spawn and
    /// wait as [`Self::run_blocking`], through one shared body ([`Self::run_parsed_with`]).
    ///
    /// Differences from `run_blocking`:
    /// - the tools and capability tail come from `grant` (`allowed_for(&def,
    ///   grant.tools())`, then `narrow_tools` + `render`), with no `ceiling.admit` here:
    ///   the supervisor admitted the grant once and it carries the one budget carve;
    /// - `cancel` is honoured by [`Self::launch_refusal`], the `spawn_with_retry`
    ///   cancellation closure and [`Self::wait`], next to the session token and hard STOP;
    /// - the result is typed ([`InprocOutcome`]): `Proposed` for an unattended
    ///   write-capable child at the gate (never spawned), `Refused` for a gate or launch
    ///   refusal before any child ran, `Ran(WorkerResult)` for a child that ran.
    ///
    /// A runner panic yields `Ran(Error, "panic")` and [`Self::cost_lost`] (R0 §12).
    pub fn run_granted(
        &self,
        call_id: &str,
        input: AgentInput,
        grant: Granted,
        cancel: CancellationToken,
        progress: Option<&AtomicU64>,
        irreversible_grant: Option<&IrreversibleGrant>,
    ) -> InprocOutcome {
        let began = Instant::now();
        let task_id = match worker_task_id(&input.prompt) {
            Ok(id) => id,
            Err(error) => return self.refused_logged(error).inproc,
        };
        std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let invalid = |error: ToolError| {
                InprocOutcome::Refused(
                    self.refuse(call_id, input.chosen(), "invalid_input", error)
                        .to_string(),
                )
            };
            if let Err(error) = validate_input(&input) {
                return invalid(error);
            }
            if input.run_in_background {
                return invalid(ToolError::new(
                    "run_granted does not take run_in_background; use dispatch",
                ));
            }
            match self.gate_with(call_id, &input, false, Some(&cancel), Some(grant.tools())) {
                Ok(Some(id)) => InprocOutcome::Proposed(id),
                Ok(None) => {
                    let mut spent = None;
                    self.run_parsed_with(
                        chela_policy::process_registry::process_tree_supervision_supported(),
                        call_id,
                        input,
                        false,
                        &mut spent,
                        Some(grant),
                        Some(&cancel),
                        progress,
                        irreversible_grant,
                    )
                    .inproc
                }
                Err(error) => InprocOutcome::Refused(error.to_string()),
            }
        }))
        .unwrap_or_else(|_| {
            self.cost_lost();
            self.background
                .log(format!("[agents] subagent {call_id} worker panicked"));
            InprocOutcome::Ran(ran_result(
                task_id,
                WorkerStatus::Error,
                "panic".to_owned(),
                -1,
                String::new(),
                None,
                child_cost_summary(None),
                began.elapsed().as_secs_f64(),
                false,
                Vec::new(),
            ))
        })
    }

    fn logs(&self) -> PathBuf {
        self.logs_dir.clone().unwrap_or_else(|| {
            chela_kernel::default_home().map_or_else(|_| PathBuf::from("."), |h| h.join("logs"))
        })
    }

    #[allow(clippy::too_many_arguments)]
    fn wait(
        &self,
        call_id: &str,
        owner: &ReapOwner,
        cap: Option<Duration>,
        group: TrackedGroup,
        child_agent_id: &str,
        spawned_at: SystemTime,
        per_call: Option<&CancellationToken>,
        progress_counter: Option<&AtomicU64>,
    ) -> Wait {
        let pid = owner.pid();
        let (logs, began) = (self.logs(), Instant::now());
        let (mut progress, mut last_progress, mut tick) =
            (Progress::new(child_agent_id, spawned_at), began, 0u32);
        loop {
            match owner.poll_reap(|| {}) {
                Ok(Some(status)) => {
                    // chela#1444 I2: reaped — the owner has recorded it, so from here no
                    // path signals the pid.
                    chela_policy::process_registry::seam("subagent-reaped");
                    // chela#307 (Q3): the group must not outlive the leader. Kills and reaps
                    // what it left behind through pidfds, never by `-pgid` (now reusable).
                    let _ = owner.sweep_orphans(REAP_GRACE);
                    // Drain the snapshot of calls logged since the last poll before publishing the finish summary.
                    if let Some((tools, last)) = progress.finish(&logs, pid) {
                        if let Some(counter) = progress_counter {
                            counter.fetch_add(1, Ordering::Relaxed);
                        }
                        self.progress_note(call_id, tools, last);
                    }
                    return Wait::Exited(status);
                }
                Ok(None) => {}
                Err(e) => {
                    // chela#145 item 8: any error other than a leader that is gone (ECHILD)
                    // leaves the child possibly running, so end it through the owner rather
                    // than return with it alive. The owner keeps the reserve charged unless
                    // the reap is confirmed.
                    if !owner.is_gone() {
                        let note = owner.terminate();
                        return Wait::Failed(with_note(e.to_string(), note));
                    }
                    // ECHILD: reaped elsewhere. The group is still swept through pidfds.
                    let _ = owner.sweep_orphans(REAP_GRACE);
                    return Wait::Failed(e.to_string());
                }
            }
            // Read per poll, not captured at build: the process-wide token (session
            // mode, or plain --interactive, chela#827 PR-A) is installed after this build (chela#750 review F2).
            let halted = self.background.halted();
            let cancelled = halted
                || per_call.is_some_and(CancellationToken::is_cancelled)
                || self
                    .cancel
                    .as_ref()
                    .or_else(|| chela_kernel::interrupt::session_token())
                    .is_some_and(CancellationToken::is_cancelled);
            if let Some((tools, last)) = (tick % SCAN_EVERY == 0)
                .then(|| progress.advance(&logs, pid))
                .flatten()
            {
                if let Some(counter) = progress_counter {
                    counter.fetch_add(1, Ordering::Relaxed);
                }
                last_progress = Instant::now();
                self.background.touch(call_id);
                self.progress_note(call_id, tools, last);
            }
            tick = tick.wrapping_add(1);
            let capped = cap.filter(|c| began.elapsed() >= *c);
            let stalled = last_progress.elapsed() >= self.stall;
            if cancelled || capped.is_some() || stalled {
                let note = owner.terminate();
                drop(group);
                return match capped {
                    _ if halted => Wait::Halted(note),
                    _ if cancelled => Wait::Cancelled(note),
                    Some(c) => Wait::CapReached(c, note),
                    None => Wait::Stalled(note),
                };
            }
            std::thread::sleep(POLL);
        }
    }
}

/// The credit stop for a failed child, from its result reason and its events log. An unknown
/// credit status keeps the child's readable fatal message (capped by the reader), so the
/// parent sees why the child failed (chela#1263 item 3).
fn child_exit_stop(
    result_reason: Option<&str>,
    events: Option<&ChildFatal>,
    exited: bool,
) -> Option<ToolError> {
    let (event_reason, message) = match events {
        Some(Ok((reason, message, _))) => (*reason, message.as_deref()),
        _ => (None, None),
    };
    let stop = child_credit_stop(result_reason, event_reason, exited)?;
    let unknown = stop.credit_stop()?.kind() == "child_credit_status_unknown";
    Some(match message {
        Some(message) if unknown => stop.with_detail(&format!("Child fatal: {message}")),
        _ => stop,
    })
}

fn child_credit_stop(
    result_reason: Option<&str>,
    event_reason: Option<&str>,
    exited: bool,
) -> Option<ToolError> {
    let reasons = [result_reason, event_reason];
    if reasons.contains(&Some("credits_exhausted")) {
        Some(ToolError::child_credits_exhausted())
    } else if exited && reasons.contains(&Some("child_credit_status_unknown")) {
        Some(ToolError::child_credit_status_unknown())
    } else {
        None
    }
}

enum Wait {
    Exited(std::process::ExitStatus),
    Stalled(Option<String>),
    CapReached(Duration, Option<String>),
    Cancelled(Option<String>),
    /// A hard STOP file takes precedence over cancellation.
    Halted(Option<String>),
    Failed(String),
}

/// The pid a macOS subagent watches (chela#1008); set only by the kernel's `die_with_parent`
/// (`SpawnRequest::die_with_parent`).
#[cfg(target_os = "macos")]
pub const PARENT_PID_ENV: &str = "CHELA_SUBAGENT_PARENT_PID";

/// Arm the parent watch before parsing. Call before starting any other thread.
#[cfg(target_os = "macos")]
pub fn watch_parent_from_env() -> Result<(), String> {
    let Some(raw) = std::env::var_os(PARENT_PID_ENV) else {
        return Ok(());
    };
    std::env::remove_var(PARENT_PID_ENV);
    let parent = raw
        .to_str()
        .and_then(|s| s.parse::<libc::pid_t>().ok())
        .filter(|pid| *pid > 1)
        .ok_or_else(|| format!("{PARENT_PID_ENV} is not a process id: {raw:?}"))?;
    // SAFETY: kqueue takes no arguments.
    let kq = unsafe { libc::kqueue() };
    if kq < 0 {
        return Err(format!("kqueue: {}", std::io::Error::last_os_error()));
    }
    // SAFETY: an all-zero kevent is a valid value; the fields set below complete it.
    let mut change: libc::kevent = unsafe { std::mem::zeroed() };
    change.ident = parent as libc::uintptr_t;
    change.filter = libc::EVFILT_PROC;
    change.flags = libc::EV_ADD | libc::EV_ONESHOT;
    change.fflags = libc::NOTE_EXIT;
    // SAFETY: one valid change record, no event buffer, no timeout.
    if unsafe { libc::kevent(kq, &change, 1, std::ptr::null_mut(), 0, std::ptr::null()) } < 0 {
        let error = std::io::Error::last_os_error();
        if error.raw_os_error() == Some(libc::ESRCH) {
            die_with_group(); // the parent is already gone
        }
        return Err(format!("kevent(EVFILT_PROC, {parent}): {error}"));
    }
    // SAFETY: getppid takes no arguments. The parent may have exited before the watch.
    if unsafe { libc::getppid() } != parent {
        die_with_group();
    }
    // SAFETY: sets a mask on this thread; its new watcher inherits it.
    let old = unsafe {
        let (mut all, mut old) = (std::mem::zeroed(), std::mem::zeroed());
        libc::sigfillset(&mut all);
        let rc = libc::pthread_sigmask(libc::SIG_BLOCK, &all, &mut old);
        if rc != 0 {
            return Err(std::io::Error::from_raw_os_error(rc).to_string());
        }
        old
    };
    let watch = std::thread::Builder::new()
        .name("parent-watch".into())
        .spawn(move || loop {
            // SAFETY: as above; one zeroed slot for the event.
            let mut event: libc::kevent = unsafe { std::mem::zeroed() };
            let n =
                unsafe { libc::kevent(kq, std::ptr::null(), 0, &mut event, 1, std::ptr::null()) };
            if n < 0 && std::io::Error::last_os_error().raw_os_error() == Some(libc::EINTR) {
                continue;
            }
            die_with_group(); // the parent exited, or the watch broke: fail closed
        });
    // SAFETY: the successful mask change initialized `old`.
    unsafe { libc::pthread_sigmask(libc::SIG_SETMASK, &old, std::ptr::null_mut()) };
    watch
        .map(drop)
        .map_err(|e| format!("parent-watch thread: {e}"))
}

#[cfg(target_os = "macos")]
fn die_with_group() -> ! {
    chela_policy::process_registry::fast_sweep_for_exit(exit_parent_watch)
}

#[cfg(target_os = "macos")]
fn exit_parent_watch() -> ! {
    // SAFETY: getpgrp/getpid take no arguments; kill(0) signals this process's own group,
    // and only when it leads that group (spawned with process_group(0)), so a hand-set
    // variable cannot signal a shell's job.
    unsafe {
        if libc::getpgrp() == libc::getpid() {
            libc::kill(0, libc::SIGKILL);
        }
        libc::_exit(1)
    }
}

/// `try_wait` without a real [`Child`], so a test can prove the reap deadline.
trait PollWait {
    fn poll_exit(&mut self) -> std::io::Result<bool>;
}

impl PollWait for Child {
    fn poll_exit(&mut self) -> std::io::Result<bool> {
        Ok(self.try_wait()?.is_some())
    }
}

fn reap_bounded(child: &mut impl PollWait, grace: Duration) -> std::io::Result<bool> {
    let deadline = Instant::now() + grace;
    loop {
        if child.poll_exit()? {
            return Ok(true);
        }
        if Instant::now() >= deadline {
            return Ok(false);
        }
        std::thread::sleep(POLL);
    }
}

fn terminate_note(reaped: bool, mut errors: Vec<String>) -> Option<String> {
    if !reaped {
        errors.push("not reaped".to_string());
    }
    (!errors.is_empty()).then(|| errors.join("; "))
}

fn with_note(message: String, note: Option<String>) -> String {
    match note {
        Some(note) => format!("{message} ({note})"),
        None => message,
    }
}

#[cfg(test)]
thread_local! {
    /// Counts real spawn attempts on this thread, so a test shows a refusal spawned nothing.
    static SUBAGENT_SPAWNS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

/// What an admit refusal tells the model and the log to do about it.
const CEILING_REMEDY: &str = "the parent's trusted roots, profile or sandbox are unusable or \
     changed since chela started: restore them or restart chela";

/// chela#43 P3-a2b-2 (I2-budget): the remedy when the task cap has no allowance left for a
/// child. Ending the task resets the cap; raising `task_budget_usd` needs a restart.
const BUDGET_REMEDY: &str = "raise task_budget_usd or end the task";

/// The live launch's request: only the operational flags and env (every capability comes from
/// `render`), stdio null/null/`stderr`, its own process group (the group kill reaps the tree)
/// and the kernel's die-with-parent. `PR_SET_PDEATHSIG` fires when the spawning thread exits:
/// `run_parsed_if` spawns and reaps on one thread (the tool executor or the agent's worker).
fn child_request(
    bin: &Path,
    flags: [(&str, std::ffi::OsString); 4],
    env: Vec<(String, std::ffi::OsString)>,
    stderr: std::fs::File,
) -> SpawnRequest {
    let mut req = SpawnRequest::new(bin);
    req.args = flags.into_iter().flat_map(|(k, v)| [k.into(), v]).collect();
    req.env = env;
    req.stdin = Some(Stdio::null());
    req.stdout = Some(Stdio::null());
    req.stderr = Some(stderr.into());
    #[cfg(unix)]
    {
        req.process_group = Some(0);
    }
    req.die_with_parent = true;
    req
}

/// The shutdown or hard-STOP text for a spawn the retry's own cancel stopped (`stop`), and
/// `None` for every other error: an OS error, `Interrupted` included, keeps its own cause
/// even while shutdown or a STOP is under way (chela#105).
fn cancel_stop(e: &SpawnError, stop: impl FnOnce() -> Option<String>) -> Option<String> {
    matches!(e, SpawnError::Cancelled).then(stop).flatten()
}

/// ETXTBSY: another thread's fork can briefly hold a just-written script open.
pub(crate) fn spawn_with_retry(
    s: &mut Spawner,
    cancelled: impl Fn() -> bool,
) -> std::io::Result<Child> {
    let mut tries = 0;
    // Once per call, not per ETXTBSY retry: a retry is the same attempt.
    #[cfg(test)]
    SUBAGENT_SPAWNS.with(|n| n.set(n.get() + 1));
    loop {
        chela_policy::process_registry::seam("subagent-spawn-attempt");
        if cancelled() {
            return Err(Spawner::cancelled());
        }
        match s.spawn() {
            #[cfg(unix)]
            Err(e) if e.raw_os_error() == Some(libc::ETXTBSY) && tries < 5 => {
                tries += 1;
                std::thread::sleep(Duration::from_millis(50));
            }
            other => return other,
        }
    }
}

/// The last `STDERR_TAIL` bytes of the child's stderr log. chela#912: an unreadable log is
/// named, never an empty tail that leaves `child exited 10: ` with no diagnostics.
#[cfg(test)]
fn tail_of(path: &Path) -> String {
    read_stderr_tail(path).0.trim().to_owned()
}

fn read_stderr_tail(path: &Path) -> (String, bool) {
    let read = || -> std::io::Result<(Vec<u8>, bool)> {
        let mut file = std::fs::File::open(path)?;
        let len = file.metadata()?.len();
        if len > STDERR_TAIL {
            std::io::Seek::seek(&mut file, std::io::SeekFrom::Start(len - STDERR_TAIL))?;
        }
        let mut buf = Vec::new();
        file.take(STDERR_TAIL + 1).read_to_end(&mut buf)?;
        let cut = len > STDERR_TAIL || buf.len() as u64 > STDERR_TAIL;
        buf.truncate(STDERR_TAIL as usize);
        Ok((buf, cut))
    };
    match read() {
        // chela#512: the child's stderr is a final output; the one child-output gate.
        Ok((buf, cut)) => (
            child_output(&String::from_utf8_lossy(&buf), cut, "child-stderr").into_owned(),
            cut,
        ),
        Err(e) => (format!("[stderr log unreadable: {e}]"), false),
    }
}

/// The `message` of the last `"type":"error"` event with `"fatal":true` in the last
/// [`EVENTS_TAIL`] bytes of the child's events file. Capped at 512 bytes on a char
/// boundary. `Ok(None)` is no fatal string message in that window. A single fatal line
/// that does not fit is `Ok(Some("<fatal event truncated: line exceeds N bytes>"))`,
/// including one the writer ended with `\n`.
/// `Err` names an unreadable log. A later fatal whose `message` is not a string does
/// not clear an earlier string message. No other field is returned.
#[cfg(test)]
fn fatal_error_message(path: &Path) -> Result<Option<String>, String> {
    fatal_error(path, &agents_log).map(|(_, message, _)| message)
}

fn is_fatal_error(value: &serde_json::Value) -> bool {
    value.get("type").and_then(|v| v.as_str()) == Some("error")
        && value.get("fatal").and_then(|v| v.as_bool()) == Some(true)
}

fn credit_stop_code(value: &serde_json::Value) -> Option<&'static str> {
    if !is_fatal_error(value) {
        return None;
    }
    match value.get("code")?.as_str()? {
        "credits_exhausted" => Some("credits_exhausted"),
        "child_credit_status_unknown" => Some("child_credit_status_unknown"),
        _ => None,
    }
}

/// A child's events-log verdict: credit stop, fatal message and whether it was clipped.
type ChildFatal = Result<(Option<&'static str>, Option<String>, bool), String>;

/// Also detect terminal credit-stop codes independently of the diagnostic message.
/// `warn` takes the one diagnostic line (R1 I2: the caller's note path).
fn fatal_error(path: &Path, warn: &dyn Fn(String)) -> ChildFatal {
    fatal_error_with(path, read_cut_line, warn)
}

/// Reads the cut line back from the file (`read_cut_line`); injectable so tests can fail it.
type Lookback = fn(&Path, u64, &[u8]) -> std::io::Result<(Vec<u8>, bool)>;

fn fatal_error_with(path: &Path, lookback: Lookback, warn: &dyn Fn(String)) -> ChildFatal {
    const CAP: usize = 512;
    let unreadable = |e| format!("[events log unreadable: {e}]");
    let (mut buf, seeked, len) = read_events_tail(path).map_err(unreadable)?;
    // The cut line, if the window starts mid-line; resolved after the aligned lines.
    let fragment = drop_unaligned_prefix(&mut buf, seeked);
    let text = String::from_utf8_lossy(&buf);
    let (mut message, mut aligned_stop) = (None, None);
    for line in text.lines() {
        // chela#512: the log is a final output; every field is read gated (fail closed).
        let Some(value) = ChildLine::parse(line.as_bytes(), "child-fatal") else {
            continue;
        };
        let value = value.value();
        if aligned_stop != Some("credits_exhausted") {
            aligned_stop = credit_stop_code(value).or(aligned_stop);
        }
        if is_fatal_error(value) {
            if let Some(msg) = value.get("message").and_then(|v| v.as_str()) {
                message = Some(msg.to_string());
            }
        }
    }
    // The event writer always terminates a line. A cut fatal is checked whether or
    // not that newline (and later short lines) landed inside the window.
    // chela#1263 item 3: the lookback runs after the aligned lines. Its error does not hide
    // an aligned fatal message, but the unread cut line could be a credit stop: unknown.
    let mut unread = false;
    let cut = fragment
        .map(|fragment| match lookback(path, len, &fragment) {
            Err(e) if message.is_some() => {
                warn(format!(
                    "[chela] WARNING: events log cut line unreadable ({e}); credit status unknown"
                ));
                unread = true;
                Ok((fragment, false))
            }
            read => read.map_err(unreadable),
        })
        .transpose()?;
    let cut_stop = cut.as_ref().and_then(|(line, complete)| {
        if unread {
            return Some("child_credit_status_unknown");
        }
        if !complete {
            return contains_fatal_mark(line).then_some("child_credit_status_unknown");
        }
        credit_stop_code(ChildLine::parse(line, "child-fatal")?.value())
    });
    // A `credits_exhausted` from either source wins; otherwise the aligned code, then the cut.
    let credit_stop = match cut_stop {
        Some("credits_exhausted") => cut_stop,
        _ => aligned_stop.or(cut_stop),
    };
    let cut_fatal = cut
        .as_ref()
        .is_some_and(|(line, _)| contains_fatal_mark(line));
    let message_cut = message.as_ref().map_or(cut_fatal, |text| text.len() > CAP);
    let capped = message.map(|text| {
        if text.len() <= CAP {
            text
        } else {
            let mut end = CAP;
            while !text.is_char_boundary(end) {
                end -= 1;
            }
            text[..end].to_string()
        }
    });
    // Precedence: a later aligned fatal string wins, including when the cut line is
    // also fatal. The cut line is reported only where this would otherwise be Ok(None).
    let message = capped.or_else(|| {
        cut_fatal.then(|| format!("<fatal event truncated: line exceeds {EVENTS_TAIL} bytes>"))
    });
    Ok((credit_stop, message, message_cut))
}

fn read_events_tail(path: &Path) -> std::io::Result<(Vec<u8>, bool, u64)> {
    let mut file = std::fs::File::open(path)?;
    let len = file.metadata()?.len();
    let seeked = len > EVENTS_TAIL;
    if seeked {
        std::io::Seek::seek(&mut file, std::io::SeekFrom::Start(len - EVENTS_TAIL - 1))?;
    }
    let mut buf = Vec::new();
    file.take(EVENTS_TAIL + u64::from(seeked))
        .read_to_end(&mut buf)?;
    Ok((buf, seeked, len))
}

/// Drops a partial first line when the window starts mid-line.
///
/// `None` when the window is aligned: the file is at most [`EVENTS_TAIL`] bytes, or
/// the byte before the window is `\n`. Otherwise the in-window bytes of that cut
/// line (not including its `\n`), whether or not the window contains a newline.
/// Those bytes are removed from `buf`, so the caller parses only aligned lines.
fn drop_unaligned_prefix(buf: &mut Vec<u8>, seeked: bool) -> Option<Vec<u8>> {
    if !seeked {
        return None;
    }
    if buf.first() == Some(&b'\n') {
        buf.drain(..1.min(buf.len()));
        return None;
    }
    buf.drain(..usize::from(!buf.is_empty()));
    let newline = buf.iter().position(|&b| b == b'\n');
    let end = newline.unwrap_or(buf.len());
    let cut = buf[..end].to_vec();
    match newline {
        Some(i) => {
            buf.drain(..=i);
        }
        None => buf.clear(),
    }
    Some(cut)
}

fn has_byte_mark(bytes: &[u8], marks: &[&[u8]]) -> bool {
    marks
        .iter()
        .any(|mark| bytes.windows(mark.len()).any(|window| window == *mark))
}

/// Compact and spaced `"type":"error"` plus `"fatal":true`. The fatal word alone is not enough.
fn contains_fatal_mark(bytes: &[u8]) -> bool {
    has_byte_mark(bytes, &[br#""type":"error""#, br#""type": "error""#])
        && has_byte_mark(bytes, &[br#""fatal":true"#, br#""fatal": true"#])
}

/// Read the cut line back to the previous newline, capped at [`FATAL_LINE_CAP`].
fn read_cut_line(path: &Path, len: u64, window: &[u8]) -> std::io::Result<(Vec<u8>, bool)> {
    let start = len.saturating_sub(EVENTS_TAIL);
    if start == 0 {
        return Ok((window.to_vec(), true));
    }
    let mut file = std::fs::File::open(path)?;
    let mut chunks = Vec::new();
    let mut pos = start;
    let mut complete = false;
    while pos > 0 && start - pos < FATAL_LINE_CAP {
        let chunk = FATAL_LOOKBACK_CHUNK
            .min(pos)
            .min(FATAL_LINE_CAP - (start - pos));
        if chunk == 0 {
            break;
        }
        pos -= chunk;
        std::io::Seek::seek(&mut file, std::io::SeekFrom::Start(pos))?;
        let mut buf = vec![0u8; chunk as usize];
        file.read_exact(&mut buf)?;
        if let Some(i) = buf.iter().rposition(|&b| b == b'\n') {
            chunks.push(buf[i + 1..].to_vec());
            complete = true;
            break;
        }
        chunks.push(buf);
    }
    let mut line = Vec::new();
    for chunk in chunks.iter().rev() {
        line.extend_from_slice(chunk);
    }
    line.extend_from_slice(window);
    Ok((line, complete || pos == 0))
}

/// chela#712: a child's hooks refusal reaches the model in its plain words, not repeated
/// inside the stderr/fatal diagnostic. Returns `(exit_reason, message)`.
fn hooks_refusal(
    path: &Path,
    tail: &str,
    fatal: Option<&str>,
) -> Option<(&'static str, &'static str)> {
    use chela_kernel::capability::{HOOKS_CHANGED, HOOKS_FINGERPRINT_MISSING, HOOKS_UNSUPPORTED};
    const UNSUPPORTED: &str = "unrecognised argument: --hooks-fingerprint";
    const USAGE_LINE: &str = "chela: unrecognised argument: --hooks-fingerprint";
    let said_config = |message| {
        fatal == Some(message)
            || tail.lines().any(|line| {
                line.strip_prefix("❌ startup failed (exit code 10): [config] ") == Some(message)
            })
    };
    if said_config(HOOKS_CHANGED) {
        Some(("hooks_changed", HOOKS_CHANGED))
    } else if said_config(HOOKS_FINGERPRINT_MISSING) {
        Some(("hooks_fingerprint_missing", HOOKS_FINGERPRINT_MISSING))
    } else if fatal == Some(UNSUPPORTED) || tail.lines().any(|line| line == USAGE_LINE) || {
        // Usage help can push the older child's first stderr line out of the tail.
        let mut first = [0; USAGE_LINE.len() + 1];
        std::fs::File::open(path)
            .and_then(|mut f| f.read_exact(&mut first))
            .is_ok()
            && first.ends_with(b"\n")
            && first.starts_with(USAGE_LINE.as_bytes())
    } {
        Some(("hooks_unsupported", HOOKS_UNSUPPORTED))
    } else {
        None
    }
}

/// Detail after a non-zero child exit. `Ok(Some)` keeps today's wording; `Err` is
/// the unreadable-log note, alone when stderr is empty.
fn exit_detail(tail: &str, fatal: Result<Option<String>, String>) -> String {
    match fatal {
        Ok(Some(message)) if tail.is_empty() => message,
        Ok(Some(message)) => format!("{tail} (fatal: {message})"),
        Ok(None) => tail.to_string(),
        Err(note) if tail.is_empty() => note,
        Err(note) => format!("{tail} {note}"),
    }
}

/// The child's OWN events file, `events-<agent>-<session>-<ts>-<pid>.jsonl`, where the
/// child sets `CHELA_AGENT_ID` and `CHELA_SESSION_NAME` to the same id (chela-kernel
/// config.rs). Binding by the id prefix, not just the pid suffix, keeps a recycled pid
/// from picking up an older session's file; the mtime floor rejects a stale name a
/// concurrent run left behind.
fn find_child_log(
    logs: &Path,
    child_agent_id: &str,
    pid: u32,
    spawned_at: SystemTime,
) -> Option<String> {
    let id = chela_kernel::config::sanitize_session_name(child_agent_id);
    let prefix = format!("events-{id}-{id}-");
    let suffix = format!("-{pid}.jsonl");
    let floor = spawned_at.checked_sub(Duration::from_secs(2));
    std::fs::read_dir(logs)
        .ok()?
        .filter_map(Result::ok)
        .map(|e| e.path())
        .find(|p| {
            let Some(name) = p.file_name().map(|n| n.to_string_lossy().into_owned()) else {
                return false;
            };
            if !name.starts_with(&prefix) || !name.ends_with(&suffix) {
                return false;
            }
            let Some(floor) = floor else {
                return true;
            };
            p.metadata()
                .and_then(|m| m.modified())
                .is_ok_and(|m| m >= floor)
        })
        .map(|p| p.display().to_string())
}

/// The child's save-failure line, taken from its stderr log while the scratch dir
/// still exists (read before `Scratch` drops). Returns the LAST line containing
/// `subagent full-text not saved to`, with the `[chela] WARNING: ` prefix stripped
/// and capped at 512 bytes on a char boundary. `Err` = the log itself could not be
/// read; `Ok(None)` = the log has no such line.
fn save_failure_line(path: &Path) -> Result<Option<String>, std::io::Error> {
    const SAVE_LINE_CAP: usize = 512;
    let marker = "subagent full-text not saved to";
    let text = std::fs::read_to_string(path)?;
    let line = text.lines().rev().find(|l| l.contains(marker)).map(|l| {
        l.trim()
            .strip_prefix("[chela] WARNING: ")
            .unwrap_or(l.trim())
    });
    let line = line.map(|l| child_output(l, false, "child-stderr"));
    Ok(line.map(|l| {
        if l.len() <= SAVE_LINE_CAP {
            l.to_string()
        } else {
            let mut end = SAVE_LINE_CAP;
            while !l.is_char_boundary(end) {
                end -= 1;
            }
            l[..end].to_string()
        }
    }))
}

/// The one builder of the subagent summary-fallback warning (chela#897 R6). Arms in
/// priority order: (a) the parent's own read error; else (b) the child's save-failure
/// line from its stderr log; else (c) `no cause recorded` (or `stderr log unreadable`
/// when the log itself cannot be read). The child's side of the coupling is the
/// byte-identical `[chela] WARNING: subagent full-text not saved to` eprintln in
/// main.rs — rewording it drops the cause from arm (b), which T1 pins.
fn fallback_warning(read_error: Option<&std::io::Error>, stderr_path: &Path) -> String {
    let base = "[warning: the subagent's full text is unavailable — showing the summary]";
    if let Some(e) = read_error {
        return format!("{base} (read failed: {e})");
    }
    match save_failure_line(stderr_path) {
        Ok(Some(line)) => format!("{base} ({line})"),
        Ok(None) => format!("{base} (no cause recorded)"),
        Err(e) => format!("{base} (no cause recorded; stderr log unreadable: {e})"),
    }
}

#[allow(clippy::mixed_attributes_style)]
#[cfg(test)]
pub(crate) mod tests {
    #![cfg(unix)]
    use super::*;
    use crate::agent_defs::chela_tool_name;
    use chela_kernel::capability::{Capabilities, PolicyLevel};
    use chela_kernel::interrupt::TERM_GRACE;
    use std::collections::BTreeSet;
    use std::sync::Mutex;

    /// The ceiling of a fixture runner in `dir`: `read_file`, `bash` and `agent`, the canonical
    /// `proj` as its one trusted root, no policy flag (an auto-detected allow-all), the fake
    /// chela approved. `edit` adjusts the capabilities first.
    pub(crate) fn fixture_ceiling(dir: &Path, edit: impl FnOnce(&mut Capabilities)) -> Ceiling {
        let mut caps = Capabilities {
            tools: ["read_file", "bash", "agent"].map(String::from).into(),
            policy: PolicyLevel::AllowAll,
            policy_explicit: false,
            profile: None,
            trusted_paths: vec![dir.join("proj").canonicalize().expect("root")],
            task_state_root: None,
            ping_reply_root: None,
            sandbox: None,
            gh_flags: vec![],
            tmux_flags: vec![],
            approval_tools: BTreeSet::new(),
            attended: false,
            subscription_auth: false,
            session_id: None,
        };
        edit(&mut caps);
        let ceiling = Ceiling::new(caps, chela_tool_name);
        ceiling
            .with_programs(&[dir.join("fake-chela")])
            .expect("absolute")
    }

    #[test]
    fn t_proposal_payload_is_canonical() {
        for (model, timeout_secs) in [(None, None), (Some("m".into()), Some(u64::MAX))] {
            let input = AgentInput {
                subagent_type: "fork".into(),
                description: "canonical payload".into(),
                prompt: "ไทย \"quoted\"\n</prompt>".into(),
                run_in_background: true,
                model,
                timeout_secs,
                items: None,
            };
            let payload = proposal_payload(&input).unwrap();
            let decoded: serde_json::Value = serde_json::from_str(&payload).unwrap();
            assert_eq!(decoded.to_string(), payload);
            assert_eq!(decoded["prompt"], input.prompt);
            assert_eq!(decoded["run_in_background"], false);
            assert_eq!(decoded["model"], serde_json::json!(input.model));
            assert_eq!(decoded["timeout_secs"], serde_json::json!(timeout_secs));
        }
    }

    pub(crate) struct Fixture {
        pub(crate) dir: PathBuf,
    }

    impl Fixture {
        pub(crate) fn new(tag: &str, script: &str) -> Self {
            let dir =
                std::env::temp_dir().join(format!("chela-750-sub-{tag}-{}", std::process::id()));
            let _ = std::fs::remove_dir_all(&dir);
            std::fs::create_dir_all(dir.join("proj/.claude/agents")).expect("dirs");
            std::fs::write(
                dir.join("proj/.claude/agents/rev.md"),
                "---\nname: rev\ndescription: reviews\ntools: Read, Write\nmodel: sonnet\n---\nYou review.",
            )
            .expect("def");
            let bin = dir.join("fake-chela");
            crate::exec_support::write_executable(&bin, format!(
                    "#!/bin/sh\necho \"$@\" > \"{0}/argv\"\nprintf '%s\\0' \"$@\" > \"{0}/argv0\"\n{script}\n",
                    dir.display()
                ));
            Self { dir }
        }

        pub(crate) fn ctx(&self) -> SubagentContext {
            SubagentContext {
                chela_bin: self.dir.join("fake-chela"),
                parent_model: "claude-sonnet-5".to_string(),
                parent_agent_id: "parent".to_string(),
                ceiling: fixture_ceiling(&self.dir, |_| {}),
                registry: AgentRegistry::discover(&self.dir.join("proj"), None),
                stall: Duration::from_secs(20),
                caller_timeout_floor: caller_timeout_floor(None),
                logs_dir: Some(self.dir.join("logs")),
                cancel: None,
                on_note: None,
                background: Arc::default(),
                budget: None,
                attendance: None,
            }
        }

        fn argv(&self) -> String {
            std::fs::read_to_string(self.dir.join("argv")).expect("argv")
        }

        /// The exact argv of the last fake-chela run.
        fn argv0(&self) -> Vec<String> {
            let raw = std::fs::read_to_string(self.dir.join("argv0")).expect("argv0");
            raw.split_terminator('\0').map(str::to_owned).collect()
        }

        fn root(&self) -> String {
            let root = self.dir.join("proj").canonicalize().expect("root");
            root.to_str().expect("utf-8").to_owned()
        }
    }

    impl Drop for Fixture {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.dir);
        }
    }

    pub(crate) const CALL: &str = r#"{"subagent_type":"rev","description":"d","prompt":"look"}"#;
    /// Writes `{"summary":"<text>"}` to the `--result` path the runner passed.
    pub(crate) fn writes(summary: &str) -> String {
        format!(
            "while [ $# -gt 0 ]; do [ \"$1\" = --result ] && R=\"$2\"; shift; done\n\
             echo '{{\"status\":\"completed\",\"summary\":\"{summary}\",\"cost\":{{\"usd\":0.5}}}}' > \"$R\""
        )
    }

    /// chela#114 R1(d) / chela#132: a spawn refusal from `spawn_with` (a program the
    /// ceiling never approved) is logged to `[agents]`, not only returned.
    #[test]
    fn spawn_refusal_is_logged_to_agents() {
        let f = Fixture::new("refuse-log", "exit 0");
        let mut ctx = f.ctx();
        // Exists and is executable, but is not in the ceiling's approved programs.
        let unapproved = f.dir.join("unapproved-chela");
        crate::exec_support::write_executable(&unapproved, "#!/bin/sh\nexit 0\n");
        ctx.chela_bin = unapproved.clone();
        let error = ctx.run_blocking("c", CALL).expect_err("unapproved program");
        assert!(error.to_string().contains("refused"), "{error}");
        let line = format!("[agents] cannot start {}: refused:", unapproved.display());
        assert!(
            test_logs().iter().any(|l| l.contains(&line)),
            "{:?}",
            test_logs()
                .iter()
                .filter(|l| l.contains("cannot start"))
                .collect::<Vec<_>>()
        );
    }

    /// chela#157 (138.5): runs `run` against a context whose `[agents]` lines are captured
    /// per context, and returns its error text with the lines.
    fn refusal_with_log(
        ctx: &SubagentContext,
        run: impl FnOnce() -> String,
    ) -> (String, Vec<String>) {
        let seen = recording(&ctx.background);
        let error = run();
        let lines = seen
            .lock()
            .unwrap()
            .notes
            .iter()
            .map(|(_, l)| l.clone())
            .collect();
        (error, lines)
    }

    /// Runs past the `run_blocking` pre-gate (which refuses uncharged), as the dispatch path
    /// does after the gate charged: the refusal text is what a charged call sees.
    fn run_err(ctx: &SubagentContext, call: &str) -> String {
        let input: AgentInput = serde_json::from_str(call).unwrap();
        ctx.run_parsed_if(true, "c", input, false, &mut None)
            .unwrap_err()
            .to_string()
    }

    fn logged_once(error: &str, lines: &[String]) {
        let want = format!("[agents] {error}");
        assert_eq!(
            lines.iter().filter(|l| **l == want).count(),
            1,
            "{error}: {lines:?}"
        );
    }

    /// chela#157 (138.5): every refusal in the run body is logged to `[agents]`, with the
    /// exact text it returns (charge note included): unsupported OS, a cancelled launch,
    /// an unknown definition, and the ceiling. The spawn refusal is pinned above, the
    /// shutdown and scratch refusals below.
    #[test]
    fn every_spawn_refusal_is_logged_to_agents() {
        let budget = || {
            Some(Arc::new(ProactiveBudget::new(
                crate::budget::Limits::default(),
            )))
        };
        let charged = "spawn budget charge applied, no subagent started";
        let f = Fixture::new("refusal-logs", "exit 0");
        // !supported
        let mut ctx = f.ctx();
        ctx.budget = budget();
        let (error, lines) = refusal_with_log(&ctx, || {
            let input: AgentInput = serde_json::from_str(CALL).unwrap();
            ctx.run_parsed_if(false, "c", input, false, &mut None)
                .unwrap_err()
                .to_string()
        });
        assert!(
            error.contains("unsupported") && error.ends_with(charged),
            "{error}"
        );
        logged_once(&error, &lines);
        // launch_refusal
        let mut ctx = f.ctx();
        ctx.budget = budget();
        let token = CancellationToken::new();
        token.cancel();
        ctx.cancel = Some(token);
        let (error, lines) = refusal_with_log(&ctx, || run_err(&ctx, CALL));
        assert!(
            error.starts_with("interrupted") && error.ends_with(charged),
            "{error}"
        );
        logged_once(&error, &lines);
        // definition: carries the charge note too (138.4)
        let mut ctx = f.ctx();
        ctx.budget = budget();
        let call = CALL.replace("\"rev\"", "\"no-such-agent-157\"");
        let (error, lines) = refusal_with_log(&ctx, || run_err(&ctx, &call));
        assert!(
            error.contains("no-such-agent-157") && error.ends_with(charged),
            "{error}"
        );
        logged_once(&error, &lines);
        // ceiling
        let mut ctx = f.ctx();
        ctx.budget = budget();
        ctx.ceiling = fixture_ceiling(&f.dir, |c| c.trusted_paths = vec!["rel".into()]);
        let (error, lines) = refusal_with_log(&ctx, || run_err(&ctx, CALL));
        assert!(
            error.contains("capability ceiling") && error.ends_with(charged),
            "{error}"
        );
        logged_once(&error, &lines);
        // spawn refusal (an unapproved program) and the OS-level spawn error
        let mut ctx = f.ctx();
        ctx.budget = budget();
        let unapproved = f.dir.join("unapproved-chela");
        crate::exec_support::write_executable(&unapproved, "#!/bin/sh\nexit 0\n");
        ctx.chela_bin = unapproved;
        let (error, lines) = refusal_with_log(&ctx, || run_err(&ctx, CALL));
        assert!(error.contains("refused:"), "{error}");
        logged_once(&error, &lines);
        // The OS spawn error (`SpawnError::Io`): the approved program exists but is not
        // executable, so exec fails with EACCES instead of the ceiling refusing it.
        let mut ctx = f.ctx();
        ctx.budget = budget();
        let bin = f.dir.join("fake-chela");
        std::fs::set_permissions(&bin, std::os::unix::fs::PermissionsExt::from_mode(0o644))
            .unwrap();
        let (error, lines) = refusal_with_log(&ctx, || run_err(&ctx, CALL));
        assert!(
            error.starts_with("cannot start") && !error.contains("refused:"),
            "{error}"
        );
        assert!(error.ends_with(charged), "{error}");
        logged_once(&error, &lines);
        // cost_closed: a passed cost cap refuses after the charge, logged
        let mut ctx = f.ctx();
        let closed = Arc::new(ProactiveBudget::new(crate::budget::Limits {
            max_tokens: Some(1),
            ..crate::budget::Limits::default()
        }));
        closed.add_cost(Some(0.0), Some(1));
        ctx.budget = Some(closed);
        let (error, lines) = refusal_with_log(&ctx, || run_err(&ctx, CALL));
        assert!(
            error.contains("max_tokens") && error.ends_with(charged),
            "{error}"
        );
        logged_once(&error, &lines);
    }

    /// Runs `body` in a fresh process (the shutdown flag and the scratch counter are
    /// process-global): the parent re-executes this one test with the env var set.
    fn isolated(name: &str, body: impl FnOnce()) {
        if std::env::var_os("P157_ISOLATED_CHILD").is_some() {
            return body();
        }
        let path = module_path!().split_once("::").map_or("", |(_, rest)| rest);
        let out = std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--exact", &format!("{path}::{name}"), "--test-threads=1"])
            .env("P157_ISOLATED_CHILD", "1")
            .output()
            .unwrap();
        let text = String::from_utf8_lossy(&out.stdout);
        assert!(
            out.status.success() && text.contains("1 passed"),
            "{text}\n{}",
            String::from_utf8_lossy(&out.stderr)
        );
    }

    /// chela#162 (Q5, fail closed): in a removed cwd the parent refuses before the spawn, so
    /// no child runs and no task id of an empty cwd is made (the child would write no record).
    #[test]
    fn unknown_cwd_refuses_before_the_spawn() {
        isolated("unknown_cwd_refuses_before_the_spawn", || {
            let f = Fixture::new("cwd-162", "exit 0");
            let ctx = f.ctx();
            let gone = f.dir.join("gone");
            std::fs::create_dir(&gone).unwrap();
            std::env::set_current_dir(&gone).unwrap();
            std::fs::remove_dir(&gone).unwrap();
            assert!(std::env::current_dir().is_err(), "the cwd is unknown");
            let (error, lines) = refusal_with_log(&ctx, || run_err(&ctx, CALL));
            assert!(
                error.starts_with("cannot read the current directory: No such file or directory"),
                "{error}"
            );
            logged_once(&error, &lines);
            assert!(!f.dir.join("argv").exists(), "the child ran");
        });
    }

    /// chela#157 (140.5 + 138.5): the shutdown refusal keeps the charge note, and is logged.
    #[test]
    fn shutdown_refusal_carries_the_charge_note_and_is_logged() {
        isolated(
            "shutdown_refusal_carries_the_charge_note_and_is_logged",
            || {
                let f = Fixture::new("shutdown-note", "exit 0");
                let mut ctx = f.ctx();
                ctx.budget = Some(Arc::new(ProactiveBudget::new(
                    crate::budget::Limits::default(),
                )));
                chela_providers::process_group::kill_all();
                let (error, lines) = refusal_with_log(&ctx, || run_err(&ctx, CALL));
                assert!(
                    error.contains(&chela_providers::process_group::shutdown_refusal().to_string()),
                    "{error}"
                );
                assert!(
                    error.ends_with("; spawn budget charge applied, no subagent started"),
                    "{error}"
                );
                logged_once(&error, &lines);
                assert!(!f.dir.join("argv").exists(), "no child may start");
            },
        );
    }

    /// chela#157 (140.1 + 138.5): shutdown beginning after the spawn kills the child, and
    /// the refusal must not claim no subagent started; it is logged too.
    #[test]
    fn tracking_refusal_says_a_subagent_started_and_was_stopped() {
        isolated(
            "tracking_refusal_says_a_subagent_started_and_was_stopped",
            || {
                let f = Fixture::new("track-note", "sleep 30");
                let mut ctx = f.ctx();
                ctx.budget = Some(Arc::new(ProactiveBudget::new(
                    crate::budget::Limits::default(),
                )));
                chela_policy::process_registry::set_seam_for_tests(Some(Box::new(|point| {
                    if point == "subagent-spawned" {
                        chela_providers::process_group::kill_all();
                    }
                })));
                let (error, lines) = refusal_with_log(&ctx, || run_err(&ctx, CALL));
                chela_policy::process_registry::set_seam_for_tests(None);
                assert!(
                    error.contains(
                        "; spawn budget charge applied, a subagent started and was stopped"
                    ),
                    "{error}"
                );
                assert!(!error.contains("no subagent started"), "{error}");
                logged_once(&error, &lines);
            },
        );
    }

    /// chela#157 (138.5): a scratch-dir failure is logged and keeps the charge note.
    #[test]
    fn scratch_dir_refusal_is_logged() {
        isolated("scratch_dir_refusal_is_logged", || {
            let f = Fixture::new("scratch-log", "exit 0");
            let mut ctx = f.ctx();
            ctx.budget = Some(Arc::new(ProactiveBudget::new(
                crate::budget::Limits::default(),
            )));
            // Fresh process: the first scratch dir is number 0; occupy it so creation fails.
            let taken = std::env::temp_dir().join(format!(
                "chela-subagent-{}-{}",
                std::process::id(),
                SEQ.load(Ordering::Relaxed)
            ));
            std::fs::create_dir_all(&taken).unwrap();
            let (error, lines) = refusal_with_log(&ctx, || run_err(&ctx, CALL));
            let _ = std::fs::remove_dir_all(&taken);
            assert!(error.starts_with("scratch dir:"), "{error}");
            assert!(
                error.ends_with("; spawn budget charge applied, no subagent started"),
                "{error}"
            );
            logged_once(&error, &lines);
        });
    }

    /// #520 round 1 (r520a M1): an OS `Interrupted` (EINTR) spawn error during shutdown or a
    /// hard STOP keeps its cause; only the retry's own cancel takes the stop text.
    #[test]
    fn an_os_interrupt_during_a_stop_keeps_its_cause() {
        let stop = || Some("shutting down".to_owned());
        let eintr = SpawnError::Io(std::io::Error::from_raw_os_error(libc::EINTR));
        assert_eq!(cancel_stop(&eintr, stop), None);
        let interrupted = SpawnError::Io(std::io::ErrorKind::Interrupted.into());
        assert_eq!(cancel_stop(&interrupted, stop), None);
        assert_eq!(
            cancel_stop(&SpawnError::Cancelled, stop).as_deref(),
            Some("shutting down")
        );
        assert_eq!(cancel_stop(&SpawnError::Cancelled, || None), None);
    }

    /// chela#155: a parent mailbox root admit cannot grant (gone) still spawns the child with
    /// no mailbox, and the launcher reports why on the agents log, not only on stderr.
    #[test]
    fn mailbox_off_at_admit_is_logged_to_agents() {
        let f = Fixture::new("mailbox-off", &writes("done"));
        let mut ctx = f.ctx();
        let gone = f.dir.join("ping-reply-gone-mbx155");
        ctx.ceiling = fixture_ceiling(&f.dir, |c| c.ping_reply_root = Some(gone.clone()));
        let out = ctx
            .run_blocking("mbx", CALL)
            .expect("the spawn is not blocked");
        assert!(out.ends_with("done"), "{out}");
        let want = "ping-reply mailbox root is unusable (a parent trusted root does not resolve";
        let logged: Vec<String> = test_logs()
            .into_iter()
            .filter(|l| l.contains("ping-reply-gone-mbx155"))
            .collect();
        assert!(
            logged
                .iter()
                .any(|l| l.starts_with("[agents] WARNING: the ") && l.contains(want)),
            "{logged:?}"
        );
    }

    /// chela#705: when the policy asks for approval, the result names what the child
    /// could not do and why; the policy decision itself is unchanged.
    #[test]
    fn approval_refusals_are_named_in_the_agent_result() {
        let fork = r#"{"subagent_type":"fork","description":"d","prompt":"look"}"#;
        let f = Fixture::new("approval-note-cmd", &writes("ok"));
        let mut ctx = f.ctx();
        ctx.ceiling = fixture_ceiling(&f.dir, |c| {
            (c.attended, c.approval_tools) = (true, ["bash".to_string()].into());
        });
        let out = ctx.run_blocking("c", fork).expect("ok");
        assert!(
            out.contains("this sub-agent could not use bash: the session does not allow"),
            "{out}"
        );
        assert!(out.ends_with("ok"), "the summary stays last: {out}");

        let f = Fixture::new("approval-note-write", &writes("ok"));
        let mut ctx = f.ctx();
        ctx.ceiling = fixture_ceiling(&f.dir, |c| {
            c.tools.insert("write_file".to_string());
            (c.attended, c.approval_tools) = (true, ["write_file".to_string()].into());
        });
        let out = ctx
            .run_blocking(
                "w",
                r#"{"subagent_type":"rev","description":"d","prompt":"look"}"#,
            )
            .expect("ok");
        assert!(
            out.contains("this sub-agent could not use write_file: the session does not allow"),
            "{out}"
        );

        // Any tool the child refuses is named, an MCP tool too.
        let f = Fixture::new("approval-note-mcp", &writes("ok"));
        let mut ctx = f.ctx();
        ctx.ceiling = fixture_ceiling(&f.dir, |c| {
            c.tools.insert("mcp__srv__act".to_string());
            (c.attended, c.approval_tools) = (true, ["mcp__srv__act".to_string()].into());
        });
        let out = ctx.run_blocking("m", fork).expect("ok");
        assert!(out.contains("could not use mcp__srv__act: "), "{out}");

        // Without an attended parent the child does not get the set.
        let f = Fixture::new("approval-note-headless", &writes("ok"));
        let mut ctx = f.ctx();
        ctx.ceiling = fixture_ceiling(&f.dir, |c| {
            c.approval_tools = ["bash".to_string()].into();
        });
        let out = ctx.run_blocking("h", fork).expect("ok");
        assert!(!out.contains("could not use"), "{out}");

        // Not asked: no such sentence.
        let f = Fixture::new("approval-note-none", &writes("ok"));
        let out = f.ctx().run_blocking("n", fork).expect("ok");
        assert!(!out.contains("could not use"), "{out}");
    }

    /// P6-e2a T4: the agent-tool path (`run_blocking` -> `run_parsed_with` with
    /// `progress: None`) is unchanged: a child that logs tool events completes and returns
    /// its summary, and no progress counter exists on that path.
    #[test]
    fn p6e2a_t4_progress_none_agent_tool_path_unchanged() {
        let f = Fixture::new(
            "p6e2a-t4",
            &logging(&format!(
                "echo '{{\"agent\":\"'\"$CHELA_AGENT_ID\"'\",\"type\":\"tool_call\",\"name\":\"Read\"}}' >> \"$L\"\n{}",
                writes("done")
            )),
        );
        let out = f
            .ctx()
            .run_blocking("agent-tool", CALL)
            .expect("agent-tool path runs");
        assert!(
            out.ends_with("done"),
            "the agent-tool path result is unchanged: {out}"
        );
    }

    /// chela#1178 T4: with process-tree supervision unsupported, `run_parsed_if` refuses
    /// before any spawn; the positive control shows the same call spawns when supported,
    /// so a zero count is not a counter that never moves.
    #[test]
    fn run_refuses_before_spawn_when_unsupported() {
        let f = Fixture::new("gate", "exit 0");
        let input: AgentInput = serde_json::from_str(CALL).expect("input");
        let before = SUBAGENT_SPAWNS.with(std::cell::Cell::get);
        let refused = f.ctx().run_parsed_if(false, "c", input, false, &mut None);
        assert!(refused.is_err_and(|e| e.to_string().contains("unsupported")));
        assert_eq!(SUBAGENT_SPAWNS.with(std::cell::Cell::get), before);
        let input: AgentInput = serde_json::from_str(CALL).expect("input");
        let _ = f.ctx().run_parsed_if(true, "c", input, false, &mut None);
        assert_eq!(SUBAGENT_SPAWNS.with(std::cell::Cell::get), before + 1);
    }

    /// C17: a definition tool the parent lacks (`Write`) is dropped with a warning, never
    /// passed down; the grant is narrowed to the definition's tools.
    #[test]
    fn def_tool_parent_lacks_is_dropped_with_warning() {
        let f = Fixture::new("ok", &writes("all good"));
        let out = f.ctx().run_blocking("toolu_1", CALL).expect("ok");
        assert!(out.starts_with("[subagent rev · claude-sonnet-5"), "{out}");
        assert!(out.contains("dropped: write_file"), "{out}");
        assert!(out.ends_with("all good"), "{out}");
        let argv = f.argv0();
        assert!(
            argv.windows(2).any(|w| w == ["--tools", "read_file"]),
            "{argv:?}"
        );
    }

    /// C15 (I2): the child's argv is the caller's operational flags, then exactly what the
    /// ceiling renders for the narrowed grant (the same launch spawned bare records it).
    #[test]
    fn child_argv_tail_equals_render() {
        let f = Fixture::new("c15", &writes("x"));
        let edit = |c: &mut Capabilities| {
            c.policy = PolicyLevel::Headless;
            c.profile = Some("plan".into());
            c.gh_flags = vec!["--no-gh".into()];
            c.tmux_flags = vec!["--allow-tmux".into(), "/s".into()];
            c.approval_tools = ["bash".to_string()].into();
            (c.attended, c.subscription_auth) = (true, true);
        };
        let mut ctx = f.ctx();
        ctx.ceiling = fixture_ceiling(&f.dir, edit);
        ctx.run_blocking("toolu_c15", CALL).expect("ok");
        let live = f.argv0();
        let grant = fixture_ceiling(&f.dir, edit)
            .admit(&Request::default())
            .unwrap();
        let bare = grant
            .narrow_tools(&["read_file".to_string()].into())
            .render();
        let req = SpawnRequest::new(f.dir.join("fake-chela"));
        let mut child = bare
            .spawn_with(req, |s| spawn_with_retry(s, || false))
            .unwrap();
        child.wait().expect("bare run");
        let flags: Vec<&str> = live.iter().step_by(2).take(4).map(String::as_str).collect();
        let want = [
            "--prompt-file",
            "--result",
            "--model",
            "--system-prompt-file",
        ];
        assert_eq!(flags, want, "{live:?}");
        assert_eq!(live[8..], f.argv0()[..], "the tail is render's");
        assert!(
            live.windows(2).any(|w| w == ["--profile", "plan"]),
            "{live:?}"
        );
    }

    /// The live `agent` path, with a stale `CHELA_PARENT_SESSION_ID` inherited by this process
    /// and the ceiling's session `session`: the child's argv and the id it saw (`unset`).
    fn session_run(tag: &str, session: Option<&str>) -> (Vec<String>, String) {
        const KEY: &str = "CHELA_PARENT_SESSION_ID";
        let sid = "printf '%s' \"${CHELA_PARENT_SESSION_ID-unset}\" > \"$(dirname \"$0\")/sid\"";
        let f = Fixture::new(tag, &format!("{sid}\n{}", writes("x")));
        let mut ctx = f.ctx();
        ctx.ceiling = fixture_ceiling(&f.dir, |c| c.session_id = session.map(str::to_owned));
        let _lock = crate::test_env_lock();
        let stale = crate::TestEnvVar::set(KEY, "stale");
        let ran = ctx.run_blocking("toolu_sid", CALL);
        drop(stale);
        ran.expect("ok");
        let seen = std::fs::read_to_string(f.dir.join("sid")).expect("sid");
        (f.argv0(), seen)
    }

    /// C26/C27 live: the mailbox (`msg_send` in `--tools`, the parent's session id) reaches
    /// the child iff the parent has a session.
    #[test]
    fn msg_send_and_parent_session_env_iff_session() {
        for (session, seen) in [(Some("S1"), "S1"), (None, "unset")] {
            let (argv, got) = session_run("iff", session);
            let tools = argv
                .windows(2)
                .find(|w| w[0] == "--tools")
                .expect("--tools");
            let mailbox = tools[1].split(',').any(|t| t == "msg_send");
            assert_eq!(
                (mailbox, got.as_str()),
                (session.is_some(), seen),
                "{argv:?}"
            );
        }
    }

    /// C28 live: with no parent session, an inherited stale id never reaches the child.
    #[test]
    fn stale_inherited_parent_session_removed() {
        assert_eq!(session_run("stale", None).1, "unset");
    }

    /// I2-live: the child is its own process-group leader (the group kill reaps the tree)
    /// and dies with its parent; both are set on the request the live path builds.
    #[test]
    fn live_request_dies_with_parent_in_its_own_group() {
        let f = Fixture::new("req", "exit 0");
        let stderr = std::fs::File::create(f.dir.join("stderr")).expect("stderr");
        let flags = [
            "--prompt-file",
            "--result",
            "--model",
            "--system-prompt-file",
        ];
        let req = child_request(
            Path::new("/c"),
            flags.map(|k| (k, "v".into())),
            vec![],
            stderr,
        );
        assert!(req.die_with_parent);
        assert_eq!(req.process_group, Some(0));
        assert_eq!(req.args.len(), 8);
    }

    #[test]
    fn admit_violation_surfaces_as_tool_error() {
        let f = Fixture::new("violation", &writes("x"));
        let mut ctx = f.ctx();
        ctx.ceiling = fixture_ceiling(&f.dir, |c| c.trusted_paths = vec!["rel".into()]);
        let error = ctx
            .run_blocking("c", CALL)
            .expect_err("refused")
            .to_string();
        assert!(
            error.contains(
                "subagent refused by capability ceiling: a parent trusted root is unusable"
            ),
            "{error}"
        );
        assert!(error.contains("restart chela"), "a remedy: {error}");
        assert!(!f.dir.join("argv").exists(), "no child may start");
        // chela#114 R2: the gate charged the spawn budget first; the refusal says it stays.
        assert!(!error.contains("spawn budget"), "{error}");
        let budget = Arc::new(ProactiveBudget::new(crate::budget::Limits::default()));
        ctx.budget = Some(Arc::clone(&budget));
        let error = ctx
            .run_blocking("c", CALL)
            .expect_err("refused")
            .to_string();
        let charged = "spawn budget charge applied, no subagent started";
        assert!(error.contains(charged), "{error}");
        assert_eq!(budget.spent().spawns, 1, "{error}");
    }

    /// chela#43 P3-a2b-2 (I2-budget): an exhausted task cap refuses the spawn with its own
    /// remedy, the ceiling message, and the proactive charge note (B4 + B10).
    #[test]
    fn budget_exhausted_refusal_names_the_task_budget_and_the_spawn_charge() {
        use chela_context::paid_budget::{BudgetLedger, TaskGuard};
        let f = Fixture::new("budget-exhausted", &writes("unused"));
        let ledger = BudgetLedger::new(
            std::env::temp_dir().join(format!("chela-a2b-sub-{}.db", std::process::id())),
            1_000_000,
        );
        let guard = Arc::new(TaskGuard::new(ledger, None, Some(0)));
        let mut ctx = f.ctx();
        ctx.ceiling = fixture_ceiling(&f.dir, |_| {})
            .with_budget(guard.clone(), 0.25)
            .0;
        let error = ctx
            .run_blocking("c", CALL)
            .expect_err("no allowance left")
            .to_string();
        assert!(error.contains("task budget exhausted"), "{error}");
        assert!(
            error.contains("raise task_budget_usd or end the task"),
            "{error}"
        );
        assert!(!error.contains("restart chela"), "{error}");
        assert!(!f.dir.join("argv").exists(), "no child may start");
        assert!(!error.contains("spawn budget"), "{error}");
        // B10: the proactive spawn charge happened first; the note says it stays.
        let budget = Arc::new(ProactiveBudget::new(crate::budget::Limits::default()));
        ctx.budget = Some(Arc::clone(&budget));
        let error = ctx
            .run_blocking("c", CALL)
            .expect_err("no allowance left")
            .to_string();
        assert!(
            error.contains("spawn budget charge applied, no subagent started"),
            "{error}"
        );
        assert_eq!(budget.spent().spawns, 1, "{error}");
    }

    /// chela#43 P3-a2b-2 (I2-budget, B5): a failed start refunds the carve and says so; a
    /// successful start charges it and leaves the guard's remaining allowance reduced.
    #[test]
    fn failed_spawn_refunds_and_names_the_refunded_carve() {
        use chela_context::paid_budget::{BudgetLedger, TaskGuard};
        let path = std::env::temp_dir().join(format!("chela-a2b-refund-{}.db", std::process::id()));
        let ledger = BudgetLedger::new(path, 1_000_000);
        let guard = Arc::new(TaskGuard::new(ledger, None, Some(100)));
        let f = Fixture::new("budget-refund", &writes("fine"));
        let mut ctx = f.ctx();
        ctx.ceiling = fixture_ceiling(&f.dir, |_| {})
            .with_budget(guard.clone(), 0.5)
            .0;
        // `fake-chela` is the only approved program; this one is not approved: the spawn fails
        // before the child starts, so the carve the admit took is refunded.
        ctx.chela_bin = f.dir.join("not-the-fake-chela");
        let error = ctx
            .run_blocking("c", CALL)
            .expect_err("refused")
            .to_string();
        assert!(error.contains("refunded"), "{error}");
        assert!(
            error.contains("task budget carve 0.000050 refunded"),
            "{error}"
        );
        assert_eq!(guard.remaining(), Some(100), "the carve is refunded");
        // The success path charges the same carve: remaining drops by it.
        let mut ctx = f.ctx();
        ctx.ceiling = fixture_ceiling(&f.dir, |_| {})
            .with_budget(guard.clone(), 0.5)
            .0;
        ctx.run_blocking("c", CALL).expect("child runs");
        assert_eq!(guard.remaining(), Some(50), "the carve was charged");
        ctx.ceiling
            .admit(&Request::default())
            .expect("second admit fits");
    }

    #[test]
    fn child_log_is_found_by_pid_suffix_only() {
        let f = Fixture::new("logs", "exit 0");
        let logs = f.dir.join("logs");
        std::fs::create_dir_all(&logs).expect("logs");
        std::fs::write(logs.join("events-a-a-20261030T000000-4242.jsonl"), "").expect("w");
        std::fs::write(logs.join("events-a-a-20261030T000000-14242.jsonl"), "").expect("w");
        let started = std::time::SystemTime::now();
        let found = find_child_log(&logs, "a", 4242, started).expect("found");
        assert!(
            found.ends_with("-4242.jsonl") && !found.contains("14242"),
            "{found}"
        );
        assert!(find_child_log(&logs, "a", 99, started).is_none());
        assert!(find_child_log(&f.dir.join("nope"), "a", 4242, started).is_none());
    }

    #[test]
    fn child_log_binds_to_its_own_id() {
        let dir = std::env::temp_dir().join(format!("chela-1360-pid-id-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("dir");
        std::fs::write(dir.join("events-x-x-20260101T000000-4242.jsonl"), "").expect("w");
        std::fs::write(dir.join("events-a-a-20260101T000000-4242.jsonl"), "").expect("w");
        let started = std::time::SystemTime::now();
        let found = find_child_log(&dir, "a", 4242, started).expect("own id");
        assert!(found.contains("events-a-a-"), "{found}");
        assert!(!found.contains("events-x-x-"), "{found}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn child_log_ignores_files_older_than_spawn() {
        let dir = std::env::temp_dir().join(format!("chela-1360-pid-old-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("dir");
        let path = dir.join("events-a-a-20260101T000000-4242.jsonl");
        std::fs::write(&path, "").expect("w");
        let old = std::time::SystemTime::now() - std::time::Duration::from_secs(10);
        std::fs::File::options()
            .write(true)
            .open(&path)
            .expect("open")
            .set_modified(old)
            .expect("mtime");
        let started = std::time::SystemTime::now();
        assert!(
            find_child_log(&dir, "a", 4242, started).is_none(),
            "a file from before the spawn is not bound"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn the_full_final_text_wins_over_the_capped_summary() {
        let script = format!(
            "{}\nprintf '%s' \"$CHELA_SUBAGENT_FULL_TEXT\" > \"$0.where\"\n\
             echo 'the whole report, longer than 500 characters END' > \"$CHELA_SUBAGENT_FULL_TEXT\"",
            writes("cut").replace("\"cost\"", "\"truncated\":true,\"cost\"")
        );
        let f = Fixture::new("full", &script);
        let out = f.ctx().run_blocking("c", CALL).expect("ok");
        assert!(out.ends_with("END"), "{out}");
        assert!(
            !out.contains("result was truncated") && !out.contains("cut at 256 KiB"),
            "no warning when the full text came: {out}"
        );
        let named = std::fs::read_to_string(f.dir.join("fake-chela.where")).expect("where");
        assert!(
            named.ends_with("full.txt") && !named.contains("proj"),
            "outside the repo: {named}"
        );
    }

    #[test]
    fn truncated_child_result_is_flagged_in_the_header() {
        let script = writes("cut").replace("\"cost\"", "\"truncated\":true,\"cost\"");
        let f = Fixture::new("trunc", &script);
        let out = f.ctx().run_blocking("c", CALL).expect("ok");
        assert!(
            out.contains("result was truncated (summary cap, list caps, or a trimmed or sanitized git field)"),
            "{out}"
        );
        assert!(out.ends_with("cut"), "{out}");
    }

    /// chela#912 (1): a full text past 256 KiB is cut, and the cut is named — the parent
    /// never takes a cut text for the whole report.
    #[test]
    fn a_full_text_past_the_cap_is_cut_and_named() {
        let script = format!(
            "{}\nhead -c {} /dev/zero | tr '\\0' x > \"$CHELA_SUBAGENT_FULL_TEXT\"",
            writes("short"),
            FULL_TEXT_CAP + 10
        );
        let f = Fixture::new("fullcap", &script);
        let out = f.ctx().run_blocking("c", CALL).expect("ok");
        assert!(
            out.contains("full text was cut at 256 KiB"),
            "{}",
            &out[..300]
        );
        let body = out.rsplit('\n').next().expect("body");
        assert!(body.len() == FULL_TEXT_CAP && body.bytes().all(|b| b == b'x'));
        let at_cap = format!(
            "{}\nhead -c {FULL_TEXT_CAP} /dev/zero | tr '\\0' x > \"$CHELA_SUBAGENT_FULL_TEXT\"",
            writes("short")
        );
        let f = Fixture::new("fullcap-exact", &at_cap);
        let out = f.ctx().run_blocking("c", CALL).expect("ok");
        assert!(!out.contains("cut at 256 KiB"), "exactly the cap is whole");
        // B6a R1 (review): a kept part that is all whitespace falls back to the summary,
        // and the cut is still named.
        let blank = format!(
            "{}\n{{ head -c {FULL_TEXT_CAP} /dev/zero | tr '\\0' ' '; echo END; }} > \"$CHELA_SUBAGENT_FULL_TEXT\"",
            writes("short")
        );
        let f = Fixture::new("fullcap-blank", &blank);
        let out = f.ctx().run_blocking("c", CALL).expect("ok");
        assert!(out.contains("full text was cut at 256 KiB"), "{out}");
        assert!(out.ends_with("short"), "{out}");
    }

    /// chela#912 (2): an unreadable stderr log is named, never an empty tail.
    #[test]
    fn tail_of_names_an_unreadable_log() {
        let missing = std::env::temp_dir()
            .join(format!("chela-912-tail-{}", std::process::id()))
            .join("no-such-dir")
            .join("stderr.log");
        let tail = tail_of(&missing);
        assert!(tail.starts_with("[stderr log unreadable: "), "{tail}");
        let path = stderr_log("tail-ok", &format!("{}END\n", "y".repeat(5000)));
        let tail = tail_of(&path);
        assert!(
            tail.ends_with("END") && tail.len() as u64 <= STDERR_TAIL,
            "{tail}"
        );
        let _ = std::fs::remove_dir_all(path.parent().expect("parent"));
    }

    /// chela#157 (110.3): a per-call or definition `model` on another provider or credential
    /// set than the parent's (`claude-sonnet-5`, anthropic) is refused before the admit and the
    /// spawn, logged once; the refusal names the model, never a credential.
    #[test]
    fn cross_provider_model_is_refused_before_spawn() {
        let f = Fixture::new("x-provider", &writes("x"));
        let call = |model: &str| {
            format!(
                r#"{{"subagent_type":"rev","description":"d","prompt":"look","model":"{model}"}}"#
            )
        };
        let refused = |call: &str, model: &str, route: &str| {
            let ctx = f.ctx();
            let (error, lines) = refusal_with_log(&ctx, || run_err(&ctx, call));
            let want = format!(
                "subagent model \"{model}\" runs on provider {route}, not the parent's provider anthropic"
            );
            assert!(error.starts_with(&want), "{error}");
            assert!(
                !error.contains("KEY") && !error.contains("TOKEN"),
                "{error}"
            );
            logged_once(&error, &lines);
            assert!(!f.dir.join("argv").exists(), "{model}: the child ran");
        };
        for (model, route) in [
            ("chatgpt-codex/gpt-6.2-sol", "codex"),
            ("agent/claude-opus-4-6", "agent"),
            ("chela/glm-5.3", "zai"),
            ("gpt-5.5", "openai"),
            ("opencode/deepseek-v4", "opencode"),
        ] {
            refused(&call(model), model, route);
        }
        // A definition's own `model:` is held to the same rule.
        std::fs::write(
            f.dir.join("proj/.claude/agents/far.md"),
            "---\nname: far\ndescription: d\nmodel: grok-sub/grok-4.7\n---\nx",
        )
        .expect("def");
        let mut ctx = f.ctx();
        ctx.registry = AgentRegistry::discover(&f.dir.join("proj"), None);
        let far = r#"{"subagent_type":"far","description":"d","prompt":"look"}"#;
        let (error, _) = refusal_with_log(&ctx, || run_err(&ctx, far));
        assert!(
            error.starts_with("subagent model \"grok-sub/grok-4.7\" runs on provider grok"),
            "{error}"
        );
        assert!(!f.dir.join("argv").exists(), "the definition's child ran");
    }

    /// chela#157 (110.3): a full id on the parent's own provider still starts the child with it.
    #[test]
    fn same_provider_model_starts_the_child() {
        let f = Fixture::new("same-provider", &writes("x"));
        let call =
            r#"{"subagent_type":"rev","description":"d","prompt":"look","model":"claude-opus-5"}"#;
        f.ctx().run_blocking("toolu_same", call).expect("ok");
        assert!(f.argv().contains("--model claude-opus-5"), "{}", f.argv());
    }

    /// The repo's registry fixture, named by `CHELA_MODEL_REGISTRY` for as long as the guard
    /// lives (with the env lock), plus an unprefixed `fast` alias onto zai. The variable comes
    /// first, so it is restored before the lock is released.
    fn with_registry(f: &Fixture) -> (crate::TestEnvVar, std::sync::MutexGuard<'static, ()>) {
        let fixture = include_str!("../../chela-providers/tests/fixtures/models.v1.yaml");
        let fast = "  fast: {provider: zai, model: glm-5.3, auth: zai-key}\n";
        let yaml = fixture.replacen("aliases:\n", &format!("aliases:\n{fast}"), 1);
        let path = f.dir.join("models.yaml");
        std::fs::write(&path, yaml).expect("registry");
        let lock = crate::test_env_lock();
        (crate::TestEnvVar::set("CHELA_MODEL_REGISTRY", &path), lock)
    }

    /// chela#157 (110.3, round 2): a registry alias is checked as the model the child's
    /// registry maps it to. `gpt-default` names `gpt-` but maps to codex, so it is refused on
    /// a `gpt-5.5` (openai) parent; on a codex parent it runs, and the child gets the
    /// resolved id, so it cannot resolve it differently.
    #[test]
    fn registry_alias_is_checked_as_its_target() {
        let f = Fixture::new("registry-alias", &writes("x"));
        let _registry = with_registry(&f);
        let call =
            r#"{"subagent_type":"rev","description":"d","prompt":"look","model":"gpt-default"}"#;
        let mut ctx = f.ctx();
        ctx.parent_model = "gpt-5.5".into();
        let error = run_err(&ctx, call);
        assert!(
            error.starts_with(
                "subagent model \"gpt-default\" (registry: \"chatgpt-codex/gpt-6-sol\") runs on \
                 provider codex, not the parent's provider openai"
            ),
            "{error}"
        );
        assert!(!f.dir.join("argv").exists(), "the child ran");
        let mut ctx = f.ctx();
        ctx.parent_model = "chatgpt-codex/gpt-6.2-sol".into();
        ctx.run_blocking("toolu_alias", call).expect("same route");
        let argv = f.argv0();
        assert!(
            argv.windows(2)
                .any(|w| w == ["--model", "chatgpt-codex/gpt-6-sol"]),
            "{argv:?}"
        );
    }

    /// chela#157 (110.3, round 2): an unprefixed alias on an Anthropic parent is judged by its
    /// target (`fast` is zai), and an unprefixed name no registry maps names no provider.
    #[test]
    fn unprefixed_alias_on_an_anthropic_parent_is_refused() {
        let f = Fixture::new("registry-fast", &writes("x"));
        let call = |m: &str| {
            format!(r#"{{"subagent_type":"rev","description":"d","prompt":"look","model":"{m}"}}"#)
        };
        {
            let _registry = with_registry(&f);
            let error = run_err(&f.ctx(), &call("fast"));
            assert!(
                error.starts_with(
                    "subagent model \"fast\" (registry: \"glm-5.3\") runs on provider zai, not \
                     the parent's provider anthropic"
                ),
                "{error}"
            );
        }
        let error = run_err(&f.ctx(), &call("speedy"));
        assert!(
            error.starts_with(
                "subagent model \"speedy\" names no provider, not the parent's provider anthropic"
            ),
            "{error}"
        );
        assert!(!f.dir.join("argv").exists(), "the child ran");
    }

    /// chela#157 (110.3): the model is refused before the ceiling admit (so before the carve,
    /// the scratch dir and the spawn). The task guard has no allowance left, so a check after
    /// the admit would surface as "task budget exhausted" instead.
    #[test]
    fn model_refusal_comes_before_the_admit() {
        use chela_context::paid_budget::{BudgetLedger, TaskGuard};
        let tmp = tempfile::tempdir().expect("tempdir");
        let ledger = BudgetLedger::new(tmp.path().join("p31-order.db"), 1_000_000);
        let guard = Arc::new(TaskGuard::new(ledger, None, Some(0)));
        let f = Fixture::new("model-order", &writes("x"));
        let mut ctx = f.ctx();
        ctx.ceiling = fixture_ceiling(&f.dir, |_| {})
            .with_budget(guard.clone(), 0.5)
            .0;
        let call = r#"{"subagent_type":"rev","description":"d","prompt":"look","model":"glm-5.3"}"#;
        let error = run_err(&ctx, call);
        assert!(
            error.starts_with("subagent model \"glm-5.3\" runs on provider zai"),
            "{error}"
        );
        assert!(
            !error.contains("budget") && !error.contains("refunded"),
            "{error}"
        );
        assert_eq!(guard.remaining(), Some(0));
        // Control: the same context on the parent's provider reaches the admit and is refused
        // there.
        let error = run_err(&ctx, CALL);
        assert!(error.contains("task budget exhausted"), "{error}");
    }

    /// chela#157 (110.3): the ledger path (`run_granted`) runs the same check: a foreign model
    /// is refused with no spawn.
    #[test]
    fn run_granted_refuses_a_cross_provider_model() {
        let f = Fixture::new("grant-model", &writes("done"));
        let ctx = f.ctx();
        let call = r#"{"subagent_type":"rev","description":"d","prompt":"look","model":"chatgpt-codex/gpt-6.2-sol"}"#;
        let input: AgentInput = serde_json::from_str(call).expect("input");
        let grant = ctx.ceiling.admit(&Request::default()).expect("grant");
        let before = SUBAGENT_SPAWNS.with(std::cell::Cell::get);
        let out = ctx.run_granted(
            "ledger-model",
            input,
            grant,
            CancellationToken::new(),
            None,
            None,
        );
        let InprocOutcome::Refused(error) = out else {
            panic!("expected Refused, got {out:?}");
        };
        assert!(
            error.starts_with(
                "subagent model \"chatgpt-codex/gpt-6.2-sol\" runs on provider codex, not the \
                 parent's provider anthropic"
            ),
            "{error}"
        );
        assert_eq!(SUBAGENT_SPAWNS.with(std::cell::Cell::get), before);
        assert!(!f.dir.join("argv").exists(), "no child spawned");
    }

    #[test]
    fn child_argv_is_scoped_and_carries_the_parents_flags() {
        let f = Fixture::new("argv", &writes("x"));
        f.ctx().run_blocking("toolu_9", CALL).expect("ok");
        let argv = f.argv();
        // Exactly `read_file`: the definition's `Write` is not in the parent set, `bash`
        // is not in the definition, and `agent` is never passed down.
        let root = f.root();
        assert!(
            argv.contains(&format!("--tools read_file --trusted-path {root}")),
            "{argv}"
        );
        assert!(argv.contains("--system-prompt-file"), "{argv}");
        assert!(
            argv.contains("--model claude-sonnet-5"),
            "model alias resolved: {argv}"
        );
        assert!(
            argv.contains("--prompt-file"),
            "prompt stays out of argv: {argv}"
        );
        assert!(!argv.contains("look"), "{argv}");
        assert!(
            !argv.contains("--approval-channel"),
            "a child has no approval channel: {argv}"
        );
    }

    #[test]
    fn child_argv_carries_the_parents_policy_flags() {
        let f = Fixture::new("policy", &writes("x"));
        let mut ctx = f.ctx();
        ctx.ceiling = fixture_ceiling(&f.dir, |c| {
            (c.policy, c.policy_explicit) = (PolicyLevel::Headless, true);
            c.profile = Some("plan".into());
        });
        ctx.run_blocking("toolu_p", CALL).expect("ok");
        let argv = f.argv();
        let want = format!(
            "--trusted-path {} --policy headless --profile plan",
            f.root()
        );
        assert!(argv.contains(&want), "{want} in {argv}");
        assert_eq!(argv.matches("--policy").count(), 1, "one policy: {argv}");
    }

    #[test]
    fn child_gets_no_policy_flag_the_parent_did_not_have() {
        // The runner itself never adds `--policy`: with none passed down, none is sent.
        let f = Fixture::new("nopolicy", &writes("x"));
        f.ctx().run_blocking("toolu_n", CALL).expect("ok");
        assert!(!f.argv().contains("--policy"), "{}", f.argv());
    }

    /// Writes a structured non-credit failure without an events log.
    fn failed_result(stderr: &str) -> String {
        format!(
            r#"while [ $# -gt 0 ]; do [ "$1" = --result ] && R="$2"; shift; done
               echo '{{"status":"error","exit_reason":"provider_auth","exit_code":3}}' > "$R"
               printf '%s' '{stderr}' >&2
               exit 3"#,
        )
    }

    #[test]
    fn child_crash_is_tool_error() {
        let f = Fixture::new("crash", &failed_result("boom"));
        let error = f
            .ctx()
            .run_blocking("c", CALL)
            .expect_err("crash")
            .to_string();
        assert!(
            error.contains("exited 3") && error.contains("boom"),
            "{error}"
        );
    }

    struct ParentProvider {
        input: String,
        sends: usize,
    }

    impl chela_kernel::ApiClient for ParentProvider {
        fn stream(
            &mut self,
            request: chela_kernel::ApiRequest,
        ) -> Result<chela_kernel::StreamOutcome, RuntimeError> {
            use chela_context::ContentBlock;
            use chela_kernel::AssistantEvent;
            let mut pending = std::collections::BTreeSet::new();
            for block in request.messages.iter().flat_map(|m| &m.blocks) {
                match block {
                    ContentBlock::ToolUse { id, .. } => assert!(pending.insert(id)),
                    ContentBlock::ToolResult { tool_use_id, .. } => {
                        assert!(pending.remove(tool_use_id));
                    }
                    ContentBlock::Text { .. }
                    | ContentBlock::Reasoning { .. }
                    | ContentBlock::Image(_) => {}
                }
            }
            assert!(
                pending.is_empty(),
                "provider request has unmatched tool calls: {pending:?}"
            );
            self.sends += 1;
            let mut events = if self.sends == 1 {
                vec![
                    AssistantEvent::ToolUse {
                        id: "c".to_string(),
                        name: "agent".to_string(),
                        input: self.input.clone(),
                    },
                    AssistantEvent::ToolUse {
                        id: "pending".to_string(),
                        name: "read_file".to_string(),
                        input: r#"{"path":"missing","offset":0,"limit":1}"#.to_string(),
                    },
                ]
            } else {
                vec![AssistantEvent::TextDelta(
                    "unexpected follow-up".to_string(),
                )]
            };
            events.push(AssistantEvent::MessageStop);
            Ok(chela_kernel::StreamOutcome {
                events,
                provider_finished: true,
            })
        }
    }

    #[test]
    fn child_credit_stop_makes_zero_further_parent_sends() {
        for (tag, event, background, expected_sends) in [
            (
                "credit-stop",
                r#"{"type":"error","fatal":true,"code":"credits_exhausted","message":"child-only diagnostic"}"#,
                false,
                1,
            ),
            (
                "credit-stop-background",
                r#"{"type":"error","fatal":true,"code":"credits_exhausted","message":"child-only diagnostic"}"#,
                true,
                0,
            ),
            (
                "credit-text-only",
                r#"{"type":"error","fatal":true,"code":"other","message":"credits_exhausted"}"#,
                false,
                2,
            ),
            (
                "credit-nonfatal",
                r#"{"type":"error","fatal":false,"code":"credits_exhausted","message":"warning"}"#,
                false,
                2,
            ),
        ] {
            let f = Fixture::new(tag, &logging(&format!("echo '{event}' > \"$L\"\nexit 1")));
            let mut ctx = f.ctx();
            if background {
                let mut input: serde_json::Value = serde_json::from_str(CALL).expect("call");
                input["run_in_background"] = json!(true);
                let background_ctx = Arc::new(f.ctx());
                background_ctx
                    .dispatch("bg", &input.to_string())
                    .expect("spawn");
                assert!(background_ctx.background.wait(Duration::from_secs(5)));
                {
                    let state = background_ctx.background.lock();
                    assert_eq!((state.active, state.queued, state.running), (0, 0, 0));
                    assert!(state.done.is_empty(), "the terminal stop is not a notice");
                }
                // Simulate a child that finished between parent turns.
                ctx.background = Arc::clone(&background_ctx.background);
            }
            assert_parent_sends(ctx, tag, expected_sends);
        }
    }

    #[test]
    fn first_background_credit_stop_keeps_its_agent_id() {
        let bg = Background::default();
        bg.finish(
            "first".into(),
            Err(ToolError::child_credit_status_unknown()
                .credit_stop()
                .unwrap()),
        );
        bg.finish(
            "second".into(),
            Err(RuntimeError::credits_exhausted("fixture", "model")),
        );
        assert_eq!(bg.lock().credit_stop.as_ref().unwrap().0, "first");
        assert_eq!(
            bg.take_credit_stop().unwrap().kind(),
            "child_credit_status_unknown"
        );
        assert!(bg.take_credit_stop().is_none());
    }

    #[test]
    fn child_cut_fatal_event_stops_parent() {
        let script = format!(
            r#"{{
            printf '%s' '{{"message":"'
            head -c {} /dev/zero | tr '\000' x
            printf '%s\n' '","code":"credits_exhausted","type":"error","fatal":true}}'
        }} > "$L"
        exit 1"#,
            FATAL_LINE_CAP + EVENTS_TAIL
        );
        let f = Fixture::new("cut-fatal", &logging(&script));
        assert_parent_stop(f.ctx(), "child_credit_status_unknown");
    }

    #[test]
    fn child_credit_stop_survives_stall_and_caller_cap() {
        for (stall, cap) in [(1, None), (30, Some(1))] {
            let f = Fixture::new("credit-hang", &logging(
                "echo '{\"type\":\"error\",\"fatal\":true,\"code\":\"credits_exhausted\"}' > \"$L\"\nsleep 30",
            ));
            let mut ctx = f.ctx();
            ctx.stall = Duration::from_secs(stall);
            ctx.caller_timeout_floor = Duration::from_secs(1);
            let mut input: serde_json::Value = serde_json::from_str(CALL).unwrap();
            input["timeout_secs"] = json!(cap);
            let error = ctx
                .run_blocking("c", &input.to_string())
                .expect_err("child hung");
            assert_eq!(
                error.credit_stop().expect("terminal stop").kind(),
                "credits_exhausted"
            );
        }
    }

    #[test]
    fn child_timeout_without_confirmed_credits_keeps_ordinary_error() {
        for (stall, cap, expected) in [
            (1, None, "stalled: no progress for 1s"),
            (30, Some(1), "timed out after 1s (caller cap)"),
        ] {
            for script in [
                "sleep 30".to_string(),
                logging("mkdir \"$L\"\nsleep 30"),
                logging("echo '{\"type\":\"error\",\"fatal\":true,\"code\":\"child_credit_status_unknown\"}' > \"$L\"\nsleep 30"),
            ] {
                let f = Fixture::new("timeout-no-credit", &script);
                let mut ctx = f.ctx();
                ctx.stall = Duration::from_secs(stall);
                ctx.caller_timeout_floor = Duration::from_secs(1);
                let mut input: serde_json::Value = serde_json::from_str(CALL).unwrap();
                input["timeout_secs"] = json!(cap);
                let error = ctx.run_blocking("c", &input.to_string()).expect_err("child hung");
                assert_eq!(error.to_string(), expected);
                assert!(error.credit_stop().is_none());
            }
        }
    }

    #[test]
    fn child_credit_result_stops_parent_without_events_log() {
        let f = Fixture::new(
            "credit-result",
            r#"while [ $# -gt 0 ]; do [ "$1" = --result ] && R="$2"; shift; done
               echo '{"status":"error","exit_reason":"credits_exhausted","exit_code":1}' > "$R"
               exit 1"#,
        );
        assert_parent_sends(f.ctx(), "credit-result", 1);
    }

    #[test]
    fn child_without_result_or_events_log_stops_parent() {
        let f = Fixture::new("missing-events", "exit 1");
        assert_parent_stop(f.ctx(), "child_credit_status_unknown");
    }

    #[test]
    fn child_without_result_and_with_unreadable_events_log_stops_parent() {
        let f = Fixture::new("unreadable-events", &logging("mkdir \"$L\"\nexit 1"));
        assert_parent_stop(f.ctx(), "child_credit_status_unknown");
    }

    fn assert_parent_stop(ctx: SubagentContext, kind: &str) {
        assert_parent_outcome(ctx, kind, 1, Some(kind));
    }

    fn assert_parent_sends(ctx: SubagentContext, tag: &str, expected_sends: usize) {
        assert_parent_outcome(
            ctx,
            tag,
            expected_sends,
            (expected_sends <= 1).then_some("credits_exhausted"),
        );
    }

    fn assert_parent_outcome(
        ctx: SubagentContext,
        tag: &str,
        expected_sends: usize,
        stop: Option<&str>,
    ) {
        let mut runtime = chela_kernel::ConversationRuntime::new(
            chela_context::Session::new(),
            ParentProvider {
                input: CALL.to_string(),
                sends: 0,
            },
            crate::ChelaToolExecutor::new().with_subagents(ctx),
            chela_kernel::PermissionPolicy::allow_all(),
            vec![],
        )
        .with_max_retries(2);
        let result = runtime.run_turn("go");
        assert_eq!(runtime.api_client_ref().sends, expected_sends, "{tag}");
        if let Some(kind) = stop {
            let error = result.expect_err("child failure must stop the parent");
            assert_eq!(error.kind(), kind);
            assert!(!error.to_string().contains("child-only diagnostic"));
            if expected_sends == 1 {
                runtime
                    .run_turn("try again")
                    .expect("follow-up has no orphan tool calls");
                assert_eq!(runtime.api_client_ref().sends, 2);
            }
        } else {
            assert!(result.is_ok(), "{tag}: {result:?}");
        }
    }

    /// chela#1173: a child that dies on a fatal provider error writes it only to its events
    /// log. An empty stderr tail must still carry that message, and no other event field.
    #[test]
    fn fatal_provider_auth_event_fills_an_empty_stderr_tail() {
        let leak = "fake-token-DO-NOT-PRINT";
        let message = "provider_auth: credential missing";
        let earlier =
            r#"{"type":"error","code":"provider_auth","fatal":true,"message":"earlier-fatal"}"#;
        let fatal = format!(
            r#"{{"type":"error","code":"provider_auth","fatal":true,"message":"{message}","leak":"{leak}"}}"#
        );
        let empty = Fixture::new(
            "fatal-empty",
            &logging(&format!(
                "echo '{earlier}' > \"$L\"\necho '{fatal}' >> \"$L\"\nexit 3"
            )),
        );
        let error = empty
            .ctx()
            .run_blocking("c", CALL)
            .expect_err("exit 3")
            .to_string();
        assert_eq!(error, format!("child exited 3: {message}"));
        assert!(
            !error.contains(leak) && !error.contains("earlier-fatal"),
            "{error}"
        );

        let both = Fixture::new(
            "fatal-both",
            &logging(&format!("echo '{fatal}' > \"$L\"\necho boom >&2\nexit 3")),
        );
        let error = both
            .ctx()
            .run_blocking("c", CALL)
            .expect_err("exit 3")
            .to_string();
        assert_eq!(error, format!("child exited 3: boom (fatal: {message})"));
        assert_eq!(error.matches("(fatal:").count(), 1, "{error}");
        assert!(!error.contains(leak), "{error}");
    }

    /// No events file, or a file with no fatal error, keeps the stderr text alone.
    #[test]
    fn child_exit_without_a_fatal_event_keeps_the_stderr_text() {
        let none = Fixture::new("nofile", &failed_result(""));
        let error = none
            .ctx()
            .run_blocking("c", CALL)
            .expect_err("exit 3")
            .to_string();
        assert_eq!(error, "child exited 3: ");

        let body = "echo '{\"type\":\"error\",\"code\":\"provider_auth\",\"fatal\":false,\"message\":\"should-not-use\"}' > \"$L\"\necho boom >&2\nexit 3";
        let nonfatal = Fixture::new("nonfatal", &logging(body));
        let error = nonfatal
            .ctx()
            .run_blocking("c", CALL)
            .expect_err("exit 3")
            .to_string();
        assert_eq!(error, "child exited 3: boom");
        assert!(
            !error.contains("should-not-use") && !error.contains("fatal:"),
            "{error}"
        );
    }

    #[test]
    fn fatal_error_message_is_the_last_fatal_capped_and_never_panics() {
        let dir = std::env::temp_dir().join(format!(
            "chela-1173-fatal-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|elapsed| elapsed.as_nanos())
                .unwrap_or(0)
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("dir");
        let missing = fatal_error_message(&dir.join("missing.jsonl")).expect_err("missing");
        assert!(missing.contains("events log unreadable"), "{missing}");
        let dir_err = fatal_error_message(&dir).expect_err("directory");
        assert!(
            dir_err.contains("events log unreadable"),
            "a directory is a read error: {dir_err}"
        );
        let path = dir.join("events.jsonl");
        let mut long = "m".repeat(511);
        long.push('é');
        std::fs::write(
            &path,
            format!(
                "not json\n{{\"type\":\"error\",\"fatal\":false,\"message\":\"skip\"}}\n{{\"type\":\"error\",\"fatal\":true,\"message\":\"{long}\"}}\n"
            ),
        )
        .expect("write");
        let got = fatal_error_message(&path).expect("read").expect("fatal");
        assert_eq!(got, "m".repeat(511));
        assert!(!got.contains('é') && !got.contains("skip"), "{got}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn p51_stderr_tail_the_final_write_masked_is_withheld() {
        let dir = scratch("p51-tail");
        let path = dir.join("stderr.log");
        // A Google key body the child's final write split from its `AIz` (taken into the
        // Docker run): the parent's own scrub can no longer see the whole key.
        let leak = "aFJznH5GglOt7NuCGCTr6iWDW-6D29M2q-jY";
        std::fs::write(
            &path,
            format!("[chela] ERROR: [REDACTED:docker-token]\n{leak}\n"),
        )
        .expect("write");
        assert_eq!(tail_of(&path), "[REDACTED:child-stderr]");
        // The tail window starts inside the marker: still withheld.
        let cap = usize::try_from(STDERR_TAIL).expect("cap");
        let start = format!("-token]\n{leak}\n");
        let window = format!("{start}{}\n", "z".repeat(cap - start.len() - 1));
        let file = format!("{}[REDACTED:docker{window}", "x".repeat(4096));
        std::fs::write(&path, file).expect("write");
        let got = tail_of(&path);
        assert_eq!(got, "[REDACTED:child-stderr]");
        // The save-failure line is read through the same gate.
        std::fs::write(
            &path,
            "[chela] WARNING: subagent full-text not saved to [REDACTED:square-token]x: no\n",
        )
        .expect("write");
        assert_eq!(
            save_failure_line(&path).expect("read").as_deref(),
            Some("[REDACTED:child-stderr]")
        );
        // A tail without a marker is read as before.
        std::fs::write(&path, "boom\n").expect("write");
        assert_eq!(tail_of(&path), "boom");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// chela#512 r592a2 M1: the result file and the full text are plain file writes, never a
    /// `final_mask` sink, so a report that quotes a marker literal is read as on main.
    #[test]
    fn p51_result_and_full_text_quoting_a_marker_are_read_as_written() {
        let quote = "see [REDACTED:docker-token] in scrub.rs";
        let f = Fixture::new("p51-quote", &writes(quote));
        let out = f.ctx().run_blocking("c", CALL).expect("ok");
        assert!(out.ends_with(quote), "{out}");
        let script = format!(
            "{}
echo 'full: [REDACTED:square-token] quoted' > \"$CHELA_SUBAGENT_FULL_TEXT\"",
            writes("short")
        );
        let f = Fixture::new("p51-quote-full", &script);
        let out = f.ctx().run_blocking("c", CALL).expect("ok");
        assert!(
            out.contains("full: [REDACTED:square-token] quoted"),
            "{out}"
        );
    }

    #[test]
    fn p51_fatal_message_the_final_write_masked_is_withheld() {
        let dir = scratch("p51-withheld");
        let path = dir.join("events.jsonl");
        let line = |message: &str| {
            serde_json::json!({"type": "error", "fatal": true, "message": message}).to_string()
        };
        // The child's final write cut a registered value glued to a Docker token: the
        // parent's own scrub can no longer see the whole value, so nothing of it is shown.
        std::fs::write(&path, line("[REDACTED:docker-token]9LmZ2vPw\r4N") + "\n").expect("write");
        let got = fatal_error_message(&path).expect("read").expect("fatal");
        assert_eq!(got, "[REDACTED:child-fatal]");
        std::fs::write(
            &path,
            line("Basic Z0CkFX8UfUb1v2m [REDACTED:square-token]. ") + "\n",
        )
        .expect("write");
        let got = fatal_error_message(&path).expect("read").expect("fatal");
        assert!(!got.contains("Z0Ck"), "{got}");
        // A message without one is read as before.
        std::fs::write(&path, line("boom [REDACTED:auth]") + "\n").expect("write");
        let got = fatal_error_message(&path).expect("read").expect("fatal");
        assert_eq!(got, "boom [REDACTED:auth]");
        let _ = std::fs::remove_dir_all(&dir);
    }

    fn scratch(label: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "chela-fatal-{label}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("dir");
        dir
    }

    /// chela#1173 (C1): a bad byte on another line does not hide the fatal message.
    /// `read_to_string` would error and lose it.
    #[test]
    fn c1_invalid_utf8_on_another_line_keeps_the_fatal_message() {
        let dir = scratch("c1");
        let path = dir.join("events.jsonl");
        let mut bytes = b"bad-\xff-line\n".to_vec();
        bytes.extend_from_slice(br#"{"type":"error","fatal":true,"message":"kept"}"#);
        bytes.push(b'\n');
        std::fs::write(&path, bytes).expect("write");
        assert_eq!(
            fatal_error_message(&path).expect("read").as_deref(),
            Some("kept")
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// chela#1173 (C2): only the last [`EVENTS_TAIL`] bytes are read.
    #[test]
    fn c2_fatal_message_is_read_only_from_the_events_tail() {
        let pad = b"{\"type\":\"message\",\"text\":\"pad\"}\n";
        let mut body = Vec::new();
        while (body.len() as u64) < EVENTS_TAIL + 16 * 1024 {
            body.extend_from_slice(pad);
        }
        let dir = scratch("c2-end");
        let path = dir.join("events.jsonl");
        let mut at_end = body.clone();
        at_end.extend_from_slice(br#"{"type":"error","fatal":true,"message":"at-end"}"#);
        at_end.push(b'\n');
        std::fs::write(&path, &at_end).expect("write");
        assert!(path.metadata().expect("meta").len() > EVENTS_TAIL);
        assert_eq!(
            fatal_error_message(&path).expect("read").as_deref(),
            Some("at-end")
        );
        let _ = std::fs::remove_dir_all(&dir);

        let dir = scratch("c2-start");
        let path = dir.join("events.jsonl");
        let mut at_start = br#"{"type":"error","fatal":true,"message":"at-start"}"#.to_vec();
        at_start.push(b'\n');
        at_start.extend_from_slice(&body);
        std::fs::write(&path, &at_start).expect("write");
        assert_eq!(fatal_error_message(&path).expect("read"), None);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn fatal_error_message_dev_zero_symlink_returns_none() {
        let dir = scratch("devzero");
        let path = dir.join("zero.jsonl");
        std::os::unix::fs::symlink("/dev/zero", &path).expect("link");
        assert_eq!(fatal_error_message(&path).expect("bounded"), None);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn fatal_line_starting_at_events_tail_is_kept() {
        let line = "{\"type\":\"error\",\"fatal\":true,\"message\":\"boundary-hit\"}\n";
        let mut body = b"\n".to_vec();
        body.extend_from_slice(line.as_bytes());
        body.resize(1 + EVENTS_TAIL as usize, b'x');
        assert_eq!((body.len() as u64) - EVENTS_TAIL, 1);
        let dir = scratch("boundary");
        let path = dir.join("events.jsonl");
        std::fs::write(&path, &body).expect("write");
        assert_eq!(
            fatal_error_message(&path).expect("read").as_deref(),
            Some("boundary-hit")
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// chela#1259: the window starts mid-line. The partial line is not parsed, so the
    /// message is not `split-line`. The cut line still carries both fatal marks, so it
    /// is the truncated report (the aligned `y`s would otherwise be `Ok(None)`).
    #[test]
    fn fatal_line_split_across_the_events_tail_is_not_parsed() {
        let json_line = b"{\"type\":\"error\",\"fatal\":true,\"message\":\"split-line\"}\n";
        let later_len = EVENTS_TAIL as usize - json_line.len();
        let mut body = b"{\"type\":\"message\",\"text\":\"earlier\"}\n".to_vec();
        body.extend_from_slice(b"xx");
        body.extend_from_slice(json_line);
        body.extend(std::iter::repeat_n(b'y', later_len));
        let json_at = body.len() - EVENTS_TAIL as usize;
        assert_eq!(body[json_at], b'{');
        assert_eq!(body[json_at - 1], b'x');
        let dir = scratch("midline");
        let path = dir.join("events.jsonl");
        std::fs::write(&path, &body).expect("write");
        let got = fatal_error_message(&path)
            .expect("read")
            .expect("cut fatal");
        assert!(
            got.contains("truncated") && got.contains(&EVENTS_TAIL.to_string()),
            "{got}"
        );
        assert_ne!(got, "split-line");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// chela#1259: `take(STDERR_TAIL)` bounds a stderr symlink to `/dev/zero`.
    #[test]
    fn tail_of_dev_zero_symlink_returns_within_the_cap() {
        let dir = scratch("stderr-zero");
        let path = dir.join("stderr");
        std::os::unix::fs::symlink("/dev/zero", &path).expect("link");
        let (tx, rx) = std::sync::mpsc::channel();
        let path2 = path.clone();
        std::thread::spawn(move || {
            let _ = tx.send(tail_of(&path2));
        });
        let tail = rx
            .recv_timeout(Duration::from_secs(2))
            .expect("tail_of hung");
        assert!(tail.len() as u64 <= STDERR_TAIL, "{}", tail.len());
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// chela#1259: a fatal line longer than the window is named, not reported as absent.
    #[test]
    fn fatal_line_longer_than_events_tail_is_named_truncated() {
        let head = b"{\"type\":\"error\",\"fatal\":true,\"message\":\"";
        let tail = b"\"}";
        let len = EVENTS_TAIL as usize + 100;
        let mut body = Vec::with_capacity(len);
        body.extend_from_slice(head);
        body.extend(std::iter::repeat_n(b'm', len - head.len() - tail.len()));
        body.extend_from_slice(tail);
        assert_eq!(body.len(), len);
        assert!(!body.contains(&b'\n'));
        let dir = scratch("truncated");
        let path = dir.join("events.jsonl");
        std::fs::write(&path, &body).expect("write");
        let got = fatal_error_message(&path)
            .expect("read")
            .expect("truncated");
        assert!(
            got.contains("truncated") && got.contains(&EVENTS_TAIL.to_string()),
            "{got}"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// One line of `EVENTS_TAIL + 600` bytes ending in `\n`, as `write_locked` emits.
    fn write_overlong(name: &str, parts: &[&[u8]]) -> (std::path::PathBuf, std::path::PathBuf) {
        let len = EVENTS_TAIL as usize + 600;
        let fixed: usize = parts.iter().map(|p| p.len()).sum();
        let mut body = Vec::with_capacity(len);
        body.extend_from_slice(parts[0]);
        body.extend(std::iter::repeat_n(b'x', len - fixed - 1));
        for part in &parts[1..] {
            body.extend_from_slice(part);
        }
        body.push(b'\n');
        assert_eq!(body.len(), len);
        assert_eq!(body.last().copied(), Some(b'\n'));
        assert!(!body[..body.len() - 1].contains(&b'\n'));
        let dir = scratch(name);
        let path = dir.join("events.jsonl");
        std::fs::write(&path, &body).expect("write");
        (dir, path)
    }

    /// chela#1262: a fatal line of `EVENTS_TAIL + 600` bytes that ends with `\n`.
    #[test]
    fn newline_terminated_overlong_fatal_line_is_named_truncated() {
        let (dir, path) = write_overlong(
            "nl-fatal",
            &[br#"{"type":"error","fatal":true,"message":""#, br#""}"#],
        );
        let got = fatal_error_message(&path)
            .expect("read")
            .expect("truncated");
        assert!(
            got.contains("truncated") && got.contains(&EVENTS_TAIL.to_string()),
            "{got}"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// chela#1262: the same overlong fatal line, then one short non-fatal line.
    #[test]
    fn newline_terminated_overlong_fatal_then_a_short_line_is_named_truncated() {
        let (dir, path) = write_overlong(
            "nl-fatal-then-short",
            &[br#"{"type":"error","fatal":true,"message":""#, br#""}"#],
        );
        let mut body = std::fs::read(&path).expect("read body");
        body.extend_from_slice(br#"{"type":"message","text":"later"}"#);
        body.push(b'\n');
        std::fs::write(&path, &body).expect("rewrite");
        let got = fatal_error_message(&path)
            .expect("read")
            .expect("truncated");
        assert!(
            got.contains("truncated") && got.contains(&EVENTS_TAIL.to_string()),
            "{got}"
        );
        assert!(!got.contains("later"), "{got}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// chela#1262: a newline-terminated overlong line that is not a fatal error.
    #[test]
    fn newline_terminated_overlong_non_fatal_line_is_absent() {
        let (dir, path) = write_overlong(
            "nl-nonfatal",
            &[br#"{"type":"tool_result","output":"plain"}"#, br#""}"#],
        );
        assert_eq!(fatal_error_message(&path).expect("read"), None);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// chela#1261: the fatal marks sit 600 bytes before the window, past the old 512 lookback.
    #[test]
    fn fatal_line_mark_past_the_old_lookback_is_named_truncated() {
        let (dir, path) = write_overlong(
            "truncated-600",
            &[br#"{"type":"error","fatal":true,"message":""#, br#""}"#],
        );
        let got = fatal_error_message(&path)
            .expect("read")
            .expect("truncated");
        assert!(
            got.contains("truncated") && got.contains(&EVENTS_TAIL.to_string()),
            "{got}"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// chela#1263 item 3: an events file whose tail window starts inside the `x` filler of the
    /// line `head…tail` (`EVENTS_TAIL + 600` bytes), so `tail` is the cut fragment; then `last`.
    fn write_cut_then(name: &str, head: &[u8], tail: &[u8], last: &[u8]) -> std::path::PathBuf {
        let len = EVENTS_TAIL as usize + 600;
        let mut body = head.to_vec();
        body.extend(std::iter::repeat_n(b'x', len - head.len() - tail.len() - 1));
        body.extend_from_slice(tail);
        body.push(b'\n');
        body.extend_from_slice(last);
        body.push(b'\n');
        let path = scratch(name).join("events.jsonl");
        std::fs::write(&path, &body).expect("write");
        path
    }

    fn failing_lookback(_: &Path, _: u64, _: &[u8]) -> std::io::Result<(Vec<u8>, bool)> {
        Err(std::io::Error::other("lookback failed"))
    }

    const ALIGNED_FATAL: &[u8] = br#"{"type":"error","fatal":true,"message":"aligned boom"}"#;

    #[test]
    fn lookback_error_keeps_a_readable_aligned_fatal() {
        let path = write_cut_then(
            "lookback-aligned",
            br#"{"type":"tool_result","output":""#,
            br#""}"#,
            ALIGNED_FATAL,
        );
        let warned = Mutex::new(Vec::new());
        let got = fatal_error_with(&path, failing_lookback, &|l| warned.lock().unwrap().push(l));
        // R1 I2: the one warning goes to the caller's sink (its note path), not raw stderr.
        let warned = warned.into_inner().unwrap();
        assert_eq!(warned.len(), 1, "{warned:?}");
        assert!(
            warned[0].starts_with("[chela] WARNING: events log cut line unreadable"),
            "{warned:?}"
        );
        // The unread cut line could be a credit stop, so its credit status is unknown.
        assert_eq!(
            got,
            Ok((
                Some("child_credit_status_unknown"),
                Some("aligned boom".to_string()),
                false,
            ))
        );
        let _ = std::fs::remove_dir_all(path.parent().expect("dir"));
    }

    /// A cut fatal whose type, fatal and code keys sit in the unread head (the in-window
    /// fragment carries no mark) is still a credit fail-safe when the lookback fails.
    #[test]
    fn lookback_error_on_a_head_marked_cut_fatal_keeps_the_credit_fail_safe() {
        let path = write_cut_then(
            "lookback-head-fatal",
            br#"{"type":"error","fatal":true,"code":"credits_exhausted","message":""#,
            br#""}"#,
            ALIGNED_FATAL,
        );
        let got = fatal_error_with(&path, failing_lookback, &agents_log);
        assert_eq!(
            got,
            Ok((
                Some("child_credit_status_unknown"),
                Some("aligned boom".to_string()),
                false,
            ))
        );
        let _ = std::fs::remove_dir_all(path.parent().expect("dir"));
    }

    /// A readable cut line merges with the aligned lines: `credits_exhausted` from either
    /// source wins, otherwise the aligned code, then the cut code.
    #[test]
    fn a_read_cut_line_merges_its_credit_code_with_the_aligned_lines() {
        fn cut_exhausted(_: &Path, _: u64, _: &[u8]) -> std::io::Result<(Vec<u8>, bool)> {
            let line = br#"{"type":"error","fatal":true,"code":"credits_exhausted"}"#;
            Ok((line.to_vec(), true))
        }
        fn cut_unknown(_: &Path, _: u64, _: &[u8]) -> std::io::Result<(Vec<u8>, bool)> {
            let line = br#"{"type":"error","fatal":true,"code":"child_credit_status_unknown"}"#;
            Ok((line.to_vec(), true))
        }
        fn cut_plain(_: &Path, _: u64, _: &[u8]) -> std::io::Result<(Vec<u8>, bool)> {
            Ok((br#"{"type":"tool_result","output":"x"}"#.to_vec(), true))
        }
        let unknown =
            br#"{"type":"error","fatal":true,"code":"child_credit_status_unknown","message":"u"}"#;
        let exhausted =
            br#"{"type":"error","fatal":true,"code":"credits_exhausted","message":"e"}"#;
        type Case<'a> = (&'a str, Lookback, &'a [u8], Option<&'a str>, &'a str);
        let cases: [Case; 4] = [
            (
                "cut-wins",
                cut_exhausted,
                unknown,
                Some("credits_exhausted"),
                "u",
            ),
            (
                "aligned-wins",
                cut_unknown,
                exhausted,
                Some("credits_exhausted"),
                "e",
            ),
            (
                "aligned-over-cut",
                cut_plain,
                unknown,
                Some("child_credit_status_unknown"),
                "u",
            ),
            (
                "cut-fallback",
                cut_unknown,
                ALIGNED_FATAL,
                Some("child_credit_status_unknown"),
                "aligned boom",
            ),
        ];
        for (name, lookback, last, stop, message) in cases {
            let path = write_cut_then(name, br#"{"type":"tool_result","output":""#, br#""}"#, last);
            assert_eq!(
                fatal_error_with(&path, lookback, &agents_log),
                Ok((stop, Some(message.to_string()), false)),
                "{name}"
            );
            let _ = std::fs::remove_dir_all(path.parent().expect("dir"));
        }
    }

    /// The cut line carries the fatal marks but could not be read back: the credit status is
    /// unknown (fail-safe), and the aligned message is still reported.
    #[test]
    fn lookback_error_on_a_cut_fatal_keeps_the_credit_fail_safe() {
        let path = write_cut_then(
            "lookback-cut-fatal",
            br#"{"message":""#,
            br#"","type":"error","fatal":true}"#,
            ALIGNED_FATAL,
        );
        let got = fatal_error_with(&path, failing_lookback, &agents_log);
        assert_eq!(
            got,
            Ok((
                Some("child_credit_status_unknown"),
                Some("aligned boom".to_string()),
                false,
            ))
        );
        let _ = std::fs::remove_dir_all(path.parent().expect("dir"));
    }

    /// chela#1263 item 3, caller level: a child that exits with no result reason, whose events
    /// lookback fails after a readable aligned fatal, stops the parent (fail-closed) and the
    /// stop carries the child's fatal message.
    #[test]
    fn an_unknown_credit_stop_carries_the_readable_fatal_message() {
        let path = write_cut_then(
            "exit-stop-aligned",
            br#"{"type":"tool_result","output":""#,
            br#""}"#,
            ALIGNED_FATAL,
        );
        let events = fatal_error_with(&path, failing_lookback, &agents_log);
        let stop = child_exit_stop(None, Some(&events), true).expect("fail-closed stop");
        assert_eq!(
            stop.credit_stop().map(|e| e.kind()),
            Some("child_credit_status_unknown")
        );
        assert_eq!(
            stop.to_string(),
            "a subagent failed without readable credit status; stopping to avoid further paid \
             calls. Child fatal: aligned boom"
        );
        let _ = std::fs::remove_dir_all(path.parent().expect("dir"));
    }

    #[test]
    fn lookback_error_without_an_aligned_fatal_is_unreadable() {
        let path = write_cut_then(
            "lookback-no-fatal",
            br#"{"type":"tool_result","output":""#,
            br#""}"#,
            br#"{"type":"tool_result","output":"done"}"#,
        );
        let got = fatal_error_with(&path, failing_lookback, &agents_log);
        assert_eq!(
            got,
            Err("[events log unreadable: lookback failed]".to_string())
        );
        let _ = std::fs::remove_dir_all(path.parent().expect("dir"));
    }

    /// chela#1261: `"fatal":true` inside a tool_result string is not a fatal error event.
    #[test]
    fn non_fatal_line_quoting_fatal_true_is_not_a_fatal_event() {
        let (dir, path) = write_overlong(
            "false-fatal",
            &[
                br#"{"type":"tool_result","output":""#,
                br#""fatal":true"#,
                br#""}"#,
            ],
        );
        assert_eq!(fatal_error_message(&path).expect("read"), None);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// chela#1234: reverting the reap deadline to an unbounded wait hangs this test.
    #[test]
    fn reap_bounded_returns_within_the_grace_when_the_child_never_exits() {
        struct NeverExits;
        impl PollWait for NeverExits {
            fn poll_exit(&mut self) -> std::io::Result<bool> {
                Ok(false)
            }
        }
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let started = Instant::now();
            let reaped = reap_bounded(&mut NeverExits, REAP_GRACE).expect("poll");
            let _ = tx.send((reaped, started.elapsed()));
        });
        let (reaped, took) = rx
            .recv_timeout(REAP_GRACE + Duration::from_secs(2))
            .expect("reap_bounded hung");
        assert!(!reaped);
        assert!(took < REAP_GRACE + Duration::from_secs(1), "{took:?}");
    }

    #[test]
    fn terminate_note_names_a_leader_that_was_not_reaped() {
        assert_eq!(
            terminate_note(false, Vec::new()).as_deref(),
            Some("not reaped")
        );
        assert_eq!(terminate_note(true, Vec::new()), None);
        let note = terminate_note(false, vec!["kill(9) failed: boom".to_string()]).unwrap();
        assert!(
            note.contains("not reaped") && note.contains("kill(9)"),
            "{note}"
        );
        assert_eq!(
            with_note("interrupted".to_string(), Some("not reaped".to_string())),
            "interrupted (not reaped)"
        );
    }

    /// chela#1234: a child that ignores SIGTERM is reaped inside the grace, not left running.
    #[test]
    fn terminate_reaps_a_sigterm_ignoring_child_within_the_bound() {
        let mut cmd = std::process::Command::new("sh");
        cmd.args(["-c", "trap '' TERM; sleep 30"])
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null());
        std::os::unix::process::CommandExt::process_group(&mut cmd, 0);
        let owner = ReapOwner::new(cmd.spawn().expect("spawn"));
        let pid = owner.pid();
        std::thread::sleep(Duration::from_millis(200));
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let started = Instant::now();
            let note = owner.terminate();
            let _ = tx.send((note, started.elapsed()));
        });
        let bound = TERM_GRACE + REAP_GRACE + Duration::from_secs(3);
        let (note, took) = match rx.recv_timeout(bound) {
            Ok(got) => got,
            Err(_) => {
                // SAFETY: the hung leader must not outlive the test.
                unsafe { libc::kill(pid as i32, libc::SIGKILL) };
                panic!("terminate hung");
            }
        };
        assert!(
            took < TERM_GRACE + REAP_GRACE + Duration::from_secs(2),
            "{took:?}"
        );
        let note = note.unwrap_or_default();
        assert!(!note.contains("not reaped"), "{note}");
        assert!(!alive(&pid.to_string()), "child survived");
    }

    /// SIGKILLs a process group on drop, so a failed assert cannot leak a straggler.
    #[cfg(unix)]
    struct GroupKill(i32);

    #[cfg(unix)]
    impl Drop for GroupKill {
        fn drop(&mut self) {
            // SAFETY: the group is one this test spawned.
            unsafe { libc::kill(-self.0, libc::SIGKILL) };
        }
    }

    /// Spawns a leader in its own group that starts a straggler (recording any SIGTERM in
    /// `termed`, and surviving it when `ignore_term`), then runs `leader_tail`. Returns once
    /// the straggler is ready.
    #[cfg(unix)]
    fn spawn_straggler_group(
        dir: &Path,
        ignore_term: bool,
        leader_tail: &str,
    ) -> (Child, GroupKill) {
        let (ready, termed) = (dir.join("ready"), dir.join("termed"));
        let on_term = if ignore_term {
            format!("touch '{}'", termed.display())
        } else {
            format!("touch '{}'; exit 0", termed.display())
        };
        let script = format!(
            "( trap \"{on_term}\" TERM; touch '{}'; while :; do sleep 0.05; done ) & \
             while [ ! -e '{}' ]; do sleep 0.01; done; {leader_tail}",
            ready.display(),
            ready.display()
        );
        let mut cmd = std::process::Command::new("sh");
        cmd.args(["-c", &script])
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null());
        std::os::unix::process::CommandExt::process_group(&mut cmd, 0);
        let child = cmd.spawn().expect("spawn");
        let kill = GroupKill(child.id() as i32);
        (child, kill)
    }

    /// chela#296: the leader was reaped behind std's back, so its pgid may be reused. No
    /// signal may reach `-pgid`; the straggler stands in for a reused group. It records any
    /// SIGTERM in `termed` and (when `ignore_term`) survives it, so SIGTERM and SIGKILL are
    /// told apart.
    #[cfg(unix)]
    fn terminate_after_echild(ignore_term: bool) {
        let dir = tempfile::tempdir().unwrap();
        let (child, _kill) = spawn_straggler_group(dir.path(), ignore_term, "exit 0");
        let pid = child.id() as i32;
        let owner = ReapOwner::new(child);
        let mut status = 0;
        // SAFETY: reaps the leader this test spawned; it exits on its own once `ready` exists.
        assert_eq!(unsafe { libc::waitpid(pid, &mut status, 0) }, pid);
        let note = owner.terminate();
        std::thread::sleep(Duration::from_millis(300)); // let a stray signal land
        assert!(
            !dir.path().join("termed").exists(),
            "terminate sent SIGTERM after ECHILD"
        );
        // Every group signal goes through the registry's recorder: none may follow the reap.
        assert!(
            chela_policy::process_registry::recorded_signals_for_tests(pid).is_empty(),
            "terminate signalled a group after ECHILD"
        );
        // A raw `kill(-pgid)` bypasses the recorder; on macOS no pidfd sweep kills the straggler.
        #[cfg(target_os = "macos")]
        // SAFETY: probes the group this test spawned.
        assert_eq!(
            unsafe { libc::kill(-pid, 0) },
            0,
            "a raw group kill reached the straggler"
        );
        let note = note.unwrap_or_default();
        assert!(note.contains("reaped elsewhere"), "{note}");
    }

    /// Blocks until `pid` has exited, without reaping it.
    #[cfg(unix)]
    fn wait_for_zombie(pid: i32) {
        // SAFETY: blocking WNOWAIT probe of a child this test spawned.
        let rc = unsafe {
            let mut info: libc::siginfo_t = std::mem::zeroed();
            libc::waitid(
                libc::P_PID,
                pid as libc::id_t,
                &mut info,
                libc::WEXITED | libc::WNOWAIT,
            )
        };
        assert_eq!(rc, 0);
    }

    /// The pre-probe must not reap: a zombie leader still pins its pgid, and reaping it
    /// first would free the pgid before SIGTERM goes out (review A M2).
    #[cfg(unix)]
    #[test]
    fn f296_pre_probe_does_not_reap_a_zombie_leader() {
        let mut cmd = std::process::Command::new("sh");
        cmd.args(["-c", "exit 0"]);
        let mut child = cmd.spawn().expect("spawn");
        wait_for_zombie(child.id() as i32);
        assert!(
            matches!(reap::peek(child.id()), reap::Peek::Exited),
            "a zombie is exited, not reaped elsewhere"
        );
        assert!(
            matches!(child.try_wait(), Ok(Some(_))),
            "the probe consumed the zombie's status"
        );
    }

    /// An exited, unreaped leader whose group still has a live straggler: `terminate` still
    /// signals the group, since the zombie keeps the pgid unreusable.
    #[cfg(unix)]
    #[test]
    fn f296_terminate_still_signals_the_group_of_a_zombie_leader() {
        let dir = tempfile::tempdir().unwrap();
        let (child, _kill) = spawn_straggler_group(dir.path(), false, "exit 0");
        let pid = child.id() as i32;
        wait_for_zombie(pid);
        let note = ReapOwner::new(child).terminate();
        // SIGTERM may land or the leader's reap may bring the SIGKILL first: either ends it.
        let deadline = Instant::now() + Duration::from_secs(3);
        while unsafe { libc::kill(-pid, 0) } == 0 && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(20));
        }
        assert!(
            unsafe { libc::kill(-pid, 0) } != 0,
            "the straggler was never signalled; note: {note:?}"
        );
        assert!(!note.unwrap_or_default().contains("reaped elsewhere"));
    }

    /// chela#59 R8: a cancelled `wait` ends the leader through the owner, which records
    /// `Reaped`; the panic guard on that owner is then inert, and the group is unregistered.
    #[cfg(unix)]
    #[test]
    fn r8_wait_cancel_marks_reaped_via_owner() {
        use chela_policy::process_registry::{is_tracked_for_tests, recorded_signals_for_tests};
        let f = Fixture::new("r8", "true");
        let ctx = f.ctx();
        let mut cmd = std::process::Command::new("sleep");
        cmd.arg("30")
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null());
        std::os::unix::process::CommandExt::process_group(&mut cmd, 0);
        let owner = ReapOwner::new(cmd.spawn().expect("spawn"));
        let pgid = owner.pid() as i32;
        let group = TrackedGroup::with_owner(owner.pid(), ReapOwner::sweep_handle(&owner)).unwrap();
        let mut guard = ReapGuard::new(&owner);
        let token = CancellationToken::new();
        token.cancel();
        let outcome = ctx.wait(
            "c",
            &owner,
            None,
            group,
            "agent",
            SystemTime::now(),
            Some(&token),
            None,
        );
        assert!(
            matches!(outcome, Wait::Cancelled(None)),
            "{:?}",
            outcome_name(&outcome)
        );
        assert!(matches!(owner.state(), reap::LeaderState::Reaped(_)));
        assert!(!is_tracked_for_tests(pgid), "the group is unregistered");
        let signals = recorded_signals_for_tests(pgid).len();
        let unwound = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let _armed = ReapGuard::new(&owner);
            panic!("fixture panic after the cancelled wait");
        }));
        assert!(unwound.is_err());
        assert_eq!(
            recorded_signals_for_tests(pgid).len(),
            signals,
            "guard acted"
        );
        guard.disarm();
    }

    #[cfg(unix)]
    fn outcome_name(wait: &Wait) -> &'static str {
        match wait {
            Wait::Exited(_) => "Exited",
            Wait::Stalled(_) => "Stalled",
            Wait::CapReached(..) => "CapReached",
            Wait::Cancelled(_) => "Cancelled",
            Wait::Halted(_) => "Halted",
            Wait::Failed(_) => "Failed",
        }
    }

    /// chela#307 (Low): `waitid` is defined on Linux and macOS only, so the probe and the owner's
    /// `peek` are gated to those two; another unix target gets a stub that says "running".
    /// EVERY definition of each is checked: the real one and the stub.
    #[test]
    fn f307_waitid_probe_gated_to_linux_and_macos() {
        let real = "#[cfg(any(target_os = \"linux\", target_os = \"macos\"))]";
        let stub = "#[cfg(all(unix, not(any(target_os = \"linux\", target_os = \"macos\"))))]";
        for (name, src, defs) in [(
            "subagent_reap.rs",
            include_str!("subagent_reap.rs"),
            ["fn peek(pid: u32)", "fn peek(_pid: u32)"],
        )] {
            for (def, gate) in defs.into_iter().zip([real, stub]) {
                // A definition starts its line; the strings of this test are indented.
                let starts = |prefix: &str| format!("\n{prefix}{def}");
                let prod = [starts(""), starts("pub(super) ")];
                let found: Vec<usize> = prod.iter().filter_map(|p| src.find(p.as_str())).collect();
                assert_eq!(found.len(), 1, "{name}: {def} must be defined once");
                let at = found[0] + 1;
                let before = &src[..at];
                let line_start = before.rfind('\n').map_or(0, |i| i + 1);
                let attr = before[..line_start]
                    .trim_end()
                    .rsplit('\n')
                    .next()
                    .unwrap_or("");
                assert_eq!(attr.trim(), gate, "{name}: {def} has the wrong gate");
            }
        }
    }

    #[cfg(unix)]
    #[test]
    fn f296_terminate_after_echild_sends_no_sigkill() {
        // The straggler ignores TERM, so only a SIGKILL could end it.
        terminate_after_echild(true);
    }

    #[cfg(unix)]
    #[test]
    fn f296_terminate_after_echild_sends_no_sigterm() {
        terminate_after_echild(false);
    }

    /// chela#1173 (C3): a later fatal with a non-string message keeps the earlier string.
    #[test]
    fn c3_non_string_fatal_message_keeps_the_earlier_string() {
        let dir = scratch("c3");
        let path = dir.join("events.jsonl");
        std::fs::write(
            &path,
            "{\"type\":\"error\",\"fatal\":true,\"message\":\"first\"}\n\
             {\"type\":\"error\",\"fatal\":true,\"message\":42}\n",
        )
        .expect("write");
        assert_eq!(
            fatal_error_message(&path).expect("read").as_deref(),
            Some("first")
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// chela#1173 (C4): a missing file or a directory is named, not a silent miss.
    #[test]
    fn c4_unreadable_events_log_is_named() {
        let dir = scratch("c4");
        let missing = fatal_error_message(&dir.join("missing.jsonl")).expect_err("missing");
        assert!(missing.contains("events log unreadable"), "{missing}");
        let as_dir = fatal_error_message(&dir).expect_err("directory");
        assert!(as_dir.contains("events log unreadable"), "{as_dir}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// chela#1173 (C5): the four exit-detail arms.
    #[test]
    fn c5_exit_detail_composes_tail_and_fatal() {
        let note = "[events log unreadable: boom]".to_string();
        assert_eq!(exit_detail("", Err(note.clone())), note);
        assert_eq!(
            exit_detail("tail", Err(note.clone())),
            format!("tail {note}")
        );
        assert_eq!(exit_detail("", Ok(Some("msg".to_string()))), "msg");
        assert_eq!(exit_detail("tail", Ok(None)), "tail");
    }

    fn hooks_child(tag: &str, script: &str) -> RunOut {
        let f = Fixture::new(tag, script);
        f.ctx().run_parsed_with(
            true,
            "hooks",
            serde_json::from_str(CALL).unwrap(),
            false,
            &mut None,
            None,
            None,
            None,
            None,
        )
    }

    fn hooks_fatal(code: &str, message: &str) -> String {
        let event =
            serde_json::json!({"type": "error", "fatal": true, "code": code, "message": message});
        format!("echo '{event}' >> \"$L\"")
    }

    use chela_kernel::capability::{HOOKS_CHANGED, HOOKS_FINGERPRINT_MISSING, HOOKS_UNSUPPORTED};

    #[test]
    fn t712_hooks_refusals_return_the_plain_message() {
        let cases = [
            ("hooks_changed", format!("echo '❌ startup failed (exit code 10): [config] {HOOKS_CHANGED}' >&2"), HOOKS_CHANGED),
            ("hooks_fingerprint_missing", logging(&hooks_fatal("config", HOOKS_FINGERPRINT_MISSING)), HOOKS_FINGERPRINT_MISSING),
            ("hooks_unsupported", "echo 'chela: unrecognised argument: --hooks-fingerprint' >&2\nprintf '%4096s\\n' 'usage help' >&2".to_owned(), HOOKS_UNSUPPORTED),
        ];
        for (reason, script, message) in cases {
            let out = hooks_child(reason, &format!("{script}\nexit 10"));
            assert_eq!(out.tool.unwrap_err().to_string(), message);
            let InprocOutcome::Ran(result) = out.inproc else {
                panic!("expected child result")
            };
            assert_eq!(result.exit_reason, reason);
            assert_eq!(result.summary, message);
        }
    }

    #[cfg(unix)]
    #[test]
    fn cut_child_diagnostics_are_not_used_as_end_reasons() {
        let long = format!("{}{}", "invented-secret-prefix-", "x".repeat(600));
        let event = |code| json!({"type":"error", "fatal":true, "code": code, "message":long});
        let stderr =
            format!("printf '%s' '{long}' >&2\nhead -c {STDERR_TAIL} /dev/zero | tr '\\000' x >&2");
        for (name, script) in [
            (
                "fatal",
                logging(&format!(
                    "echo '{}' > \"$L\"\nexit 3",
                    event("provider_auth")
                )),
            ),
            (
                "credit",
                logging(&format!(
                    "echo '{}' > \"$L\"\nexit 3",
                    event("child_credit_status_unknown")
                )),
            ),
            (
                "stderr",
                logging(&format!(
                    "echo '{{\"type\":\"other\"}}' > \"$L\"\n{stderr}\nexit 3"
                )),
            ),
            ("empty", format!("{stderr}\n{}", writes(""))),
        ] {
            let f = Fixture::new(&format!("cut-reason-{name}"), &script);
            let mut ctx = f.ctx();
            let notes = Arc::new(Mutex::new(Vec::new()));
            let capture = notes.clone();
            ctx.on_note = Some(Arc::new(move |note| {
                capture.lock().unwrap().push(note);
                Ok(())
            }));
            ctx.run_blocking("c", CALL).expect_err("child failed");
            let notes = notes.lock().unwrap();
            let reason = notes.iter().find_map(|note| match note {
                SubagentNote::End {
                    reason: Some(SubagentEndReason::Message(text)),
                    ..
                } => Some(text.as_str()),
                _ => None,
            });
            assert_eq!(
                reason,
                Some("The error message was too long to show."),
                "{name}"
            );
        }
    }

    #[test]
    fn a_batch_hooks_refusal_explains_how_to_retry_the_task() {
        let event = hooks_fatal("config", HOOKS_CHANGED);
        let f = Fixture::new("hooks-batch", &logging(&format!("{event}\nexit 10")));
        let mut ctx = f.ctx();
        let notes = Arc::new(std::sync::Mutex::new(Vec::new()));
        let capture = notes.clone();
        ctx.on_note = Some(Arc::new(move |note| {
            capture.lock().unwrap().push(note);
            Ok(())
        }));
        let grant = ctx.ceiling.admit(&Request::default()).unwrap();
        let out = ctx.run_granted(
            "hooks-batch",
            serde_json::from_str(CALL).unwrap(),
            grant,
            CancellationToken::new(),
            None,
            None,
        );
        let InprocOutcome::Ran(result) = out else {
            panic!("expected child result: {out:?}")
        };
        assert_eq!(result.exit_reason, "hooks_changed");
        assert!(
            result.summary.contains("chela tasks retry <id>")
                && result.summary.contains("chela tasks list"),
            "{}",
            result.summary
        );
        assert!(!result.summary.contains("session") && !result.summary.contains("restart chela"));
        assert!(notes.lock().unwrap().iter().any(|note| matches!(note,
            SubagentNote::End { status: "error", reason: Some(SubagentEndReason::Message(reason)), .. } if reason == &result.summary
        )));
    }

    #[test]
    fn t712_hooks_refusal_reaches_background_notice_once() {
        let event = hooks_fatal("config", HOOKS_CHANGED);
        let f = Fixture::new("hooks-bg", &logging(&format!("{event}\nexit 10")));
        let ctx = Arc::new(f.ctx());
        ctx.dispatch("hooks-bg", &call_for("bg", BG).2)
            .expect("started");
        let notice = &notices(&ctx, 1)[0];
        assert_eq!(notice.matches(HOOKS_CHANGED).count(), 1, "{notice}");
    }

    #[test]
    fn t712_hooks_mentions_are_not_refusals() {
        let mention = format!("echo 'saw {HOOKS_CHANGED}, {HOOKS_FINGERPRINT_MISSING}, and unrecognised argument: --hooks-fingerprint in output' >&2");
        let exact =
            format!("echo '❌ startup failed (exit code 10): [config] {HOOKS_CHANGED}' >&2");
        let unrelated = hooks_fatal("internal", &format!("saw {HOOKS_CHANGED} in output"));
        for (tag, exit, body, reason) in [
            ("hooks-exit-1", 1, format!("{mention}\n{exact}"), "exited 1"),
            (
                "hooks-with-result",
                10,
                format!("{mention}\n{exact}\n{}", writes("ordinary failure")),
                "exited 10",
            ),
            (
                "hooks-with-bad-result",
                10,
                format!(
                    "{exact}\n{}\necho invalid > \"$R\"",
                    writes("ordinary failure")
                ),
                "exited 10",
            ),
            ("hooks-mention-only", 10, mention, "exited 10"),
        ] {
            let script = logging(&format!("{unrelated}\n{body}\nexit {exit}"));
            let out = hooks_child(tag, &script);
            let InprocOutcome::Ran(result) = out.inproc else {
                panic!("expected child result")
            };
            assert_eq!(result.exit_reason, reason, "{tag}");
            assert!(
                out.tool
                    .unwrap_err()
                    .to_string()
                    .starts_with(&format!("child {reason}: ")),
                "{tag}"
            );
        }
    }

    #[test]
    fn t712_hooks_refusal_does_not_hide_credit_stop() {
        let credit = hooks_fatal("credits_exhausted", "out of credits");
        let script = logging(&format!(
            "{credit}\necho 'saw {HOOKS_CHANGED} in output' >&2\n\
             echo '❌ startup failed (exit code 10): [config] {HOOKS_CHANGED}' >&2\nexit 10"
        ));
        let error = hooks_child("hooks-credit", &script).tool.unwrap_err();
        assert_eq!(
            error.credit_stop().map(|stop| stop.kind()),
            Some("credits_exhausted")
        );
    }

    /// A fake child that writes its events log the way the real one does: from the
    /// `CHELA_AGENT_ID` / `CHELA_SESSION_NAME` the runner passes (both the child id), so the
    /// `find_child_log` id binding sees the production name. `$$` is the pid the runner
    /// sees, because the script is not exec'd.
    pub(crate) fn logging(body: &str) -> String {
        format!(
            "mkdir -p \"{d}/logs\"; L=\"{d}/logs/events-$CHELA_AGENT_ID-$CHELA_SESSION_NAME-0-$$.jsonl\"\n{body}",
            d = "$(dirname \"$0\")"
        )
    }

    fn alive(pid: &str) -> bool {
        // SAFETY: signal 0 only probes for existence.
        unsafe { libc::kill(pid.trim().parse().expect("pid"), 0) == 0 }
    }

    /// Test (d): the child's pid was written by the script; it must be reaped, never orphaned.
    pub(crate) fn assert_reaped(f: &Fixture) {
        let pid = std::fs::read_to_string(f.dir.join("pid")).expect("pid file");
        assert!(!alive(&pid), "orphan child {pid} survived");
    }

    #[test]
    fn a_child_that_keeps_making_progress_is_not_killed_by_a_default_limit() {
        // (a) 3s of tool events against a 2s stall limit and NO total cap: never killed.
        let f = Fixture::new(
            "progress",
            &logging(&format!(
                "echo $$ > \"$(dirname \"$0\")/pid\"\ni=0; while [ $i -lt 12 ]; do echo '{{\"agent\":\"'\"$CHELA_AGENT_ID\"'\",\"type\":\"tool_call\"}}' >> \"$L\"; echo '{{\"agent\":\"'\"$CHELA_AGENT_ID\"'\",\"type\":\"heartbeat\"}}' >> \"$L\"; sleep 0.25; i=$((i+1)); done\n{}",
                writes("done")
            )),
        );
        let mut ctx = f.ctx();
        ctx.stall = Duration::from_secs(2);
        let out = ctx
            .run_blocking("c", CALL)
            .expect("progress is not a stall");
        assert!(out.contains("done"), "{out}");
        assert_reaped(&f);
    }

    #[test]
    fn a_heartbeat_only_child_is_killed_at_the_stall_limit_and_reaped() {
        // (b) + (d)
        let f = Fixture::new(
            "stall",
            &logging(&format!("echo $$ > \"$(dirname \"$0\")/pid\"\ni=0; while [ \"$i\" -lt 15 ]; do printf '{{\"agent\":\"%s\",\"type\":\"heartbeat\"}}\\n' \"$CHELA_AGENT_ID\" >> \"$L\"; sleep 0.2; i=$((i+1)); done\n{}", writes("done"))),
        );
        let mut ctx = f.ctx();
        ctx.stall = Duration::from_secs(1);
        let started = Instant::now();
        let error = ctx.run_blocking("c", CALL).expect_err("stall").to_string();
        assert_eq!(error, "stalled: no progress for 1s");
        assert!(started.elapsed() < Duration::from_secs(10));
        assert_reaped(&f);
    }

    #[test]
    fn explicit_timeout_uses_the_floor_and_warns_once_only_when_raised() {
        let floor = Duration::from_secs(AGENT_MIN_TIMEOUT_SECS);
        for (requested, expected) in [
            (None, None),
            (Some(1), Some(1800)),
            (Some(120), Some(1800)),
            (Some(1799), Some(1800)),
            (Some(1800), Some(1800)),
            (Some(3600), Some(3600)),
        ] {
            let mut warning = None;
            let effective = effective_caller_cap(requested, floor, |requested, floor| {
                assert!(warning.replace((requested, floor)).is_none());
            });
            assert_eq!(effective, expected.map(Duration::from_secs));
            assert_eq!(
                warning,
                requested
                    .filter(|secs| *secs < 1800)
                    .map(|secs| (secs, 1800))
            );
        }
    }

    #[test]
    fn operator_configures_a_positive_timeout_floor() {
        for (raw, secs) in [
            (None, 1800),
            (Some("900"), 900),
            (Some("3600"), 3600),
            (Some("0"), 1800),
            (Some("invalid"), 1800),
        ] {
            assert_eq!(
                caller_timeout_floor(raw.map(std::ffi::OsStr::new)),
                Duration::from_secs(secs)
            );
        }
    }

    #[test]
    fn timeout_secs_fires_with_the_caller_cap_message_and_reaps() {
        // (c) + (d): the child keeps making progress, so only the caller's cap can fire.
        let f = Fixture::new(
            "cap",
            &logging("echo $$ > \"$(dirname \"$0\")/pid\"\nwhile :; do echo '{\"type\":\"tool_result\"}' >> \"$L\"; sleep 0.2; done"),
        );
        let mut ctx = f.ctx();
        ctx.stall = Duration::from_secs(30);
        ctx.caller_timeout_floor = Duration::from_secs(2);
        let input = r#"{"subagent_type":"rev","description":"d","prompt":"p","timeout_secs":1}"#;
        let error = ctx.run_blocking("c", input).expect_err("cap").to_string();
        assert_eq!(error, "timed out after 2s (caller cap)");
        assert_reaped(&f);
    }

    #[test]
    fn a_background_agent_follows_the_same_stall_rule() {
        // (4) background shares run_parsed; the notice carries the stall text.
        let f = Fixture::new(
            "bgstall",
            &logging("echo $$ > \"$(dirname \"$0\")/pid\"\n: > \"$L\"\nsleep 30"),
        );
        let mut ctx = f.ctx();
        ctx.stall = Duration::from_secs(1);
        let ctx = Arc::new(ctx);
        let input = r#"{"subagent_type":"rev","description":"d","prompt":"p","run_in_background":true,"timeout_secs":1}"#;
        ctx.dispatch("bg", input).expect("started");
        assert!(ctx.background.wait(Duration::from_secs(10)));
        let notice = ctx.background.take().join("\n");
        assert!(notice.contains("stalled: no progress for 1s"), "{notice}");
        assert_reaped(&f);
    }

    #[test]
    fn timeout_secs_zero_is_refused() {
        let f = Fixture::new("zero", &writes("x"));
        let input = r#"{"subagent_type":"rev","description":"d","prompt":"p","timeout_secs":0}"#;
        assert!(f.ctx().run_blocking("c", input).is_err());
        assert!(!f.dir.join("argv").exists());
    }

    #[test]
    fn empty_result_is_tool_error() {
        let f = Fixture::new("empty", &writes(""));
        let error = f
            .ctx()
            .run_blocking("c", CALL)
            .expect_err("empty")
            .to_string();
        assert!(error.contains("empty result"), "{error}");
        let g = Fixture::new("missing", "exit 0");
        let error = g
            .ctx()
            .run_blocking("c", CALL)
            .expect_err("missing")
            .to_string();
        // chela#912: a child that exits 0 without writing result.json is a read
        // failure, not a summary the parent chose to show — name the missing file.
        assert!(error.contains("cannot read result.json"), "{error}");
        let h = Fixture::new(
            "garbage",
            "while [ $# -gt 0 ]; do [ \"$1\" = --result ] && R=\"$2\"; shift; done\n\
             echo 'not json' > \"$R\"",
        );
        let error = h
            .ctx()
            .run_blocking("c", CALL)
            .expect_err("garbage")
            .to_string();
        // chela#897 R3 (code-reviewer): the parse-error arm is as loud as the read arm.
        assert!(error.contains("result.json unparseable at"), "{error}");
    }

    /// chela#1280 M1 (Invariant 7b): the unparseable message is pinned in full and never
    /// carries child content, which serde's own text would echo for a wrong-typed value.
    #[test]
    fn blocking_unparseable_result_message_is_exact_and_has_no_child_content() {
        let f = Fixture::new(
            "unparseable-exact",
            "while [ $# -gt 0 ]; do [ \"$1\" = --result ] && R=\"$2\"; shift; done\n\
             echo '\"CHILD-SECRET-9f3\"' > \"$R\"",
        );
        let error = f
            .ctx()
            .run_blocking("c", CALL)
            .expect_err("unparseable")
            .to_string();
        let rest = error
            .split_once("result.json unparseable at ")
            .unwrap_or_else(|| panic!("{error}"))
            .1;
        assert!(
            rest.ends_with("result.json: Data at line 1 column 18"),
            "{error}"
        );
        assert!(!error.contains("CHILD-SECRET"), "{error}");
        assert!(!error.contains("invalid type"), "{error}");
    }

    #[test]
    fn general_purpose_runs_without_a_definition_file_and_never_gets_agent() {
        let f = Fixture::new("gp", &writes("done"));
        std::fs::remove_dir_all(f.dir.join("proj/.claude")).expect("no agents dir");
        let input = r#"{"subagent_type":"general-purpose","description":"d","prompt":"p"}"#;
        let out = f.ctx().run_blocking("c", input).expect("built-in runs");
        assert!(out.contains("done"), "{out}");
        let argv = f.argv();
        assert!(
            argv.contains("--tools bash,read_file --trusted-path"),
            "{argv}"
        );
    }

    #[test]
    fn unknown_type_and_background_and_extra_fields_are_refused() {
        let f = Fixture::new("refuse", &writes("x"));
        let unknown = r#"{"subagent_type":"nope","description":"d","prompt":"p"}"#;
        let error = f
            .ctx()
            .run_blocking("c", unknown)
            .expect_err("unknown")
            .to_string();
        assert!(error.contains("unknown subagent_type \"nope\""), "{error}");
        let background =
            r#"{"subagent_type":"rev","description":"d","prompt":"p","run_in_background":true}"#;
        assert!(f.ctx().run_blocking("c", background).is_err());
        let isolation =
            r#"{"subagent_type":"rev","description":"d","prompt":"p","isolation":"worktree"}"#;
        assert!(f.ctx().run_blocking("c", isolation).is_err());
        assert!(
            !f.dir.join("argv").exists(),
            "no child may start for a refused call"
        );
    }

    #[test]
    fn cancel_kills_the_child() {
        let f = Fixture::new("cancel", "sleep 30");
        let mut ctx = f.ctx();
        let token = CancellationToken::new();
        ctx.cancel = Some(token.clone());
        std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(500));
            token.cancel();
        });
        let error = ctx.run_blocking("c", CALL).expect_err("cancel");
        assert_eq!(error.to_string(), "interrupted");
        assert!(error.credit_stop().is_none());
    }

    #[test]
    fn halt_kill_names_hard_stop_foreground() {
        // chela#1048 K14: a halt kill names the hard STOP; the child-log status stays interrupted.
        let f = Fixture::new("halt-fg", "sleep 30");
        let ctx = f.ctx();
        let background = Arc::clone(&ctx.background);
        std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(500));
            background.set_halted(true);
        });
        let error = ctx.run_blocking("c", CALL).expect_err("halt").to_string();
        assert!(error.starts_with("proactive_hard_stop:"), "{error}");
    }

    #[test]
    fn halt_wins_over_a_simultaneous_cancel() {
        let f = Fixture::new("halt-and-cancel", "sleep 30");
        let mut ctx = f.ctx();
        let token = CancellationToken::new();
        ctx.cancel = Some(token.clone());
        let background = Arc::clone(&ctx.background);
        std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(500));
            background.set_halted(true);
            token.cancel();
        });
        let error = ctx.run_blocking("c", CALL).expect_err("halt").to_string();
        assert!(error.starts_with("proactive_hard_stop:"), "{error}");
    }

    #[test]
    fn foreground_agent_refused_while_halted() {
        // chela#1048 K16: refused before any process is spawned.
        let f = Fixture::new("halt-fg-refuse", &writes("x"));
        let ctx = f.ctx();
        ctx.background.set_halted(true);
        let error = ctx
            .run_blocking("c", CALL)
            .expect_err("refused")
            .to_string();
        assert!(error.starts_with("proactive_hard_stop:"), "{error}");
        assert!(!f.dir.join("argv").exists(), "no child may start");
    }

    fn ctx_arc(f: &Fixture) -> Arc<SubagentContext> {
        Arc::new(f.ctx())
    }

    fn call_for(id: &str, extra: &str) -> (String, String, String) {
        (
            id.to_string(),
            "agent".to_string(),
            format!(r#"{{"subagent_type":"rev","description":"d","prompt":"look"{extra}}}"#),
        )
    }

    #[test]
    fn parallel_batch_runs_concurrently_in_order() {
        // Each child sleeps 2 s then reports its own pid-free marker: three in a row
        // would take 6 s; together they take about 2.
        let script = format!("sleep 2\n{}", writes("done"));
        let f = Fixture::new("parallel", &script);
        let ctx = ctx_arc(&f);
        let calls = vec![call_for("c1", ""), call_for("c2", ""), call_for("c3", "")];
        let started = Instant::now();
        let results = ctx.dispatch_all(&calls);
        let took = started.elapsed();
        assert_eq!(results.len(), 3);
        assert!(
            results
                .iter()
                .all(|r| r.as_ref().is_ok_and(|t| t.ends_with("done"))),
            "{results:?}"
        );
        assert!(
            took < Duration::from_secs(5),
            "ran one after another: {took:?}"
        );
        assert!(took >= Duration::from_secs(2), "{took:?}");
    }

    #[test]
    fn batch_results_follow_call_order_not_finish_order() {
        // The first call is slow, the second fast; the slow one must still be first.
        let script = "while [ $# -gt 0 ]; do [ \"$1\" = --result ] && R=\"$2\"; [ \"$1\" = --prompt-file ] && P=\"$2\"; shift; done\n\
                      if grep -q slow \"$P\"; then sleep 2; fi\n\
                      echo \"{\\\"status\\\":\\\"completed\\\",\\\"summary\\\":\\\"$(cat $P)\\\"}\" > \"$R\"";
        let f = Fixture::new("order", script);
        let ctx = ctx_arc(&f);
        let slow = (
            "s".to_string(),
            "agent".to_string(),
            r#"{"subagent_type":"rev","description":"d","prompt":"slow"}"#.to_string(),
        );
        let fast = (
            "f".to_string(),
            "agent".to_string(),
            r#"{"subagent_type":"rev","description":"d","prompt":"fast"}"#.to_string(),
        );
        let results = ctx.dispatch_all(&[slow, fast]);
        let texts: Vec<String> = results.into_iter().map(|r| r.expect("ok")).collect();
        assert!(texts[0].ends_with("slow"), "{texts:?}");
        assert!(texts[1].ends_with("fast"), "{texts:?}");
    }

    #[test]
    fn one_failing_call_in_a_batch_does_not_hide_the_others() {
        let f = Fixture::new("mixed", &writes("fine"));
        let ctx = ctx_arc(&f);
        let bad = (
            "bad".to_string(),
            "agent".to_string(),
            r#"{"subagent_type":"nope","description":"d","prompt":"p"}"#.to_string(),
        );
        let results = ctx.dispatch_all(&[call_for("ok", ""), bad]);
        assert!(results[0].is_ok());
        assert!(results[1]
            .as_ref()
            .is_err_and(|e| e.to_string().contains("unknown subagent_type")));
    }

    #[test]
    fn background_returns_id_at_once_and_the_completion_is_reported_once() {
        let script = format!("sleep 2\n{}", writes("later"));
        let f = Fixture::new("background", &script);
        let ctx = ctx_arc(&f);
        let started = Instant::now();
        let out = ctx
            .dispatch("bg1", &call_for("bg1", r#","run_in_background":true"#).2)
            .expect("started");
        assert!(
            started.elapsed() < Duration::from_secs(1),
            "did not return at once"
        );
        let value: serde_json::Value = serde_json::from_str(&out).expect("json");
        assert_eq!(value["agent_id"], "bg1");
        assert_eq!(value["status"], "running");
        assert!(ctx.background.outstanding());
        assert!(ctx.background.take().is_empty(), "nothing finished yet");
        assert!(
            ctx.background.wait(Duration::from_secs(20)),
            "the completion arrives"
        );
        let notices = ctx.background.take();
        assert_eq!(notices.len(), 1);
        assert!(
            notices[0].starts_with("Background agent bg1 (rev) finished: ok")
                && notices[0].ends_with("later"),
            "{notices:?}"
        );
        assert!(ctx.background.take().is_empty(), "reported once");
        assert!(!ctx.background.outstanding());
    }

    #[test]
    fn background_failure_is_reported_as_an_error_not_dropped() {
        let f = Fixture::new("bgfail", &failed_result(""));
        let ctx = ctx_arc(&f);
        ctx.dispatch("bg2", &call_for("bg2", r#","run_in_background":true"#).2)
            .expect("started");
        assert!(ctx.background.wait(Duration::from_secs(20)));
        let notices = ctx.background.take();
        assert!(
            notices[0].starts_with("Background agent bg2 (rev) finished: error"),
            "{notices:?}"
        );
        assert!(notices[0].contains("exited 3"), "{notices:?}");
    }

    #[test]
    fn malformed_background_result_is_reported_as_an_error() {
        let f = Fixture::new(
            "bg-malformed",
            &logging(
                r#"while [ $# -gt 0 ]; do [ "$1" = --result ] && R="$2"; shift; done
            printf '%s' "$R" > "$(dirname "$0")/result-path"
            echo '{not json' > "$R"
            echo '{"type":"error","fatal":true,"code":"provider_auth","message":"fixture error"}' > "$L"
            exit 3"#,
            ),
        );
        let ctx = ctx_arc(&f);
        ctx.dispatch("bad", &call_for("bad", r#","run_in_background":true"#).2)
            .expect("started");
        assert!(ctx.background.wait(Duration::from_secs(20)));
        let notices = ctx.background.take();
        assert!(
            notices[0].starts_with("Background agent bad (rev) finished: error"),
            "{notices:?}"
        );
        assert!(notices[0].contains("exited 3"), "{notices:?}");
        assert_result_logged(&f, "Syntax at line");
    }

    fn test_logs() -> Vec<String> {
        TEST_LOG
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    /// S9 (chela#1360): `TEST_LOG` is process-global, so the two tool-path tests that
    /// assert its contents must not run against each other.
    static S9_LOCK: Mutex<()> = Mutex::new(());

    fn huge_bash_command() -> String {
        json!({ "command": format!("printf '%s' '{}'", "z".repeat(400)) }).to_string()
    }

    /// S9 (chela#1360): with a display installed a truncated tool_result is a queued
    /// `Note` (printed above the rows), never a raw stderr line that leaves a ghost row.
    #[test]
    fn tool_path_note_goes_through_the_queue() {
        use chela_kernel::ToolExecutor as _;
        let _guard = S9_LOCK.lock().unwrap_or_else(PoisonError::into_inner);
        let f = Fixture::new("s9on", "exit 0");
        let ctx = f.ctx();
        let seen = recording(&ctx.background);
        let mut ex = crate::ChelaToolExecutor::new()
            .with_subagents(ctx)
            .with_budgets(chela_context::ToolOutputBudgets::default().with_budget("bash", 16));
        let _ = ex.execute("bash", &huge_bash_command());
        let rec = seen.lock().unwrap();
        let notes: Vec<&str> = rec.notes.iter().map(|n| n.1.as_str()).collect();
        assert!(
            notes.iter().any(|n| n.contains("[tool_result] truncated")),
            "the truncated tool_result is a queued Note: {notes:?}"
        );
        drop(rec);
        assert!(
            !test_logs()
                .iter()
                .any(|l| l.contains("[tool_result] truncated")),
            "with a display the note is queued, never raw stderr"
        );
    }

    /// S9 (chela#1360) pin: with no display installed the line falls back to `agents_log`,
    /// i.e. the same raw stderr bytes as main (captured here through `TEST_LOG`).
    #[test]
    fn tool_path_note_without_display_is_unchanged() {
        use chela_kernel::ToolExecutor as _;
        let _guard = S9_LOCK.lock().unwrap_or_else(PoisonError::into_inner);
        let f = Fixture::new("s9off", "exit 0");
        let mut ex = crate::ChelaToolExecutor::new()
            .with_subagents(f.ctx())
            .with_budgets(chela_context::ToolOutputBudgets::default().with_budget("bash", 16));
        let before = test_logs().len();
        let _ = ex.execute("bash", &huge_bash_command());
        let after = test_logs();
        assert!(
            after[before..]
                .iter()
                .any(|l| l.contains("[tool_result] truncated")),
            "with no display the line still goes through agents_log: {:?}",
            &after[before..]
        );
    }

    fn w3d_assert_tool_path_note(
        f: &Fixture,
        tool: &str,
        input: serde_json::Value,
        expected: &str,
    ) {
        use chela_kernel::ToolExecutor as _;
        let _guard = S9_LOCK.lock().unwrap_or_else(PoisonError::into_inner);
        let ctx = f.ctx();
        let seen = recording(&ctx.background);
        let confinement = crate::file_ops::ConfinementContext {
            root: f.dir.canonicalize().unwrap(),
            trusted_paths: Vec::new(),
            paid_budget_dir: None,
            mailbox_root: None,
            mailbox_off: None,
        };
        let before = test_logs().len();
        let mut ex = crate::ChelaToolExecutor::new()
            .with_subagents(ctx)
            .with_confinement(confinement.clone());
        let _ = ex.execute(tool, &input.to_string());
        let queued = seen.lock().unwrap().notes.iter().any(|n| n.1 == expected);
        let leaked = test_logs()[before..].iter().any(|line| line == expected);
        let before = test_logs().len();
        let mut ex = crate::ChelaToolExecutor::new()
            .with_subagents(f.ctx())
            .with_confinement(confinement);
        let _ = ex.execute(tool, &input.to_string());
        let raw = test_logs()[before..].iter().any(|line| line == expected);
        assert!(queued, "the display must receive {expected:?}");
        assert!(!leaked, "with a display, the line must not be logged raw");
        assert!(
            raw,
            "without a display, expected unchanged log line {expected:?}"
        );
    }

    #[test]
    fn w3d_read_files_missing_entry_uses_tool_path_note() {
        let f = Fixture::new("w3d-read-note", "exit 0");
        let path = f.dir.canonicalize().unwrap().join("w3d-missing");
        let ctx = crate::file_ops::ConfinementContext {
            root: path.parent().unwrap().to_path_buf(),
            trusted_paths: Vec::new(),
            paid_budget_dir: None,
            mailbox_root: None,
            mailbox_off: None,
        };
        let path = path.to_str().unwrap();
        let error =
            crate::file_ops::read_file_fingerprinted_with_ctx(path, None, None, &ctx).unwrap_err();
        w3d_assert_tool_path_note(
            &f,
            "read_files",
            json!({"files":[{"path":path}]}),
            &format!("[read_files] {path}: {error}"),
        );
    }

    #[test]
    fn w3d_glob_visit_budget_uses_tool_path_note() {
        let f = Fixture::new("w3d-glob-note", "exit 0");
        let root = f.dir.canonicalize().unwrap();
        for level in 0..17 {
            let dir = root.join(format!("d{level}"));
            std::fs::create_dir(&dir).unwrap();
            if level < 16 {
                for name in ["a", "b"] {
                    std::os::unix::fs::symlink(format!("../d{}", level + 1), dir.join(name))
                        .unwrap();
                }
            }
        }
        w3d_assert_tool_path_note(
            &f,
            "glob_search",
            json!({"path":root.join("d0"), "pattern":"**/w3d-nomatch"}),
            "[glob_search] walk stopped at the visit budget; results are partial",
        );
    }

    #[test]
    fn w3d_bash_sandbox_directory_failure_uses_tool_path_note() {
        let f = Fixture::new("w3d-bash-note", "exit 0");
        let root = f.dir.canonicalize().unwrap();
        let blocked = root.join(".sandbox-home");
        std::fs::write(&blocked, b"file in place of a directory").unwrap();
        let error = std::fs::create_dir_all(&blocked).unwrap_err();
        let expected = format!("chela: could not create {}: {error} — HOME/TMPDIR for the tool child may point at a missing directory", blocked.display());
        let _guard = crate::test_env_lock();
        let previous = std::env::current_dir().unwrap();
        std::env::set_current_dir(&root).unwrap();
        let outcome = std::panic::catch_unwind(|| {
            w3d_assert_tool_path_note(&f, "bash", json!({"command":"true"}), &expected);
        });
        std::env::set_current_dir(previous).unwrap();
        if let Err(panic) = outcome {
            std::panic::resume_unwind(panic);
        }
    }

    /// chela#1438 M2 (I2): `monitor_start` shares the bash sandbox-dir diagnostic and must
    /// reach the display note sink too; with no display it is the unchanged raw log line.
    #[test]
    fn w3d_monitor_start_sandbox_directory_failure_uses_tool_path_note() {
        let f = Fixture::new("w3d-monitor-note", "exit 0");
        let root = f.dir.canonicalize().unwrap();
        let blocked = root.join(".sandbox-home");
        std::fs::write(&blocked, b"file in place of a directory").unwrap();
        let error = std::fs::create_dir_all(&blocked).unwrap_err();
        let expected = format!("chela: could not create {}: {error} — HOME/TMPDIR for the tool child may point at a missing directory", blocked.display());
        let _guard = crate::test_env_lock();
        let previous = std::env::current_dir().unwrap();
        std::env::set_current_dir(&root).unwrap();
        let outcome = std::panic::catch_unwind(|| {
            w3d_assert_tool_path_note(
                &f,
                "monitor_start",
                json!({"command":"true","description":"note routing","timeoutSecs":5}),
                &expected,
            );
        });
        std::env::set_current_dir(previous).unwrap();
        if let Err(panic) = outcome {
            std::panic::resume_unwind(panic);
        }
    }

    pub(crate) fn wait_for_file(path: &std::path::Path) {
        let deadline = Instant::now() + Duration::from_secs(5);
        while !path.exists() && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(10));
        }
    }

    fn read_pid(f: &Fixture, name: &str) -> String {
        std::fs::read_to_string(f.dir.join(name)).unwrap_or_default()
    }

    fn gone_within(pid: &str, secs: u64) -> bool {
        let deadline = Instant::now() + Duration::from_secs(secs);
        while alive(pid) && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(20));
        }
        !alive(pid)
    }

    fn kill_pid(pid: &str) {
        if let Ok(pid) = pid.trim().parse::<i32>() {
            // SAFETY: test cleanup of the fixture's own sleeper.
            unsafe { libc::kill(pid, libc::SIGKILL) };
        }
    }

    /// Installs the seam-panic hook for one test (the caller holds [`crate::SEAM_LOCK`]):
    /// panics at `seam_point` on the test thread or on the named `chela-worker-*` thread,
    /// after `ready` exists. Cleared on drop.
    pub(crate) struct SeamPanicHook;
    impl Drop for SeamPanicHook {
        fn drop(&mut self) {
            chela_policy::process_registry::set_seam_for_tests(None);
        }
    }
    pub(crate) fn seam_panic_on_worker_thread(
        seam_point: &'static str,
        ready: PathBuf,
        worker_name: Option<&'static str>,
    ) -> SeamPanicHook {
        let test_thread = std::thread::current().id();
        chela_policy::process_registry::set_seam_for_tests(Some(Box::new(move |point| {
            let worker_thread = worker_name
                .is_some_and(|name| std::thread::current().name().is_some_and(|n| n == name));
            if point == seam_point && (std::thread::current().id() == test_thread || worker_thread)
            {
                wait_for_file(&ready);
                panic!("fixture panic at {seam_point}");
            }
        })));
        SeamPanicHook
    }

    /// Runs one dispatch with a panic injected at `seam_point` (this test's thread or a
    /// `chela-worker-*` thread, after `ready` exists); returns the dispatch result.
    fn dispatch_with_seam_panic(
        f: &Fixture,
        seam_point: &'static str,
        ready: &'static str,
    ) -> Result<String, ToolError> {
        // The seam hook is process-global: two tests installing and clearing it would race.
        let _seam = crate::SEAM_LOCK
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let ctx = Arc::new(f.ctx());
        let _hook = seam_panic_on_worker_thread(seam_point, f.dir.join(ready), None);
        let outcome = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            ctx.dispatch("w3d-seam-panic", CALL)
        }));
        outcome.expect("foreground dispatch catches the panic")
    }

    /// chela#1440 (I3) + chela#1444 M6: a panic after the spawn leaves the leader reaped AND
    /// its same-group descendant dead; the dispatch reports the panic as an error.
    #[test]
    fn a_panic_after_the_spawn_kills_the_group_and_reaps_the_leader() {
        let f = Fixture::new(
            "panic-orphan",
            "sleep 30 &\necho $! > \"$(dirname \"$0\")/desc\"\necho $$ > \"$(dirname \"$0\")/pid\"\nexec sleep 30",
        );
        let result = dispatch_with_seam_panic(&f, "subagent-spawned", "pid");
        let (leader, desc) = (read_pid(&f, "pid"), read_pid(&f, "desc"));
        let leader_gone = gone_within(&leader, 2);
        let desc_gone = gone_within(&desc, 2);
        kill_pid(&leader);
        kill_pid(&desc);
        assert!(result.is_err(), "the panic surfaces as a tool error");
        assert!(
            leader_gone,
            "leader {} was left alive or unreaped",
            leader.trim()
        );
        assert!(desc_gone, "same-group descendant {} survived", desc.trim());
    }

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    #[test]
    fn wait_kills_live_group_members_before_reaping_the_leader() {
        use chela_policy::process_registry::{
            group_state, recorded_signals_for_tests, set_seam_for_tests, GroupState,
        };

        let f = Fixture::new("wait-live-group", "exit 0");
        let _lock = crate::SEAM_LOCK
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let (owner, _guard, _input) = reap::tests::exited_leader_with_live_member();
        let pgid = owner.pid() as i32;
        let group = TrackedGroup::with_owner(owner.pid(), ReapOwner::sweep_handle(&owner)).unwrap();
        let observed = Arc::new(Mutex::new(None));
        let capture = Arc::clone(&observed);
        let thread = std::thread::current().id();
        set_seam_for_tests(Some(Box::new(move |point| {
            if point == "subagent-reaped" && std::thread::current().id() == thread {
                // Inspect before the post-reap orphan fallback can mask an early reap.
                *capture.lock().unwrap() = Some(group_state(pgid));
            }
        })));
        let _hook = SeamPanicHook;
        let outcome = f.ctx().wait(
            "live-group",
            &owner,
            Some(Duration::from_secs(5)),
            group,
            "fixture",
            SystemTime::now(),
            None,
            None,
        );
        assert!(matches!(outcome, Wait::Exited(status) if status.code() == Some(7)));
        assert_eq!(*observed.lock().unwrap(), Some(GroupState::Gone));
        assert_eq!(
            recorded_signals_for_tests(pgid),
            [libc::SIGSTOP, libc::SIGKILL]
        );
    }

    /// A panic after reaping must not signal a group whose number can be reused.
    #[test]
    fn a_panic_after_the_reap_sends_no_signal() {
        let f = Fixture::new("panic-after-reap", "echo $$ > \"${0%/*}/pid\"\nexit 0");
        let result = dispatch_with_seam_panic(&f, "subagent-reaped", "pid");
        let pid = read_pid(&f, "pid").trim().parse().unwrap();
        assert!(result.is_err(), "the panic surfaces as a tool error");
        assert!(
            chela_policy::process_registry::recorded_signals_for_tests(pid).is_empty(),
            "the guard signalled a reaped child's group"
        );
    }

    #[test]
    fn w3d_foreground_panic_closes_a_capped_budget_as_cost_unknown() {
        let f = Fixture::new("w3d-foreground-panic", &writes("x"));
        let mut ctx = f.ctx();
        ctx.on_note = Some(Arc::new(|_| panic!("fixture audit sink panicked")));
        let budget = Arc::new(ProactiveBudget::new(Limits {
            max_usd: Some(1.0),
            ..Limits::default()
        }));
        ctx.budget = Some(Arc::clone(&budget));
        let ctx = Arc::new(ctx);
        let outcome = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            ctx.dispatch("w3d-foreground-panic", CALL)
        }));
        assert_eq!(
            budget.cost_closed().as_deref(),
            Some("cost unknown (a subagent panicked) with a max_usd cap set"),
            "foreground panic escaped: {}",
            outcome.is_err()
        );
        let err = outcome.expect("foreground catches panics").unwrap_err();
        assert_eq!(
            err.credit_stop().unwrap().kind(),
            "child_credit_status_unknown"
        );
    }

    fn assert_result_logged(f: &Fixture, diagnostic: &str) {
        let path = std::fs::read_to_string(f.dir.join("result-path")).unwrap();
        let expected = format!("[agents] child result {path} unreadable: {diagnostic}");
        assert!(path.ends_with("/result.json"));
        let logs = test_logs();
        assert!(logs.iter().any(|line| line.starts_with(&expected)));
    }

    #[test]
    fn unreadable_result_logs_path_and_error_kind() {
        let f = Fixture::new(
            "unreadable-result",
            r#"
            while [ $# -gt 0 ]; do [ "$1" = --result ] && R="$2"; shift; done
            printf '%s' "$R" > "$(dirname "$0")/result-path"
            mkdir "$R""#,
        );
        let outcome = f.ctx().run_blocking("unreadable-result", CALL);
        let error = outcome.expect_err("unreadable result.json is a tool error");
        assert!(error.credit_stop().is_none());
        assert!(
            error.to_string().contains("cannot read result.json at"),
            "{error}"
        );
        assert_result_logged(&f, "IsADirectory");
    }

    #[test]
    fn background_logs_applied_and_dropped_credit_stops() {
        let bg = Background::default();
        let stop = || {
            ToolError::child_credit_status_unknown()
                .credit_stop()
                .unwrap()
        };
        bg.finish("log-first".into(), Err(stop()));
        bg.finish("log-second".into(), Err(stop()));
        assert!(bg.take_credit_stop().is_some());
        let logs = test_logs();
        for diagnostic in [
            "background agent log-first hit a credit stop",
            "credit stop from background agent log-first applied",
            "background agent log-second credit stop dropped: child_credit_status_unknown",
        ] {
            assert!(
                logs.iter().any(|line| line.contains(diagnostic)),
                "missing {diagnostic}"
            );
        }
    }

    #[test]
    fn dispatch_all_panic_is_a_credit_status_unknown_stop() {
        let f = Fixture::new("dispatch-panic", &writes("x"));
        let mut ctx = f.ctx();
        ctx.on_note = Some(Arc::new(|_| panic!("fixture audit sink panicked")));
        let results = Arc::new(ctx).dispatch_all(&[call_for("dispatch-panic", "")]);
        let stop = results[0].as_ref().unwrap_err().credit_stop().unwrap();
        assert_eq!(stop.kind(), "child_credit_status_unknown");
        let logs = test_logs();
        assert!(logs
            .iter()
            .any(|line| line == "[agents] subagent dispatch-panic worker panicked"));
    }

    /// chela#1281 M1: the join-panic arm's `cost_lost()` closes a capped budget as unknown.
    #[test]
    fn dispatch_all_panic_closes_a_capped_budget_as_cost_unknown() {
        let f = Fixture::new("dispatch-panic-cost", &writes("x"));
        let mut ctx = f.ctx();
        ctx.on_note = Some(Arc::new(|_| panic!("fixture audit sink panicked")));
        let budget = Arc::new(ProactiveBudget::new(Limits {
            max_usd: Some(1.0),
            ..Limits::default()
        }));
        ctx.budget = Some(Arc::clone(&budget));
        assert!(budget.cost_closed().is_none());
        let results = Arc::new(ctx).dispatch_all(&[call_for("dispatch-panic-cost", "")]);
        let stop = results[0].as_ref().unwrap_err().credit_stop().unwrap();
        assert_eq!(stop.kind(), "child_credit_status_unknown");
        assert_eq!(
            budget.cost_closed().as_deref(),
            Some("cost unknown (a subagent panicked) with a max_usd cap set")
        );
    }

    #[test]
    fn background_unknown_type_is_refused_before_anything_starts() {
        let f = Fixture::new("bgunknown", &writes("x"));
        let ctx = ctx_arc(&f);
        let error = ctx
            .dispatch(
                "bg3",
                r#"{"subagent_type":"nope","description":"d","prompt":"p","run_in_background":true}"#,
            )
            .expect_err("refused")
            .to_string();
        assert!(error.contains("unknown subagent_type"), "{error}");
        assert!(!ctx.background.outstanding());
        assert!(!f.dir.join("argv").exists());
    }

    #[test]
    fn a_background_thread_that_panics_is_reported_not_waited_on_forever() {
        let f = Fixture::new("bgpanic", &writes("x"));
        let mut ctx = f.ctx();
        // A panic anywhere in the run (here: the audit sink) must not leave `running` up.
        ctx.on_note = Some(Arc::new(|note| {
            assert!(!matches!(note, SubagentNote::Start { .. }), "sink exploded");
            Ok(())
        }));
        let ctx = Arc::new(ctx);
        ctx.dispatch("bg9", &call_for("bg9", r#","run_in_background":true"#).2)
            .expect("started");
        assert!(
            ctx.background.wait(Duration::from_secs(10)),
            "a panicked background agent was never reported; the turn would wait forever"
        );
        assert!(
            ctx.background.snapshot().is_empty(),
            "UX4: a panicked worker leaves no tray entry"
        );
        let mut parent = f.ctx();
        parent.background = ctx.background.clone();
        assert_parent_outcome(parent, "bgpanic", 0, Some("child_credit_status_unknown"));
    }

    /// chela#1059 item 9a: the background worker's `catch_unwind` arm is a budget close,
    /// not only a credit stop — a panic may have spent what nobody saw.
    #[test]
    fn a_background_panic_closes_a_capped_budget() {
        let f = Fixture::new("bgpanic-budget", &writes("x"));
        let mut ctx = f.ctx();
        ctx.on_note = Some(Arc::new(|note| {
            assert!(!matches!(note, SubagentNote::Start { .. }), "sink exploded");
            Ok(())
        }));
        let budget = Arc::new(ProactiveBudget::new(Limits {
            max_usd: Some(1.0),
            ..Limits::default()
        }));
        ctx.budget = Some(Arc::clone(&budget));
        let ctx = Arc::new(ctx);
        ctx.dispatch("bgpb", &call_for("bgpb", r#","run_in_background":true"#).2)
            .expect("started");
        assert!(
            ctx.background.wait(Duration::from_secs(10)),
            "a panicked background agent was never reported"
        );
        assert_eq!(
            budget.cost_closed().as_deref(),
            Some("cost unknown (a subagent panicked) with a max_usd cap set")
        );
    }

    /// chela#1011 UX4 T21: `snapshot()` lists each running background agent by its
    /// registry name and empties as they finish; `outstanding()` is unchanged.
    #[test]
    fn background_snapshot_lists_running_agents_until_they_finish() {
        let script = format!("sleep 2\n{}", writes("later"));
        let f = Fixture::new("bgsnap", &script);
        let ctx = ctx_arc(&f);
        assert!(ctx.background.snapshot().is_empty());
        for id in ["bgs1", "bgs2"] {
            ctx.dispatch(id, &call_for(id, r#","run_in_background":true"#).2)
                .expect("started");
        }
        // The entry is inserted by the worker once it runs, so wait for both.
        let snap = snapshot_len(&ctx.background, 2);
        assert_eq!(snap.len(), 2, "{snap:?}");
        assert!(snap
            .iter()
            .all(|e| e.kind == BgKind::Agent && e.label == "rev"));
        let mut ids: Vec<&str> = snap.iter().map(|e| e.id.as_str()).collect();
        ids.sort_unstable();
        assert_eq!(ids, ["bgs1", "bgs2"]);
        assert!(ctx.background.outstanding());
        let deadline = Instant::now() + Duration::from_secs(30);
        let mut notices = Vec::new();
        while notices.len() < 2 && Instant::now() < deadline {
            ctx.background.wait(Duration::from_secs(5));
            notices.extend(ctx.background.take());
        }
        assert_eq!(notices.len(), 2, "{notices:?}");
        assert!(ctx.background.snapshot().is_empty());
        assert!(!ctx.background.outstanding());
    }

    /// chela#1011 UX4 T22: a background agent whose child cannot start leaves no entry.
    #[test]
    fn background_spawn_failure_leaves_no_snapshot_entry() {
        let f = Fixture::new("bgnospawn", "exit 0");
        let mut ctx = f.ctx();
        ctx.chela_bin = f.dir.join("does-not-exist");
        let ctx = Arc::new(ctx);
        ctx.dispatch("bgx", &call_for("bgx", r#","run_in_background":true"#).2)
            .expect("started");
        assert!(ctx.background.wait(Duration::from_secs(20)));
        assert!(ctx.background.take()[0].contains("finished: error"));
        assert!(ctx.background.snapshot().is_empty());
        let bg = Background::default();
        bg.touch("unknown");
        assert!(
            bg.snapshot().is_empty(),
            "touch of an unknown id adds nothing"
        );
    }

    /// Wait (up to 20 s) until the snapshot holds `n` entries; returns the last one.
    fn snapshot_len(bg: &Background, n: usize) -> Vec<BgEntry> {
        let deadline = Instant::now() + Duration::from_secs(20);
        loop {
            let snap = bg.snapshot();
            if snap.len() == n || Instant::now() >= deadline {
                return snap;
            }
            std::thread::sleep(Duration::from_millis(20));
        }
    }

    /// BUX-1 §3.3: a queued agent is never shown as running; it appears once its worker
    /// starts, and the tray empties when both finish.
    #[test]
    fn background_snapshot_holds_the_active_agent_not_the_queued_one() {
        let f = Fixture::new("bgsnapq", "echo start >> \"$0.trace\"\nsleep 2");
        let ctx = capped(&f, 1, 1);
        assert_eq!(status(&ctx.dispatch("r", &call_for("r", BG).2)), "running");
        assert_eq!(status(&ctx.dispatch("w", &call_for("w", BG).2)), "queued");
        started(&f);
        let snap = snapshot_len(&ctx.background, 1);
        let ids: Vec<&str> = snap.iter().map(|e| e.id.as_str()).collect();
        assert_eq!(ids, ["r"], "the queued agent is not running yet");
        let done = notices(&ctx, 2);
        assert_eq!(done.len(), 2, "{done:?}");
        assert!(ctx.background.snapshot().is_empty());
    }

    /// chela#782: `bg_state.queued` counts accepted helpers not listed, read with the
    /// running entries under the same lock.
    #[test]
    fn background_snapshot_counts_queued_agents() {
        let f = Fixture::new("bgsnapqc", "echo start >> \"$0.trace\"\nsleep 2");
        let ctx = capped(&f, 1, 1);
        assert_eq!(status(&ctx.dispatch("r", &call_for("r", BG).2)), "running");
        assert_eq!(status(&ctx.dispatch("q", &call_for("q", BG).2)), "queued");
        started(&f);
        let (entries, queued) = ctx.background.snapshot_with_queued();
        assert_eq!(entries.len(), 1, "{entries:?}");
        assert_eq!(entries[0].id, "r");
        assert_eq!(queued, 1);
        let done = notices(&ctx, 2);
        assert_eq!(done.len(), 2, "{done:?}");
        let (entries, queued) = ctx.background.snapshot_with_queued();
        assert!(entries.is_empty());
        assert_eq!(queued, 0);
    }

    /// chela#782: an admitted helper is counted until it is listed, and a listed one
    /// is not counted; dropping it leaves neither.
    #[test]
    fn background_snapshot_counts_an_admitted_helper_until_it_is_listed() {
        let bg = Arc::new(Background::default());
        let mut slot = bg.admit().expect("reservation");
        let (entries, queued) = bg.snapshot_with_queued();
        assert!(entries.is_empty());
        assert_eq!(queued, 1, "a helper not yet listed is counted");
        bg.track("call_1", "rev");
        slot.entry = Some("call_1".into());
        let (entries, queued) = bg.snapshot_with_queued();
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].id, "call_1");
        assert_eq!(queued, 0, "a listed helper is not counted");
        drop(slot);
        let (entries, queued) = bg.snapshot_with_queued();
        assert!(entries.is_empty());
        assert_eq!(queued, 0, "a dropped helper leaves nothing");
        assert!(!bg.outstanding());
    }

    /// BUX-1 §3.3: a worker thread that cannot start never inserts an entry.
    #[test]
    fn background_failed_thread_start_leaves_no_snapshot_entry() {
        let f = Fixture::new("bgthreadfail", "exit 0");
        let ctx = ctx_arc(&f);
        let slot = ctx.background.admit().unwrap();
        let parsed = parse_input(&call_for("t", BG).2).unwrap();
        ctx.start_background_with("t", parsed, slot, |_| {
            Err(std::io::Error::from_raw_os_error(libc::EAGAIN))
        })
        .unwrap_err();
        assert!(ctx.background.snapshot().is_empty());
        assert!(!ctx.background.outstanding());
    }

    /// BUX-1 §3.3: fan-out members are tracked under their member ids.
    #[test]
    fn background_fanout_members_appear_as_call_index() {
        let f = Fixture::new("bgfansnap", &fan_script("sleep 2"));
        let ctx = ctx_arc(&f);
        fan(&ctx, "call", &fan_call(2));
        let snap = snapshot_len(&ctx.background, 2);
        let mut ids: Vec<&str> = snap.iter().map(|e| e.id.as_str()).collect();
        ids.sort_unstable();
        assert_eq!(ids, ["call#0", "call#1"], "{snap:?}");
        let done = notices(&ctx, 1);
        assert_eq!(done.len(), 1, "one round notice: {done:?}");
        assert!(ctx.background.snapshot().is_empty());
    }

    #[test]
    fn background_wait_does_not_hang_when_nothing_is_running() {
        let bg = Background::default();
        let started = Instant::now();
        assert!(!bg.wait(Duration::from_secs(5)));
        assert!(started.elapsed() < Duration::from_secs(1));
    }

    #[test]
    fn background_wait_goes_on_when_an_agent_ends_without_a_notice() {
        let bg = Arc::new(Background::default());
        let member = bg.admit().unwrap();
        let mut last = bg.admit().unwrap();
        last.notice = Some("report".into());
        let ends = std::thread::spawn(move || {
            for slot in [member, last] {
                std::thread::sleep(Duration::from_millis(100));
                drop(slot);
            }
        });
        assert!(bg.wait(Duration::from_secs(60)));
        assert_eq!(bg.take(), ["report"]);
        ends.join().unwrap();
    }

    const BG: &str = r#","run_in_background":true"#;

    fn capped(f: &Fixture, max_active: usize, queue_max: usize) -> Arc<SubagentContext> {
        let mut ctx = f.ctx();
        ctx.background = Arc::new(Background::with_limits(max_active, queue_max));
        Arc::new(ctx)
    }

    /// Wait (up to 60 s, loaded host) until `n` notices arrived.
    fn notices(ctx: &SubagentContext, n: usize) -> Vec<String> {
        let (deadline, mut got) = (Instant::now() + Duration::from_secs(60), Vec::new());
        while got.len() < n && Instant::now() < deadline {
            ctx.background.wait(Duration::from_millis(500));
            got.extend(ctx.background.take());
        }
        got
    }

    fn status(out: &Result<String, ToolError>) -> String {
        let value: serde_json::Value =
            serde_json::from_str(out.as_ref().expect("accepted")).expect("json");
        value["status"].as_str().unwrap_or_default().to_string()
    }

    #[test]
    fn background_cap_bounds_peak_concurrency_and_queues_the_rest() {
        // T-A1: the children record start/end; the peak is measured, not inferred.
        let script = format!(
            "echo start >> \"$0.trace\"\nsleep 1\necho end >> \"$0.trace\"\n{}",
            writes("done")
        );
        let f = Fixture::new("cap-peak", &script);
        let ctx = capped(&f, 2, 8);
        let calls: Vec<_> = (1..=5).map(|i| call_for(&format!("p{i}"), BG)).collect();
        let results = ctx.dispatch_all(&calls);
        let statuses: Vec<String> = results.iter().map(status).collect();
        assert_eq!(
            statuses.iter().filter(|s| *s == "running").count(),
            2,
            "{statuses:?}"
        );
        assert_eq!(
            statuses.iter().filter(|s| *s == "queued").count(),
            3,
            "{statuses:?}"
        );
        let done = notices(&ctx, 5);
        assert_eq!(done.len(), 5, "{done:?}");
        assert!(done.iter().all(|n| n.contains("finished: ok")), "{done:?}");
        let trace = std::fs::read_to_string(f.dir.join("fake-chela.trace")).expect("trace");
        let (mut now, mut peak) = (0i32, 0i32);
        for line in trace.lines() {
            now += if line == "start" { 1 } else { -1 };
            peak = peak.max(now);
        }
        assert_eq!(
            trace.lines().filter(|l| *l == "start").count(),
            5,
            "{trace}"
        );
        assert!(peak <= 2, "peak {peak} over the cap: {trace}");
        assert!(!ctx.background.outstanding());
    }

    #[test]
    fn background_calls_under_the_default_cap_all_start_at_once() {
        // T-A2: four calls under the default cap behave exactly as before.
        let f = Fixture::new("cap-default", &format!("sleep 1\n{}", writes("x")));
        let ctx = ctx_arc(&f);
        let calls: Vec<_> = (1..=4).map(|i| call_for(&format!("d{i}"), BG)).collect();
        let results = ctx.dispatch_all(&calls);
        assert!(
            results.iter().all(|r| status(r) == "running"),
            "{results:?}"
        );
        assert_eq!(notices(&ctx, 4).len(), 4);
        assert!(!ctx.background.outstanding());
    }

    #[test]
    fn a_full_queue_refuses_the_call_and_leaks_nothing() {
        // T-A3
        let f = Fixture::new("cap-full", &format!("sleep 1\n{}", writes("x")));
        let ctx = capped(&f, 1, 1);
        assert_eq!(
            status(&ctx.dispatch("q1", &call_for("q1", BG).2)),
            "running"
        );
        assert_eq!(status(&ctx.dispatch("q2", &call_for("q2", BG).2)), "queued");
        let error = ctx
            .dispatch("q3", &call_for("q3", BG).2)
            .expect_err("refused")
            .to_string();
        assert!(error.starts_with("background_agent_limit:"), "{error}");
        assert_eq!(notices(&ctx, 2).len(), 2);
        assert!(
            ctx.background.take().is_empty(),
            "the refused call left no notice"
        );
        assert!(!ctx.background.outstanding());
    }

    #[test]
    fn a_failed_child_frees_its_slot_for_the_queued_call() {
        // T-A4: the first child fails; the queued second one still runs.
        let script = format!(
            "if [ -e \"$0.first\" ]; then\n{}\nelse touch \"$0.first\"; sleep 1;\n{}\nfi",
            writes("second"),
            failed_result("")
        );
        let f = Fixture::new("cap-fail", &script);
        let ctx = capped(&f, 1, 4);
        assert_eq!(status(&ctx.dispatch("a", &call_for("a", BG).2)), "running");
        assert_eq!(status(&ctx.dispatch("b", &call_for("b", BG).2)), "queued");
        let done = notices(&ctx, 2);
        assert!(
            done.iter()
                .any(|n| n.starts_with("Background agent a (rev) finished: error")),
            "{done:?}"
        );
        assert!(
            done.iter()
                .any(|n| n.starts_with("Background agent b (rev) finished: ok")),
            "{done:?}"
        );
        assert!(!ctx.background.outstanding());
    }

    #[test]
    fn a_queued_call_is_cancelled_without_starting_and_reported_once() {
        // T-A5
        let f = Fixture::new("cap-cancel", "echo start >> \"$0.trace\"\nsleep 30");
        let mut ctx = f.ctx();
        ctx.background = Arc::new(Background::with_limits(1, 4));
        let token = CancellationToken::new();
        ctx.cancel = Some(token.clone());
        let ctx = Arc::new(ctx);
        assert_eq!(status(&ctx.dispatch("r", &call_for("r", BG).2)), "running");
        assert_eq!(status(&ctx.dispatch("w", &call_for("w", BG).2)), "queued");
        let deadline = Instant::now() + Duration::from_secs(20);
        while !f.dir.join("fake-chela.trace").exists() && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(50));
        }
        token.cancel();
        let done = notices(&ctx, 2);
        assert_eq!(done.len(), 2, "{done:?}");
        let queued: Vec<_> = done.iter().filter(|n| n.contains("agent w ")).collect();
        assert_eq!(queued.len(), 1, "{done:?}");
        assert!(queued[0].contains("cancelled while queued"), "{done:?}");
        let trace = std::fs::read_to_string(f.dir.join("fake-chela.trace")).expect("trace");
        assert_eq!(
            trace.lines().count(),
            1,
            "the queued call started a child: {trace}"
        );
        assert!(ctx.background.take().is_empty(), "reported once");
        assert!(!ctx.background.outstanding());
    }

    /// Wait (up to 20 s) until the child wrote its first trace line.
    fn started(f: &Fixture) {
        let deadline = Instant::now() + Duration::from_secs(20);
        while !f.dir.join("fake-chela.trace").exists() && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(50));
        }
    }

    #[test]
    fn a_hard_stop_kills_a_running_child_and_reports_it_once() {
        // T-H1 (B1): no token is cancelled; the halt flag alone stops the child.
        let f = Fixture::new("halt-run", "echo start >> \"$0.trace\"\nsleep 30");
        let ctx = capped(&f, 1, 4);
        assert_eq!(status(&ctx.dispatch("h", &call_for("h", BG).2)), "running");
        started(&f);
        let began = Instant::now();
        ctx.background.set_halted(true);
        let done = notices(&ctx, 1);
        assert!(
            began.elapsed() < Duration::from_secs(10),
            "not stopped promptly"
        );
        assert_eq!(done.len(), 1, "{done:?}");
        assert!(
            done[0].starts_with("Background agent h (rev) finished: error"),
            "{done:?}"
        );
        assert!(ctx.background.take().is_empty(), "reported once");
        assert!(!ctx.background.outstanding());
    }

    #[test]
    fn removing_the_hard_stop_lets_a_new_call_run() {
        // T-H5 (B5)
        let f = Fixture::new("halt-off", &format!("sleep 1\n{}", writes("x")));
        let ctx = capped(&f, 1, 4);
        ctx.background.set_halted(true);
        ctx.background.set_halted(false);
        assert!(!ctx.background.halted());
        assert_eq!(status(&ctx.dispatch("o", &call_for("o", BG).2)), "running");
        let done = notices(&ctx, 1);
        assert!(done[0].contains("finished: ok"), "{done:?}");
    }

    #[test]
    fn a_hard_stop_cancels_a_queued_call_without_starting_it() {
        // T-H6 (B6)
        let f = Fixture::new("halt-queue", "echo start >> \"$0.trace\"\nsleep 30");
        let ctx = capped(&f, 1, 4);
        assert_eq!(status(&ctx.dispatch("r", &call_for("r", BG).2)), "running");
        assert_eq!(status(&ctx.dispatch("w", &call_for("w", BG).2)), "queued");
        started(&f);
        ctx.background.set_halted(true);
        let done = notices(&ctx, 2);
        assert_eq!(done.len(), 2, "{done:?}");
        let queued: Vec<_> = done.iter().filter(|n| n.contains("agent w ")).collect();
        assert_eq!(queued.len(), 1, "{done:?}");
        assert!(queued[0].contains("cancelled while queued"), "{done:?}");
        assert!(queued[0].contains("proactive_hard_stop"), "{done:?}");
        let trace = std::fs::read_to_string(f.dir.join("fake-chela.trace")).expect("trace");
        assert_eq!(trace.lines().count(), 1, "the queued call started: {trace}");
        assert!(ctx.background.take().is_empty(), "reported once");
        assert!(!ctx.background.outstanding());
    }

    #[test]
    fn a_hard_stop_refuses_a_new_background_call() {
        // T-H7 (B7): refused before any counter changes, nothing starts.
        let f = Fixture::new("halt-admit", &writes("x"));
        let ctx = capped(&f, 1, 4);
        ctx.background.set_halted(true);
        let error = ctx
            .dispatch("n", &call_for("n", BG).2)
            .expect_err("refused")
            .to_string();
        assert!(error.starts_with("proactive_hard_stop:"), "{error}");
        assert!(!ctx.background.outstanding());
        assert!(!f.dir.join("argv").exists(), "no child may start");
    }

    #[test]
    fn background_is_not_halted_by_default() {
        // T-H9 (B9): nobody sets the flag without --proactive.
        assert!(!Background::default().halted());
        assert!(!Background::with_limits(1, 0).halted());
    }

    #[test]
    fn background_limits_use_the_defaults_on_bad_input() {
        // T-A6
        let os = |v: &str| std::ffi::OsString::from(v);
        assert_eq!(background_limits(None, None), (4, 8));
        assert_eq!(background_limits(Some(&os("0")), None), (4, 8));
        assert_eq!(background_limits(Some(&os("abc")), Some(&os(""))), (4, 8));
        assert_eq!(background_limits(Some(&os(" 6 ")), None), (6, 8));
        assert_eq!(background_limits(None, Some(&os("0"))), (4, 0));
        assert_eq!(background_limits(None, Some(&os("-1"))), (4, 8));
    }

    #[test]
    fn a_zero_cap_means_one_never_unlimited() {
        // T-A7
        let f = Fixture::new("cap-zero", &format!("sleep 1\n{}", writes("x")));
        let ctx = capped(&f, 0, 0);
        assert_eq!(
            status(&ctx.dispatch("z1", &call_for("z1", BG).2)),
            "running"
        );
        let error = ctx
            .dispatch("z2", &call_for("z2", BG).2)
            .expect_err("refused at once")
            .to_string();
        assert!(error.starts_with("background_agent_limit:"), "{error}");
        assert_eq!(notices(&ctx, 1).len(), 1);
        assert!(!ctx.background.outstanding());
    }

    #[test]
    fn a_failed_spawn_still_closes_the_audit_pair() {
        isolated("a_failed_spawn_still_closes_the_audit_pair", || {
            for shutdown in [false, true] {
                failed_spawn_audit(shutdown);
            }
        });
    }

    fn failed_spawn_audit(shutdown: bool) {
        use chela_context::paid_budget::{BudgetLedger, TaskGuard};
        let f = Fixture::new("nospawn", "exit 0");
        let seen: Arc<Mutex<Vec<SubagentNote>>> = Arc::default();
        let mut ctx = f.ctx();
        let guard = Arc::new(TaskGuard::new(
            BudgetLedger::new(f.dir.join("budget.db"), 100),
            None,
            Some(100),
        ));
        ctx.ceiling = fixture_ceiling(&f.dir, |_| {}).with_budget(guard, 0.5).0;
        if shutdown {
            chela_policy::process_registry::set_seam_for_tests(Some(Box::new(|point| {
                if point == "subagent-before-gate" {
                    chela_providers::process_group::kill_all();
                }
            })));
        } else {
            ctx.chela_bin = f.dir.join("does-not-exist");
        }
        let sink = Arc::clone(&seen);
        ctx.on_note = Some(Arc::new(move |n| {
            sink.lock().expect("lock").push(n);
            Ok(())
        }));
        let error = ctx
            .run_blocking("toolu_8", CALL)
            .expect_err("no spawn")
            .to_string();
        assert!(error.contains("cannot start"), "{error}");
        if shutdown {
            assert!(
                error.contains("task budget carve 0.000050 refunded"),
                "{error}"
            );
        }
        let notes = seen.lock().expect("lock");
        assert!(
            matches!(notes.as_slice(), [SubagentNote::Decision { attempt_id, .. }, SubagentNote::Start { call_id: start, .. }, SubagentNote::End { call_id: end, status: "error", .. }] if attempt_id == "toolu_8" && start == attempt_id && end == attempt_id),
            "every admitted attempt precedes a start/end pair: {notes:?}"
        );
    }

    #[test]
    fn lifecycle_notes_carry_status_and_call_id() {
        let f = Fixture::new("notes", "exit 3");
        let seen: Arc<Mutex<Vec<SubagentNote>>> = Arc::default();
        let mut ctx = f.ctx();
        let sink = Arc::clone(&seen);
        ctx.on_note = Some(Arc::new(move |n| {
            sink.lock().expect("lock").push(n);
            Ok(())
        }));
        let _ = ctx.run_blocking("toolu_7", CALL);
        let notes = seen.lock().expect("lock");
        assert!(
            matches!(&notes[1], SubagentNote::Start { call_id, subagent_type, .. }
            if call_id == "toolu_7" && subagent_type == "rev")
        );
        assert!(
            matches!(&notes[2], SubagentNote::End { call_id, status: "error", .. }
            if call_id == "toolu_7")
        );
    }

    /// chela#869/#880 R1: a child whose result counts unpriced or usage-missing calls ends
    /// with no `cost_usd` — its partial figure is never reported as exact.
    #[test]
    fn partial_child_cost_is_not_reported_as_exact() {
        let end_cost = |cost: &str| {
            let script = writes("x").replace(r#"{"usd":0.5}"#, cost);
            let f = Fixture::new("cost", &script);
            let seen: Arc<Mutex<Vec<SubagentNote>>> = Arc::default();
            let mut ctx = f.ctx();
            let sink = Arc::clone(&seen);
            ctx.on_note = Some(Arc::new(move |n| {
                sink.lock().expect("lock").push(n);
                Ok(())
            }));
            ctx.run_blocking("toolu_c", CALL).expect("ok");
            let notes = seen.lock().expect("lock");
            match notes.last() {
                Some(SubagentNote::End { cost_usd, .. }) => *cost_usd,
                other => panic!("no end note: {other:?}"),
            }
        };
        assert_eq!(end_cost(r#"{"usd":0.5}"#), Some(0.5), "exact");
        assert_eq!(end_cost(r#"{"usd":0.5,"unpriced_calls":1}"#), None);
        assert_eq!(end_cost(r#"{"usd":0.5,"usage_missing_calls":2}"#), None);
        assert_eq!(end_cost(r#"{"usd":null,"unpriced_calls":3}"#), None);
    }

    fn stderr_log(tag: &str, content: &str) -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!("chela-897-r6-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("tempdir");
        let path = dir.join("stderr.log");
        std::fs::write(&path, content).expect("write stderr log");
        path
    }

    const SAVE_LINE: &str =
        "[chela] WARNING: subagent full-text not saved to /tmp/x/full.txt: Is a directory (os error 21)";

    /// T1 (chela#897 R6): save failed, parent read fine — the warning carries the
    /// child's save line with the OS error text, without the child's prefix.
    #[test]
    fn fallback_warning_names_the_child_save_line_when_the_parent_read_is_fine() {
        let path = stderr_log("t1", &format!("noise before\n{SAVE_LINE}\nnoise after\n"));
        let w = fallback_warning(None, &path);
        assert!(w.contains("full-text not saved to"), "{w}");
        assert!(w.contains("os error 21"), "{w}");
        assert!(!w.contains("[chela] WARNING:"), "{w}");
        assert!(!w.contains("(read failed:"), "{w}");
        let dir = path.parent().expect("parent");
        let _ = std::fs::remove_dir_all(dir);
    }

    /// T3 (chela#897 R6): no matching save line and no read error — the cause-free
    /// warning is replaced by the literal `no cause recorded`.
    #[test]
    fn fallback_warning_says_no_cause_recorded_without_a_save_line() {
        let path = stderr_log("t3", "an unrelated child line\nanother one\n");
        let w = fallback_warning(None, &path);
        assert!(w.contains("(no cause recorded)"), "{w}");
        let dir = path.parent().expect("parent");
        let _ = std::fs::remove_dir_all(dir);
    }

    /// T4 (chela#897 R6): the matching line comes early in a log larger than
    /// STDERR_TAIL — a plain `tail_of` would miss it; the helper must not.
    #[test]
    fn save_failure_line_is_found_even_when_a_tail_would_miss_it() {
        let filler = "x".repeat(4096);
        let path = stderr_log(
            "t4",
            &format!("subagent full-text not saved to /tmp/early: boom\n{filler}\n"),
        );
        let line = save_failure_line(&path)
            .expect("log readable")
            .expect("save line present");
        assert!(line.contains("/tmp/early"), "{line}");
        let dir = path.parent().expect("parent");
        let _ = std::fs::remove_dir_all(dir);
    }

    /// Priority (chela#897 R6): with both a read error and a save line, arm (a) wins.
    #[test]
    fn a_read_error_wins_over_the_child_save_line() {
        let path = stderr_log("prio", &format!("{SAVE_LINE}\n"));
        let e = std::io::Error::from_raw_os_error(21);
        let w = fallback_warning(Some(&e), &path);
        assert!(w.contains("(read failed:"), "{w}");
        assert!(!w.contains("full-text not saved to"), "{w}");
        let dir = path.parent().expect("parent");
        let _ = std::fs::remove_dir_all(dir);
    }

    /// The stderr log itself is unreadable — the cause is named, never a silent empty.
    #[test]
    fn fallback_warning_names_an_unreadable_stderr_log() {
        let path = std::env::temp_dir()
            .join(format!("chela-897-r6-missing-{}", std::process::id()))
            .join("no-such-dir")
            .join("stderr.log");
        let w = fallback_warning(None, &path);
        assert!(
            w.contains("(no cause recorded; stderr log unreadable:"),
            "{w}"
        );
    }

    /// Design 1's cap: a save line longer than 512 bytes is cut on a char boundary.
    #[test]
    fn save_failure_line_is_capped_at_512_bytes_on_a_char_boundary() {
        let long = format!(
            "subagent full-text not saved to /p: {}\u{2026}",
            "\u{e9}".repeat(600)
        );
        let path = stderr_log("cap", &long);
        let line = save_failure_line(&path)
            .expect("log readable")
            .expect("save line present");
        assert!(line.len() <= 512, "{}", line.len());
        assert!(line.is_char_boundary(line.len()));
        let dir = path.parent().expect("parent");
        let _ = std::fs::remove_dir_all(dir);
    }

    // chela#999 PR-2: the session budget at the runner (T5, T6, T7, T-MONO).
    use crate::budget::{Limits, ProactiveBudget};

    fn budgeted(
        f: &Fixture,
        limits: Limits,
    ) -> (
        Arc<SubagentContext>,
        Arc<ProactiveBudget>,
        Arc<Mutex<Vec<SubagentNote>>>,
    ) {
        let budget = Arc::new(ProactiveBudget::new(limits));
        let seen: Arc<Mutex<Vec<SubagentNote>>> = Arc::default();
        let mut ctx = f.ctx();
        let sink = Arc::clone(&seen);
        ctx.on_note = Some(Arc::new(move |n| {
            sink.lock().expect("lock").push(n);
            Ok(())
        }));
        ctx.budget = Some(Arc::clone(&budget));
        (Arc::new(ctx), budget, seen)
    }

    fn with_spawns(max_spawns: u32) -> Limits {
        Limits {
            max_spawns,
            ..Limits::default()
        }
    }

    #[test]
    fn t34_stop_refused_logged() {
        let f = Fixture::new("halt-no-charge", &writes("x"));
        let (ctx, budget, seen) = budgeted(&f, with_spawns(2));
        ctx.background.set_halted(true);
        let error = ctx.dispatch("c", CALL).unwrap_err().to_string();
        assert!(error.starts_with("proactive_hard_stop:"));
        assert_eq!(budget.spent().spawns, 0);
        assert!(matches!(
            &seen.lock().unwrap()[..],
            [SubagentNote::Decision {
                decision: Decision {
                    downgraded_to: Down::Refused,
                    reason: "stop",
                    ..
                },
                ..
            }]
        ));
        ctx.background.set_halted(false);
        assert!(ctx.dispatch("d", CALL).is_ok());
    }

    #[test]
    fn t34_cap_refused() {
        let f = Fixture::new("gate-cap", &writes("x"));
        let (ctx, budget, seen) = budgeted(&f, with_spawns(4));
        let _held: Vec<_> = (0..12).map(|_| ctx.background.admit().unwrap()).collect();
        assert!(ctx.dispatch("cap", &call_for("cap", BG).2).is_err());
        let state = ctx.background.lock();
        assert_eq!((state.active, state.queued, state.running), (4, 8, 12));
        assert_eq!(budget.spent().spawns, 0);
        assert!(matches!(
            &seen.lock().unwrap()[..],
            [SubagentNote::Decision {
                decision: Decision {
                    downgraded_to: Down::Refused,
                    reason: "cap",
                    ..
                },
                ..
            }]
        ));
    }

    #[test]
    fn t33_fork_downgraded_stub_t14_child_tools_never_include_agent() {
        let f = Fixture::new("gate-fork", &writes("ok"));
        let (ctx, _, seen) = budgeted(&f, with_spawns(1));
        ctx.dispatch("fork", &CALL.replace("\"rev\"", "\"fork\""))
            .unwrap();
        assert!(f
            .argv()
            .split_whitespace()
            .any(|arg| arg == "bash,read_file"));
        assert!(matches!(
            seen.lock().unwrap().first(),
            Some(SubagentNote::Decision {
                decision: Decision {
                    chosen: Chosen::Fork,
                    downgraded_to: Down::Subagent,
                    reason: "fork_unavailable"
                },
                ..
            })
        ));
    }

    #[test]
    fn t35_unattended_read_runs() {
        struct Unattended;
        impl chela_policy::Attendance for Unattended {
            fn unattended(&self) -> bool {
                true
            }
        }
        impl chela_policy::ProposalSink for Unattended {
            fn record(&self, _: &str, _: &str, _: &str, _: &str) -> Result<i64, String> {
                panic!("read-only spawn must not propose")
            }
        }
        let f = Fixture::new("gate-read", &writes("done"));
        let (mut ctx, budget, seen) = budgeted(&f, with_spawns(1));
        let config = Arc::get_mut(&mut ctx).unwrap();
        config.ceiling = fixture_ceiling(&f.dir, |c| c.approval_tools = ["bash".into()].into());
        config.attendance = Some(SpawnAttendance {
            replay: SpawnReplay::default(),
            attendance: Arc::new(Unattended),
            sink: Arc::new(Unattended),
        });
        assert!(ctx.dispatch("read", CALL).unwrap().contains("done"));
        assert_eq!(budget.spent().spawns, 1);
        assert!(matches!(
            seen.lock().unwrap().first(),
            Some(SubagentNote::Decision {
                decision: Decision {
                    downgraded_to: Down::None,
                    ..
                },
                ..
            })
        ));
    }

    pub(crate) struct ProposalProbe {
        idle: AtomicBool,
        pub(crate) rows: Mutex<Vec<String>>,
    }

    impl chela_policy::Attendance for ProposalProbe {
        fn unattended(&self) -> bool {
            self.idle.load(Ordering::SeqCst)
        }
    }

    impl chela_policy::ProposalSink for ProposalProbe {
        fn record(&self, tool: &str, input: &str, rule: &str, _: &str) -> Result<i64, String> {
            assert_eq!((tool, rule), ("agent", "spawn_gate"));
            self.rows.lock().unwrap().push(input.to_owned());
            Ok(7)
        }
    }

    pub(crate) fn proposal_probe(ctx: &mut Arc<SubagentContext>, idle: bool) -> Arc<ProposalProbe> {
        let probe = Arc::new(ProposalProbe {
            idle: AtomicBool::new(idle),
            rows: Mutex::default(),
        });
        let ctx = Arc::get_mut(ctx).unwrap();
        let dir = ctx.chela_bin.parent().expect("fixture dir");
        ctx.ceiling = fixture_ceiling(dir, |c| c.approval_tools = ["bash".into()].into());
        ctx.attendance = Some(SpawnAttendance {
            replay: SpawnReplay::default(),
            attendance: probe.clone(),
            sink: probe.clone(),
        });
        ctx.background = Arc::new(Background::with_limits(1, 2));
        probe
    }

    pub(crate) fn write_call(bg: bool) -> String {
        call_for("write", if bg { BG } else { "" })
            .2
            .replace("\"rev\"", "\"fork\"")
    }

    fn no_slots(ctx: &SubagentContext) {
        let s = ctx.background.lock();
        assert_eq!((s.active, s.queued, s.running), (0, 0, 0));
    }

    fn one_decision(seen: &Mutex<Vec<SubagentNote>>, down: Down, reason: &str) {
        let seen = seen.lock().unwrap();
        assert!(
            matches!(seen.as_slice(), [SubagentNote::Decision { decision, .. }]
            if decision.downgraded_to == down && decision.reason == reason),
            "{seen:?}"
        );
    }

    #[test]
    fn t35a_runner_proposal_no_start() {
        let f = Fixture::new("proposal", "exit 99");
        let (mut ctx, budget, seen) = budgeted(&f, with_spawns(1));
        let probe = proposal_probe(&mut ctx, true);
        Arc::get_mut(&mut ctx).unwrap().chela_bin = f.dir.join("not-executable");
        assert_eq!(
            ctx.dispatch("p", &write_call(true)).unwrap(),
            proposal_notice(7)
        );
        let rows = probe.rows.lock().unwrap();
        assert_eq!(rows.len(), 1);
        let payload = parse_input(&rows[0]).unwrap();
        assert_eq!(payload.subagent_type, "fork");
        assert!(!payload.run_in_background);
        one_decision(&seen, Down::Proposal, "unattended");
        assert_eq!(budget.spent().spawns, 0);
        no_slots(&ctx);
    }

    /// Command tools that need no approval (`--approval-commands auto`) still make an idle
    /// sub-agent a proposal; the same call runs while the person is there.
    #[test]
    fn an_idle_command_child_is_proposed_even_when_commands_need_no_approval() {
        let f = Fixture::new("auto-proposal", "exit 99");
        for idle in [true, false] {
            let (mut ctx, budget, _) = budgeted(&f, with_spawns(1));
            let probe = proposal_probe(&mut ctx, idle);
            let open = Arc::get_mut(&mut ctx).unwrap();
            open.ceiling = fixture_ceiling(&f.dir, |c| c.approval_tools = BTreeSet::new());
            let out = ctx.dispatch("p", &write_call(false));
            assert_eq!(out.is_ok_and(|o| o == proposal_notice(7)), idle);
            assert_eq!(probe.rows.lock().unwrap().len(), usize::from(idle));
            assert_eq!(budget.spent().spawns == 0, idle);
        }
    }

    /// The same for a sub-agent whose only open tool writes files; one that only reads runs.
    #[test]
    fn an_idle_file_writing_child_is_proposed_even_when_writes_need_no_approval() {
        for (tool, proposed) in [
            ("write_file", true),
            ("edit_file", true),
            ("agent_send", true),
            ("monitor_stop", true),
            ("a_new_tool", true),
            ("read_file", false),
            ("agent_list", false),
            ("mcp__srv__look", false),
        ] {
            let f = Fixture::new("write-proposal", &writes("ran"));
            let (mut ctx, budget, _) = budgeted(&f, with_spawns(1));
            let probe = proposal_probe(&mut ctx, true);
            Arc::get_mut(&mut ctx).unwrap().ceiling = fixture_ceiling(&f.dir, |c| {
                c.tools = [tool.to_string()].into();
                c.approval_tools = BTreeSet::new();
            });
            let out = ctx.dispatch("p", &write_call(false));
            assert_eq!(
                out.as_ref().is_ok_and(|o| *o == proposal_notice(7)),
                proposed,
                "{tool}: {out:?}"
            );
            assert_eq!(probe.rows.lock().unwrap().len(), usize::from(proposed));
            assert_eq!(budget.spent().spawns == 0, proposed, "{tool}");
        }
    }

    /// The person leaves between the gate and the start of the sub-agent.
    #[test]
    fn a_child_that_can_write_does_not_start_when_the_session_goes_idle_at_the_spawn() {
        isolated(
            "a_child_that_can_write_does_not_start_when_the_session_goes_idle_at_the_spawn",
            || {
                for (tool, starts) in [("write_file", false), ("bash", false), ("read_file", true)]
                {
                    let f = Fixture::new("idle-at-spawn", &writes("ran"));
                    let (mut ctx, _, _) = budgeted(&f, with_spawns(1));
                    let probe = proposal_probe(&mut ctx, false);
                    Arc::get_mut(&mut ctx).unwrap().ceiling = fixture_ceiling(&f.dir, |c| {
                        c.tools = [tool.to_string()].into();
                        c.approval_tools = BTreeSet::new();
                    });
                    let idle = probe.clone();
                    chela_policy::process_registry::set_seam_for_tests(Some(Box::new(
                        move |point| {
                            if point == "subagent-before-gate" {
                                idle.idle.store(true, Ordering::SeqCst);
                            }
                        },
                    )));
                    let out = ctx.dispatch("p", &write_call(false));
                    chela_policy::process_registry::set_seam_for_tests(None);
                    assert_eq!(out.is_ok(), starts, "{tool}: {out:?}");
                }
            },
        );
    }

    #[test]
    fn t_b1_queued_then_unattended_proposes() {
        let f = Fixture::new("queued-proposal", "exit 99");
        let (mut ctx, budget, seen) = budgeted(&f, with_spawns(1));
        let probe = proposal_probe(&mut ctx, false);
        let blocker = ctx.background.admit().unwrap();
        assert_eq!(status(&ctx.dispatch("q", &write_call(true))), "queued");
        assert!(seen.lock().unwrap().is_empty());
        probe.idle.store(true, Ordering::SeqCst);
        drop(blocker);
        assert!(notices(&ctx, 1)[0].contains(&proposal_notice(7)));
        assert_eq!(probe.rows.lock().unwrap().len(), 1);
        one_decision(&seen, Down::Proposal, "unattended");
        assert_eq!(budget.spent().spawns, 0);
        no_slots(&ctx);
    }

    #[test]
    fn t_b1_queued_cancel_one_refused() {
        for stop in [false, true] {
            let f = Fixture::new("queued-refused", "exit 99");
            let (mut ctx, budget, seen) = budgeted(&f, with_spawns(1));
            proposal_probe(&mut ctx, false);
            let cancel = CancellationToken::new();
            Arc::get_mut(&mut ctx).unwrap().cancel = Some(cancel.clone());
            let blocker = ctx.background.admit().unwrap();
            assert_eq!(status(&ctx.dispatch("q", &write_call(true))), "queued");
            if stop {
                ctx.background.set_halted(true);
            } else {
                cancel.cancel();
            }
            assert!(notices(&ctx, 1)[0].contains("cancelled while queued"));
            one_decision(
                &seen,
                Down::Refused,
                if stop { "stop" } else { "interrupted" },
            );
            drop(blocker);
            assert_eq!(budget.spent().spawns, 0);
            no_slots(&ctx);
        }
    }

    fn replay_case(tag: &str, call_id: &str, input: &str, runs: bool) {
        let f = Fixture::new(tag, &writes("done"));
        let (mut ctx, budget, _) = budgeted(&f, with_spawns(1));
        let probe = proposal_probe(&mut ctx, true);
        ctx.attendance
            .as_ref()
            .unwrap()
            .replay
            .grant("proposal-7".into(), &write_call(false));
        let result = ctx.dispatch(call_id, input).unwrap();
        if runs {
            assert!(result.contains("done"));
            assert!(probe.rows.lock().unwrap().is_empty());
            assert_eq!(budget.spent().spawns, 1);
        } else {
            assert_eq!(result, proposal_notice(7));
            assert_eq!(probe.rows.lock().unwrap().len(), 1);
            assert_eq!(budget.spent().spawns, 0);
        }
    }

    #[test]
    fn t_b2_replay_after_expiry_runs() {
        replay_case("gate-replay-exact", "proposal-7", &write_call(false), true);
    }
    #[test]
    fn t_b2_replay_other_input_not_granted() {
        replay_case(
            "gate-replay-input",
            "proposal-7",
            &format!("{} ", write_call(false)),
            false,
        );
    }
    #[test]
    fn t_b2_replay_other_call_id_not_granted() {
        replay_case("gate-replay-id", "model-call", &write_call(false), false);
    }

    #[test]
    fn t_c1_note_panic_releases_slot() {
        for at_charge in [false, true] {
            let f = Fixture::new("gate-note-panic", "exit 99");
            let (mut ctx, budget, _) = budgeted(&f, with_spawns(1));
            Arc::get_mut(&mut ctx).unwrap().on_note = Some(Arc::new(move |note| {
                assert!(!matches!(note, SubagentNote::Start { .. }));
                if matches!(note, SubagentNote::Decision { .. }) && !at_charge
                    || matches!(note, SubagentNote::BudgetCharge { .. }) && at_charge
                {
                    panic!("gate callback");
                }
                Ok(())
            }));
            let result = ctx.dispatch_all(&[call_for("panic", BG)]);
            assert!(result[0].is_err());
            assert_eq!(budget.spent().spawns, 1);
            no_slots(&ctx);
        }
    }

    /// A sink whose Decision delivery fails; every other note is recorded.
    fn failing_decision_sink(ctx: &mut Arc<SubagentContext>) -> Arc<Mutex<Vec<SubagentNote>>> {
        let seen: Arc<Mutex<Vec<SubagentNote>>> = Arc::default();
        let sink = Arc::clone(&seen);
        Arc::get_mut(ctx).unwrap().on_note = Some(Arc::new(move |note| {
            if matches!(note, SubagentNote::Decision { .. }) {
                let error = std::io::Error::from(std::io::ErrorKind::BrokenPipe);
                return Err(ToolError::new(format!(
                    "spawn decision delivery failed: {error}"
                )));
            }
            sink.lock().unwrap().push(note);
            Ok(())
        }));
        seen
    }

    #[test]
    fn t_c2_decision_write_fail_blocks() {
        let f = Fixture::new("gate-broken-pipe", "exit 99");
        let (mut ctx, budget, _) = budgeted(&f, with_spawns(1));
        let seen = failing_decision_sink(&mut ctx);
        let error = ctx.dispatch("broken-pipe", &write_call(true)).unwrap_err();
        let text = error.to_string();
        assert!(text.contains("spawn decision delivery failed"), "{text}");
        assert!(
            text.contains("spawn budget charge applied, no subagent started"),
            "{text}"
        );
        // chela#1246: the persisted charge reaches the ledger even when the Decision is lost.
        let seen = seen.lock().unwrap();
        assert!(
            matches!(seen.as_slice(), [SubagentNote::BudgetCharge { .. }]),
            "{seen:?}"
        );
        assert_eq!(budget.spent().spawns, 1);
        no_slots(&ctx);
    }

    #[test]
    fn t_c2b_delivery_failure_without_budget_claims_no_charge() {
        let f = Fixture::new("gate-broken-pipe-nb", "exit 99");
        let mut ctx = Arc::new(f.ctx());
        let seen = failing_decision_sink(&mut ctx);
        let error = ctx.dispatch("broken-pipe", &write_call(true)).unwrap_err();
        let text = error.to_string();
        assert!(text.contains("spawn decision delivery failed"), "{text}");
        assert!(!text.contains("charge applied"), "{text}");
        assert!(seen.lock().unwrap().is_empty());
        no_slots(&ctx);
    }

    /// chela#1246: a stored proposal is never reported as a failed operation.
    #[test]
    fn t_1246_proposal_stands_when_decision_delivery_fails() {
        for bg in [false, true] {
            let f = Fixture::new("gate-proposal-lost-note", "exit 99");
            let (mut ctx, budget, _) = budgeted(&f, with_spawns(1));
            let probe = proposal_probe(&mut ctx, true);
            failing_decision_sink(&mut ctx);
            let id = format!("plost-{bg}");
            assert_eq!(
                ctx.dispatch(&id, &write_call(bg)),
                Ok(proposal_notice(7)),
                "bg={bg}"
            );
            assert_eq!(probe.rows.lock().unwrap().len(), 1);
            assert_eq!(budget.spent().spawns, 0);
            // Per-iteration id: TEST_LOG is process-global and append-only.
            let lines: Vec<String> = test_logs()
                .into_iter()
                .filter(|l| l.contains(&format!("spawn decision for {id} ")))
                .collect();
            assert_eq!(lines.len(), 1, "{lines:?}");
            assert!(
                lines[0].starts_with(&format!(
                    "[agents] spawn decision for {id} not delivered, proposal #7 stands"
                )),
                "{lines:?}"
            );
            no_slots(&ctx);
        }
    }

    /// chela#1246: fan-out members reach the same arm through `gate_admitted`.
    #[test]
    fn t_1246_fanout_proposals_stand_when_decision_delivery_fails() {
        let f = Fixture::new("tfanprop-lost", &writes("done"));
        let (mut ctx, budget, _) = budgeted(&f, with_spawns(3));
        let probe = proposal_probe(&mut ctx, true);
        failing_decision_sink(&mut ctx);
        limits(&mut ctx, 2, 0);
        let out = fan(&ctx, "pl", &fan_call(2).replace("\"rev\"", "\"fork\""));
        assert_eq!(out["proposed"].as_array().unwrap().len(), 2, "{out}");
        assert!(out["refused"].as_array().unwrap().is_empty(), "{out}");
        assert!(out["spawned"].as_array().unwrap().is_empty(), "{out}");
        assert_eq!(probe.rows.lock().unwrap().len(), 2);
        assert_eq!(budget.spent().spawns, 0);
        no_slots(&ctx);
    }

    #[test]
    fn t_c3_cancel_before_launch() {
        let f = Fixture::new("gate-cancel", "exit 99");
        let (mut ctx, budget, seen) = budgeted(&f, with_spawns(1));
        let cancel = CancellationToken::new();
        let setup = Arc::get_mut(&mut ctx).unwrap();
        setup.cancel = Some(cancel.clone());
        let sink = setup.on_note.take().unwrap();
        setup.on_note = Some(Arc::new(move |note| {
            if matches!(note, SubagentNote::Decision { .. }) {
                cancel.cancel();
            }
            sink(note)
        }));
        assert_eq!(status(&ctx.dispatch("c", &call_for("c", BG).2)), "running");
        assert!(notices(&ctx, 1)[0].contains("interrupted"));
        assert!(matches!(
            seen.lock().unwrap().as_slice(),
            [
                SubagentNote::Decision { .. },
                SubagentNote::BudgetCharge { .. }
            ]
        ));
        assert_eq!(budget.spent().spawns, 1);
        no_slots(&ctx);
    }

    /// chela#1212: a hard STOP or an interrupt that lands during the Start note is reported
    /// as that, not as the bare cancel (chela#105: `SpawnError::Cancelled`).
    #[test]
    fn t_halt_during_start_note_reports_the_stop_not_spawn_interrupted() {
        for halt in [true, false] {
            let f = Fixture::new("halt-start", "exit 0");
            let mut ctx = f.ctx();
            let bg = Arc::clone(&ctx.background);
            let cancel = CancellationToken::new();
            ctx.cancel = Some(cancel.clone());
            let seen: Arc<Mutex<Vec<SubagentNote>>> = Arc::default();
            let sink = Arc::clone(&seen);
            ctx.on_note = Some(Arc::new(move |note| {
                if matches!(note, SubagentNote::Start { .. }) {
                    if halt {
                        bg.set_halted(true);
                    } else {
                        cancel.cancel();
                    }
                }
                sink.lock().unwrap().push(note);
                Ok(())
            }));
            let error = ctx.run_blocking("h", CALL).unwrap_err().to_string();
            let want = if halt {
                "hard STOP file"
            } else {
                "interrupted"
            };
            assert!(error.contains(want), "halt={halt}: {error}");
            assert!(!error.contains("spawn cancelled"), "{error}");
            let ends: Vec<&'static str> = seen
                .lock()
                .unwrap()
                .iter()
                .filter_map(|n| match n {
                    SubagentNote::End {
                        call_id, status, ..
                    } if call_id == "h" => Some(*status),
                    _ => None,
                })
                .collect();
            assert_eq!(ends, ["error"], "exactly one End for h");
            assert!(
                std::fs::metadata(f.dir.join("argv")).is_err(),
                "no child ran"
            );
        }
    }

    #[test]
    fn t_note_sink_failure_is_logged() {
        let f = Fixture::new("note-lost", "exit 0");
        let mut ctx = f.ctx();
        ctx.on_note = Some(Arc::new(|note| {
            if matches!(note, SubagentNote::Start { .. }) {
                return Err(ToolError::new("lost note for nsl"));
            }
            Ok(())
        }));
        let _ = ctx.run_blocking("nsl", CALL);
        // Unique message: TEST_LOG is process-global and append-only.
        let logs: Vec<String> = test_logs()
            .into_iter()
            .filter(|l| l.contains("lost note for nsl"))
            .collect();
        assert_eq!(
            logs,
            ["[agents] subagent note not delivered: lost note for nsl"]
        );
    }

    #[test]
    fn t_c4_invalid_input_one_decision() {
        let f = Fixture::new("gate-invalid", "exit 99");
        let (ctx, budget, seen) = budgeted(&f, with_spawns(1));
        assert!(ctx.dispatch("invalid", "{}").is_err());
        one_decision(&seen, Down::Refused, "invalid_input");
        assert_eq!(budget.spent().spawns, 0);
        no_slots(&ctx);
    }

    /// T34b / T-RACE: a parallel batch may not overspend or log a duplicate decision.
    #[test]
    fn t34_budget_refused_once_exhausted_t_race_decide_commit() {
        let f = Fixture::new("t5", &writes("done"));
        let (ctx, budget, seen) = budgeted(&f, with_spawns(3));
        let calls: Vec<_> = (1..=8).map(|i| call_for(&format!("s{i}"), "")).collect();
        let results = ctx.dispatch_all(&calls);
        let ok = results.iter().filter(|r| r.is_ok()).count();
        assert_eq!(ok, 3, "{results:?}");
        for refused in results.iter().filter_map(|r| r.as_ref().err()) {
            assert!(
                refused
                    .to_string()
                    .starts_with("proactive_budget_exhausted: max_spawns 3 reached"),
                "{refused}"
            );
        }
        let notes = seen.lock().expect("lock");
        let exhausted = notes
            .iter()
            .filter(|n| matches!(n, SubagentNote::BudgetExhausted { .. }))
            .count();
        assert_eq!(exhausted, 1, "{notes:?}");
        let pos = |want: &str, charge: bool| {
            notes.iter().position(|n| match n {
                SubagentNote::BudgetCharge { call_id, .. } => charge && call_id == want,
                SubagentNote::Start { call_id, .. } => !charge && call_id == want,
                _ => false,
            })
        };
        let started: Vec<&str> = notes
            .iter()
            .filter_map(|n| match n {
                SubagentNote::Start { call_id, .. } => Some(call_id.as_str()),
                _ => None,
            })
            .collect();
        assert_eq!(started.len(), 3, "{notes:?}");
        for (id, _, _) in &calls {
            let decisions: Vec<_> = notes
                .iter()
                .enumerate()
                .filter_map(|(i, note)| match note {
                    SubagentNote::Decision {
                        attempt_id,
                        decision,
                        ..
                    } if attempt_id == id => Some((i, decision)),
                    _ => None,
                })
                .collect();
            assert_eq!(decisions.len(), 1, "{id}: {notes:?}");
            let (at, decision) = decisions[0];
            let (charge, start) = (pos(id, true), pos(id, false));
            if started.contains(&id.as_str()) {
                assert!(Some(at) < charge && charge < start, "{id}: {notes:?}");
            } else {
                assert_eq!(
                    (decision.downgraded_to, decision.reason),
                    (Down::Refused, "budget")
                );
                assert_eq!((charge, start), (None, None));
            }
        }
        assert_eq!(budget.spent().spawns, 3);
        assert!(notes
            .iter()
            .filter(|n| matches!(n, SubagentNote::End { .. }))
            .all(|n| matches!(n, SubagentNote::End { status: "ok", .. })));
    }

    /// T6 (B6): the USD cap is passed by a child's exact cost.
    #[test]
    fn t6_usd_cap_passed_by_a_child_cost_refuses_the_next_start() {
        let script = writes("x").replace(r#"{"usd":0.5}"#, r#"{"usd":0.25}"#);
        let f = Fixture::new("t6", &script);
        let (ctx, budget, _) = budgeted(
            &f,
            Limits {
                max_usd: Some(0.10),
                ..Limits::default()
            },
        );
        ctx.run_blocking("a", CALL).expect("first call is charged");
        assert_eq!(budget.exhausted().as_deref(), Some("max_usd 0.1 reached"));
        let error = ctx
            .run_blocking("b", CALL)
            .expect_err("refused")
            .to_string();
        assert!(error.contains("max_usd 0.1 reached"), "{error}");
        assert_eq!(budget.spent().spawns, 1);
    }

    /// T7 (B7, B7b): an unknown cost closes a capped budget and only a capped one.
    #[test]
    fn t7_unknown_child_cost_closes_only_under_a_cap() {
        let capped = Limits {
            max_usd: Some(100.0),
            ..Limits::default()
        };
        for (tag, script, cause) in [
            (
                "t7-unpriced",
                writes("x").replace(r#"{"usd":0.5}"#, r#"{"usd":0.5,"unpriced_calls":1}"#),
                "a child call had no price",
            ),
            (
                "t7-no-usage",
                writes("x").replace(r#"{"usd":0.5}"#, r#"{"usd":0.5,"usage_missing_calls":1}"#),
                "a child call reported no usage",
            ),
            (
                "t7-killed",
                "exit 3".to_string(),
                "a child left no cost report",
            ),
        ] {
            let f = Fixture::new(tag, &script);
            let (ctx, budget, _) = budgeted(&f, capped.clone());
            let _ = ctx.run_blocking("a", CALL);
            let reason = budget.exhausted().expect("closed");
            assert_eq!(
                reason,
                format!("cost unknown ({cause}) with a max_usd cap set"),
                "{tag}"
            );
            let error = ctx
                .run_blocking("b", CALL)
                .expect_err("refused")
                .to_string();
            assert!(error.contains("cost unknown"), "{tag}: {error}");
        }
        let f = Fixture::new("t7-free", "exit 3");
        let (ctx, budget, _) = budgeted(&f, Limits::default());
        let _ = ctx.run_blocking("a", CALL);
        assert!(budget.exhausted().is_none());
        let again = ctx
            .run_blocking("b", CALL)
            .expect_err("child fails")
            .to_string();
        assert!(!again.contains("proactive_budget_exhausted"), "{again}");
    }

    /// chela#1059 L3: a child that did not exit by itself (killed by a signal, or stopped by
    /// the runner) may have left a forged cost: it is added and also marked unknown.
    #[test]
    fn a_killed_childs_cost_is_unknown() {
        let capped = Limits {
            max_usd: Some(100.0),
            ..Limits::default()
        };
        let zero = writes("x").replace(r#"{"usd":0.5}"#, r#"{"usd":0.0}"#);
        let f = Fixture::new("l3-killed", &format!("{zero}\nkill -9 $$"));
        let (ctx, budget, _) = budgeted(&f, capped.clone());
        let _ = ctx.run_blocking("a", CALL);
        assert_eq!(
            budget.exhausted().as_deref(),
            Some("cost unknown (a child was stopped before it exited) with a max_usd cap set")
        );
        // Positive control: the same report from a child that exits 0 is trusted.
        let f = Fixture::new("l3-exit0", &zero);
        let (ctx, budget, _) = budgeted(&f, capped);
        ctx.run_blocking("a", CALL).expect("ok");
        assert_eq!(budget.exhausted(), None);
        assert_eq!(budget.spent().usd, 0.0);
    }

    /// chela#1059 item 3: a child stopped before it exited may leave a forged result.json.
    /// Its figure still counts (spend never goes down) but the cost reported upward is
    /// unknown: `*spent` and the End note's `cost_usd` are `None`, not the forged figure.
    #[test]
    fn a_stopped_childs_forged_cost_is_not_reported() {
        let f = Fixture::new("l3-forged", &format!("{}\nkill -9 $$", writes("x")));
        let (ctx, budget, seen) = budgeted(
            &f,
            Limits {
                max_usd: Some(100.0),
                ..Limits::default()
            },
        );
        let parsed = ctx.parse("a", CALL).expect("parse");
        let mut spent = Some(1.0);
        let _ = ctx.run_parsed("a", parsed, false, &mut spent);
        assert_eq!(spent, None, "a stopped child's cost is unknown upward");
        assert_eq!(
            budget.spent().usd,
            0.5,
            "the forged figure still counts in the budget"
        );
        let end = seen
            .lock()
            .expect("lock")
            .iter()
            .find_map(|note| match note {
                SubagentNote::End { cost_usd, .. } => Some(*cost_usd),
                _ => None,
            })
            .expect("an End note");
        assert_eq!(end, None, "a stopped child's End cost is unknown");
    }

    /// chela#1059 L3/L9: a child the runner stopped for a stall: its cost is unknown too.
    #[test]
    fn a_stalled_childs_cost_is_unknown() {
        let f = Fixture::new("l3-stalled", &format!("{}\nsleep 30", writes("x")));
        let budget = Arc::new(ProactiveBudget::new(Limits {
            max_usd: Some(100.0),
            ..Limits::default()
        }));
        let mut ctx = f.ctx();
        ctx.stall = Duration::from_secs(1);
        ctx.budget = Some(Arc::clone(&budget));
        let error = ctx
            .run_blocking("a", CALL)
            .expect_err("stalled")
            .to_string();
        assert!(error.contains("stalled"), "{error}");
        assert_eq!(
            budget.exhausted().as_deref(),
            Some("cost unknown (a child was stopped before it exited) with a max_usd cap set")
        );
        assert_eq!(budget.spent().usd, 0.5, "the reported figure still counts");
    }

    /// chela#1059 L5: a child whose calls were all unpriced reports `usd: null`; the close
    /// reason still names that, not the generic report.
    #[test]
    fn an_unpriced_childs_null_usd_names_the_cause() {
        let capped = Limits {
            max_usd: Some(100.0),
            ..Limits::default()
        };
        for (tag, cost, cause) in [
            (
                "l5-null-unpriced",
                r#"{"usd":null,"unpriced_calls":1}"#,
                "a child call had no price",
            ),
            (
                "l5-null-nousage",
                r#"{"usd":null,"usage_missing_calls":1}"#,
                "a child call reported no usage",
            ),
            (
                "l5-null-bare",
                r#"{"usd":null}"#,
                "a child cost report had no USD figure",
            ),
        ] {
            let f = Fixture::new(tag, &writes("x").replace(r#"{"usd":0.5}"#, cost));
            let (ctx, budget, _) = budgeted(&f, capped.clone());
            let _ = ctx.run_blocking("a", CALL);
            assert_eq!(
                budget.exhausted(),
                Some(format!("cost unknown ({cause}) with a max_usd cap set")),
                "{tag}"
            );
        }
    }

    /// chela#1059 L3: every way the runner stops a child (cancel, hard STOP, caller cap) leaves
    /// its reported cost counted and also unknown, like a kill or a stall.
    #[test]
    fn a_child_stopped_by_cancel_halt_or_cap_has_an_unknown_cost() {
        let reason =
            Some("cost unknown (a child was stopped before it exited) with a max_usd cap set");
        let script = format!("{}\n: > \"${{0%/*}}/staged\"\nexec sleep 30", writes("x"));
        let capped = || {
            Arc::new(ProactiveBudget::new(Limits {
                max_usd: Some(100.0),
                ..Limits::default()
            }))
        };
        // Cancelled.
        let f = Fixture::new("l3-cancel", &script);
        let budget = capped();
        let mut ctx = f.ctx();
        ctx.budget = Some(Arc::clone(&budget));
        let token = CancellationToken::new();
        ctx.cancel = Some(token.clone());
        let staged = f.dir.join("staged");
        let trigger = std::thread::spawn(move || {
            wait_for_file(&staged);
            assert!(staged.exists(), "child did not stage its result");
            token.cancel();
        });
        let error = ctx.run_blocking("c", CALL).expect_err("cancel").to_string();
        trigger.join().unwrap();
        assert_eq!(error, "interrupted");
        assert_eq!(
            (budget.exhausted().as_deref(), budget.spent().usd),
            (reason, 0.5)
        );
        // Halted (hard STOP).
        let f = Fixture::new("l3-halt", &script);
        let budget = capped();
        let mut ctx = f.ctx();
        ctx.budget = Some(Arc::clone(&budget));
        let background = Arc::clone(&ctx.background);
        let staged = f.dir.join("staged");
        let trigger = std::thread::spawn(move || {
            wait_for_file(&staged);
            assert!(staged.exists(), "child did not stage its result");
            background.set_halted(true);
        });
        let error = ctx.run_blocking("h", CALL).expect_err("halt").to_string();
        trigger.join().unwrap();
        assert!(error.starts_with("proactive_hard_stop:"), "{error}");
        assert_eq!(
            (budget.exhausted().as_deref(), budget.spent().usd),
            (reason, 0.5)
        );
        // Caller cap.
        let f = Fixture::new("l3-cap", &script);
        let budget = capped();
        let mut ctx = f.ctx();
        ctx.budget = Some(Arc::clone(&budget));
        ctx.stall = Duration::from_secs(30);
        ctx.caller_timeout_floor = Duration::from_secs(2);
        let input = r#"{"subagent_type":"rev","description":"d","prompt":"p","timeout_secs":1}"#;
        let error = ctx.run_blocking("t", input).expect_err("cap").to_string();
        assert_eq!(error, "timed out after 2s (caller cap)");
        assert_eq!(
            (budget.exhausted().as_deref(), budget.spent().usd),
            (reason, 0.5)
        );
    }

    /// chela#1059 L9: a child call with no usage block closes a token cap.
    #[test]
    fn usage_missing_child_closes_a_token_cap() {
        let script =
            writes("x").replace(r#"{"usd":0.5}"#, r#"{"usd":0.5,"usage_missing_calls":1}"#);
        let f = Fixture::new("l9-usage", &script);
        let (ctx, budget, _) = budgeted(
            &f,
            Limits {
                max_tokens: Some(1000),
                ..Limits::default()
            },
        );
        ctx.run_blocking("a", CALL).expect("ok");
        assert_eq!(
            budget.exhausted().as_deref(),
            Some("cost unknown (a child call reported no usage) with a max_tokens cap set")
        );
    }

    /// chela#1059 L9: an unpriced child call leaves a token-only cap open (its tokens are known).
    #[test]
    fn unpriced_child_keeps_a_token_only_cap_open() {
        let script = writes("x").replace(
            r#"{"usd":0.5}"#,
            r#"{"usd":0.5,"input_tokens":3,"output_tokens":4,"unpriced_calls":1}"#,
        );
        let f = Fixture::new("l9-unpriced", &script);
        let (ctx, budget, _) = budgeted(
            &f,
            Limits {
                max_tokens: Some(1000),
                ..Limits::default()
            },
        );
        ctx.run_blocking("a", CALL).expect("ok");
        assert_eq!(budget.exhausted(), None);
        assert_eq!(budget.spent().tokens, 7);
        assert!(budget.spent().usd_unknown);
    }

    /// T-MONO (runner part): a failed start, a PR-0 refusal, a hard STOP and a budget
    /// refusal after `admit` never lower the counter, never charge a refused attempt and
    /// never leave a slot held.
    #[test]
    fn t_mono_runner_spent_never_decreases_and_no_slot_leaks() {
        let f = Fixture::new("tmono", "exit 0");
        let (ctx, budget, _) = budgeted(&f, with_spawns(10));
        let mut broken = f.ctx();
        broken.chela_bin = f.dir.join("does-not-exist");
        broken.budget = Some(Arc::clone(&budget));
        assert!(broken.run_blocking("x", CALL).is_err());
        assert_eq!(budget.spent().spawns, 1, "charged, not refunded");

        ctx.background.set_halted(true);
        let halted = ctx.dispatch("h", &call_for("h", BG).2).expect_err("halted");
        assert!(
            halted.to_string().starts_with("proactive_hard_stop"),
            "{halted}"
        );
        ctx.background.set_halted(false);
        assert_eq!(budget.spent().spawns, 1, "a hard STOP charges nothing");

        let f2 = Fixture::new("tmono2", &format!("sleep 1\n{}", writes("x")));
        let budget2 = Arc::new(ProactiveBudget::new(with_spawns(10)));
        let mut c = f2.ctx();
        c.background = Arc::new(Background::with_limits(1, 0));
        c.budget = Some(Arc::clone(&budget2));
        let ctx2 = Arc::new(c);
        assert_eq!(
            status(&ctx2.dispatch("q1", &call_for("q1", BG).2)),
            "running"
        );
        let full = ctx2
            .dispatch("q2", &call_for("q2", BG).2)
            .expect_err("full");
        assert!(
            full.to_string().starts_with("background_agent_limit:"),
            "{full}"
        );
        assert_eq!(budget2.spent().spawns, 1, "a PR-0 refusal is not charged");
        assert_eq!(notices(&ctx2, 1).len(), 1);

        let f3 = Fixture::new("tmono3", &writes("x"));
        let (ctx3, budget3, _) = budgeted(&f3, with_spawns(1));
        assert_eq!(
            status(&ctx3.dispatch("b1", &call_for("b1", BG).2)),
            "running"
        );
        let refused = ctx3
            .dispatch("b2", &call_for("b2", BG).2)
            .expect_err("budget");
        assert!(
            refused.to_string().contains("max_spawns 1 reached"),
            "{refused}"
        );
        assert_eq!(notices(&ctx3, 1).len(), 1);
        assert!(
            !ctx3.background.outstanding(),
            "the refused call holds no slot"
        );
        assert_eq!(budget3.spent().spawns, 1);
    }

    /// R1 (closed stays closed): a background agent queued before a cost cap closed never starts.
    #[test]
    fn a_queued_agent_does_not_start_after_a_cost_cap_closes() {
        let script = format!("sleep 1\n{}", writes("x"));
        let f = Fixture::new("t-queued-closed", &script);
        let budget = Arc::new(ProactiveBudget::new(Limits {
            max_usd: Some(0.1),
            ..Limits::default()
        }));
        let seen: Arc<Mutex<Vec<SubagentNote>>> = Arc::default();
        let mut c = f.ctx();
        let sink = Arc::clone(&seen);
        c.on_note = Some(Arc::new(move |n| {
            sink.lock().expect("lock").push(n);
            Ok(())
        }));
        c.background = Arc::new(Background::with_limits(1, 4));
        c.budget = Some(Arc::clone(&budget));
        let ctx = Arc::new(c);
        assert_eq!(
            status(&ctx.dispatch("q1", &call_for("q1", BG).2)),
            "running"
        );
        assert_eq!(status(&ctx.dispatch("q2", &call_for("q2", BG).2)), "queued");
        let done = notices(&ctx, 2);
        assert_eq!(done.len(), 2, "{done:?}");
        let second = done.iter().find(|n| n.contains("q2")).expect("q2 notice");
        assert!(second.contains("proactive_budget_exhausted"), "{second}");
        let starts = seen
            .lock()
            .expect("lock")
            .iter()
            .filter(|n| matches!(n, SubagentNote::Start { call_id, .. } if call_id == "q2"))
            .count();
        assert_eq!(starts, 0, "the queued child must not start");
        assert_eq!(
            budget.spent().spawns,
            1,
            "the queued refusal is not charged"
        );
    }

    /// R1: the token cap closes through a child's reported tokens.
    #[test]
    fn t6b_token_cap_passed_by_a_child_closes_the_budget() {
        let script = writes("x").replace(
            r#"{"usd":0.5}"#,
            r#"{"usd":0.5,"input_tokens":60,"output_tokens":50}"#,
        );
        let f = Fixture::new("t6b", &script);
        let (ctx, budget, _) = budgeted(
            &f,
            Limits {
                max_tokens: Some(100),
                ..Limits::default()
            },
        );
        ctx.run_blocking("a", CALL).expect("first call is charged");
        assert_eq!(budget.spent().tokens, 110);
        assert_eq!(
            budget.exhausted().as_deref(),
            Some("max_tokens 100 reached")
        );
        assert!(ctx.run_blocking("b", CALL).is_err());
    }

    /// R1: BudgetCharge precedes Start on the background path too.
    #[test]
    fn a_background_charge_precedes_its_start() {
        let f = Fixture::new("t-bg-order", &writes("x"));
        let (ctx, _, seen) = budgeted(&f, with_spawns(3));
        assert_eq!(
            status(&ctx.dispatch("o1", &call_for("o1", BG).2)),
            "running"
        );
        assert_eq!(notices(&ctx, 1).len(), 1);
        let notes = seen.lock().expect("lock");
        let at = |charge: bool| {
            notes.iter().position(|n| match n {
                SubagentNote::BudgetCharge { call_id, .. } => charge && call_id == "o1",
                SubagentNote::Start { call_id, .. } => !charge && call_id == "o1",
                _ => false,
            })
        };
        assert!(at(true).is_some() && at(true) < at(false), "{notes:?}");
    }

    /// An unknown agent type is refused before it is charged.
    #[test]
    fn an_unknown_type_is_not_charged() {
        let f = Fixture::new("t-unknown", &writes("x"));
        let (ctx, budget, _) = budgeted(&f, with_spawns(5));
        let bad = r#"{"subagent_type":"nope","description":"d","prompt":"p"}"#;
        assert!(ctx.run_blocking("u", bad).is_err());
        assert_eq!(budget.spent().spawns, 0);
    }

    // chela#999 b2: fan-out rounds (B6 boundary tests).

    /// A child that runs `body` (with `$P` = its prompt file), then reports $0.10.
    fn fan_script(body: &str) -> String {
        format!(
            "while [ $# -gt 0 ]; do [ \"$1\" = --result ] && R=\"$2\"; [ \"$1\" = --prompt-file ] && P=\"$2\"; shift; done\n{body}\n\
             echo '{{\"status\":\"completed\",\"summary\":\"done\",\"cost\":{{\"usd\":0.1}}}}' > \"$R\""
        )
    }

    fn fan_call(n: usize) -> String {
        let items: Vec<String> = (1..=n).map(|i| format!("x{i}")).collect();
        format!(
            r#"{{"subagent_type":"rev","description":"d","prompt":"look","items":{},"run_in_background":true}}"#,
            json!(items)
        )
    }

    fn fan(ctx: &Arc<SubagentContext>, id: &str, input: &str) -> serde_json::Value {
        serde_json::from_str(&ctx.dispatch(id, input).expect("accepted")).expect("json")
    }

    fn statuses(out: &serde_json::Value) -> Vec<String> {
        out["spawned"]
            .as_array()
            .unwrap()
            .iter()
            .map(|s| s["status"].as_str().unwrap().to_string())
            .collect()
    }

    fn decisions(seen: &Mutex<Vec<SubagentNote>>, id: &str) -> Vec<Decision> {
        seen.lock()
            .unwrap()
            .iter()
            .filter_map(|n| match n {
                SubagentNote::Decision {
                    attempt_id,
                    decision,
                    ..
                } if attempt_id == id => Some(*decision),
                _ => None,
            })
            .collect()
    }

    fn count_notes(seen: &Mutex<Vec<SubagentNote>>, end: bool) -> usize {
        seen.lock()
            .unwrap()
            .iter()
            .filter(|n| {
                if end {
                    matches!(n, SubagentNote::End { .. })
                } else {
                    matches!(n, SubagentNote::Start { .. })
                }
            })
            .count()
    }

    /// The one round notice, and nothing after it.
    fn one_notice(ctx: &SubagentContext, head: &str) -> String {
        let done = notices(ctx, 1);
        assert_eq!(done.len(), 1, "{done:?}");
        assert!(done[0].starts_with(head), "{done:?}");
        std::thread::sleep(Duration::from_millis(300));
        assert!(ctx.background.take().is_empty(), "one notice per round");
        no_slots(ctx);
        done[0].clone()
    }

    fn refused_with(seen: &Mutex<Vec<SubagentNote>>, id: &str, reason: &str) {
        let got = decisions(seen, id);
        assert!(
            matches!(got.as_slice(), [d] if d.downgraded_to == Down::Refused && d.reason == reason),
            "{id}: {got:?}"
        );
    }

    fn limits(ctx: &mut Arc<SubagentContext>, active: usize, queue: usize) {
        Arc::get_mut(ctx).unwrap().background = Arc::new(Background::with_limits(active, queue));
    }

    /// T36: N=5, max_spawns=3 (all active): 3 start, 2 refused for budget, one notice.
    #[test]
    fn t36_fanout_partial_budget() {
        let f = Fixture::new("t36-fan", &fan_script(""));
        let (mut ctx, budget, seen) = budgeted(&f, with_spawns(3));
        limits(&mut ctx, 8, 4);
        let out = fan(&ctx, "fan", &fan_call(5));
        assert_eq!(out["round_id"], "fan");
        assert_eq!(statuses(&out), ["running"; 3]);
        assert_eq!(out["refused"].as_array().unwrap().len(), 2, "{out}");
        one_notice(
            &ctx,
            "Fan-out round fan (rev) finished: spawned=3 ok=3 failed=0 refused=2 proposed=0 cost=$0.30",
        );
        assert_eq!(budget.spent().spawns, 3);
        assert_eq!(count_notes(&seen, false), 3);
        for i in 3..5 {
            refused_with(&seen, &format!("fan#{i}"), "budget");
        }
    }

    /// T-ROUND: no notice while a member still runs; then exactly one.
    #[test]
    fn t_round_one_notice() {
        let f = Fixture::new(
            "tround",
            &fan_script(
                r#"case "$(cat "$P")" in *"Item 2/3"*) sleep 1;; *"Item 3/3"*) sleep 4;; esac"#,
            ),
        );
        let (ctx, _, seen) = budgeted(&f, with_spawns(5));
        assert_eq!(statuses(&fan(&ctx, "r", &fan_call(3))), ["running"; 3]);
        let deadline = Instant::now() + Duration::from_secs(60);
        while count_notes(&seen, true) < 2 && Instant::now() < deadline {
            std::thread::sleep(POLL);
        }
        assert_eq!(count_notes(&seen, true), 2);
        std::thread::sleep(Duration::from_millis(300)); // both ended members have dropped
        assert!(!ctx.background.has_done(), "a member pushed its own notice");
        let text = one_notice(
            &ctx,
            "Fan-out round r (rev) finished: spawned=3 ok=3 failed=0",
        );
        assert!(
            text.contains("### Item 3 (r#2): ok\n[subagent rev"),
            "{text}"
        );
    }

    /// T-ROUND-EXIT: ok, panic and refused-at-start members still give one notice.
    #[test]
    fn t_round_every_exit_one_notice() {
        let f = Fixture::new(
            "texit",
            &fan_script(r#"case "$(cat "$P")" in *"Item 2/3"*) sleep 30;; esac"#),
        );
        let (mut ctx, _, seen) = budgeted(&f, with_spawns(5));
        let bg = Arc::new(Background::with_limits(2, 1));
        let setup = Arc::get_mut(&mut ctx).unwrap();
        setup.background = Arc::clone(&bg);
        let sink = setup.on_note.take().unwrap();
        setup.on_note = Some(Arc::new(move |note| {
            match &note {
                // Member 0 ends ok, then STOP: member 1 is killed, member 2 is still queued.
                SubagentNote::End { call_id, .. } if call_id == "x#0" => bg.set_halted(true),
                SubagentNote::End { call_id, .. } if call_id == "x#1" => panic!("member 1"),
                _ => {}
            }
            sink(note)
        }));
        assert_eq!(
            statuses(&fan(&ctx, "x", &fan_call(3))),
            ["running", "running", "queued"]
        );
        let text = one_notice(
            &ctx,
            "Fan-out round x (rev) finished: spawned=3 ok=1 failed=1 refused=1 proposed=0 cost=unknown",
        );
        assert!(text.contains("### Item 2 (x#1): error\nx#1 panicked: member 1"));
        assert!(text.contains("### Item 3 (x#2): refused\ncancelled while queued"));
        refused_with(&seen, "x#2", "stop");
        ctx.background.set_halted(false);
    }

    #[test]
    fn t_round_thread_start_failure_reports_os_error_once() {
        let f = Fixture::new("tthreadfail", "exit 99");
        let (ctx, _, seen) = budgeted(&f, with_spawns(5));
        let mut slot = ctx.background.admit().unwrap();
        slot.round = Some((
            Arc::new(Round {
                id: "failed".into(),
                kind: "rev".into(),
                members: 1,
                state: Mutex::new((0, vec![None])),
            }),
            0,
        ));
        let os_error = || std::io::Error::from_raw_os_error(libc::EAGAIN);
        let _ = ctx
            .start_background_with("failed#0", parse_input(&fan_call(1)).unwrap(), slot, |_| {
                Err(os_error())
            })
            .unwrap_err();
        let text = one_notice(&ctx, "Fan-out round failed (rev) finished: spawned=1 ok=0 failed=1 refused=0 proposed=0 cost=unknown");
        assert!(text.contains("### Item 1 (failed#0): error"));
        assert_eq!(text.matches(&os_error().to_string()).count(), 1, "{text}");
        assert_eq!(count_notes(&seen, false), 0);
    }

    /// chela#1234: a member whose thread cannot start is listed as refused in the reply.
    #[test]
    fn t_fanout_start_failure_is_refused_in_the_reply() {
        let f = Fixture::new("tsf", &fan_script(""));
        let (mut ctx, _, _) = budgeted(&f, with_spawns(5));
        limits(&mut ctx, 8, 4);
        let parsed = parse_input(&fan_call(3)).unwrap();
        let out = ctx
            .fan_out_with("sf", &parsed, |ctx, id, input, slot| {
                if id == "sf#1" {
                    ctx.start_background_with(id, input, slot, |_| {
                        Err(std::io::Error::from_raw_os_error(libc::EAGAIN))
                    })
                } else {
                    ctx.start_background(id, input, slot)
                }
            })
            .unwrap();
        let out: serde_json::Value = serde_json::from_str(&out).unwrap();
        let ids: Vec<&str> = out["spawned"]
            .as_array()
            .unwrap()
            .iter()
            .map(|s| s["agent_id"].as_str().unwrap())
            .collect();
        assert_eq!(ids, ["sf#0", "sf#2"], "{out}");
        let refused = out["refused"].as_array().unwrap();
        assert_eq!(refused.len(), 1, "{out}");
        let reason = refused[0]["reason"].as_str().unwrap();
        assert_eq!(refused[0]["index"], 1);
        assert!(
            reason.contains("cannot start a background thread"),
            "{reason}"
        );
        assert!(
            reason.contains(&std::io::Error::from_raw_os_error(libc::EAGAIN).to_string()),
            "{reason}"
        );
        let text = one_notice(
            &ctx,
            "Fan-out round sf (rev) finished: spawned=3 ok=2 failed=1",
        );
        assert!(text.contains("### Item 2 (sf#1): error"), "{text}");
    }

    /// chela#1191: a panic in the start loop still ends the round with one notice.
    #[test]
    fn t_fanout_panic_in_start_loop_still_gives_one_notice() {
        let f = Fixture::new("tpf", &fan_script(""));
        let (mut ctx, _, _) = budgeted(&f, with_spawns(5));
        limits(&mut ctx, 8, 4);
        let parsed = parse_input(&fan_call(3)).unwrap();
        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            ctx.fan_out_with("pf", &parsed, |ctx, id, input, slot| {
                if id == "pf#1" {
                    panic!("start loop");
                }
                ctx.start_background(id, input, slot)
            })
        }));
        assert!(result.is_err());
        // Bounded wait: without the fix the round never completes and nothing arrives.
        let deadline = Instant::now() + Duration::from_secs(5);
        let mut done = Vec::new();
        while done.is_empty() && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(50));
            done = ctx.background.take();
        }
        assert_eq!(done.len(), 1, "{done:?}");
        assert!(
            done[0].starts_with("Fan-out round pf (rev) finished:"),
            "{done:?}"
        );
        assert!(done[0].contains("ok=1"), "{done:?}");
        assert_eq!(done[0].matches("never reported").count(), 2, "{done:?}");
        for (n, id) in [(2, "pf#1"), (3, "pf#2")] {
            let head = format!("### Item {n} ({id}): error\nthe subagent never reported");
            assert!(done[0].contains(&head), "{id}: {done:?}");
        }
        std::thread::sleep(Duration::from_millis(300));
        assert!(ctx.background.take().is_empty(), "one notice per round");
        no_slots(&ctx);
    }

    /// T-STOPMID: STOP after item 0 started: it is killed, the queued items are refused.
    #[test]
    fn t_stop_mid_fanout() {
        let f = Fixture::new("tstopmid", &fan_script("sleep 30"));
        let (mut ctx, budget, seen) = budgeted(&f, with_spawns(5));
        limits(&mut ctx, 1, 11);
        assert_eq!(
            statuses(&fan(&ctx, "s", &fan_call(3))),
            ["running", "queued", "queued"]
        );
        let deadline = Instant::now() + Duration::from_secs(60);
        while count_notes(&seen, false) < 1 && Instant::now() < deadline {
            std::thread::sleep(POLL);
        }
        ctx.background.set_halted(true);
        let text = one_notice(
            &ctx,
            "Fan-out round s (rev) finished: spawned=3 ok=0 failed=1 refused=2 proposed=0",
        );
        assert!(text.contains("stopped by a hard STOP file"), "{text}");
        for i in 1..3 {
            refused_with(&seen, &format!("s#{i}"), "stop");
        }
        assert_eq!(budget.spent().spawns, 1);
        assert_eq!(count_notes(&seen, false), 1);
        ctx.background.set_halted(false);
    }

    /// T-FANCAP: 2 slots left, N=4: items 0-1 spawn, items 2 and 3 are refused for cap.
    #[test]
    fn t_fanout_cap_refuses_rest() {
        let f = Fixture::new("tfancap", &fan_script(""));
        let (mut ctx, budget, seen) = budgeted(&f, with_spawns(5));
        limits(&mut ctx, 1, 1);
        let out = fan(&ctx, "c", &fan_call(4));
        assert_eq!(statuses(&out), ["running", "queued"]);
        let refused: Vec<_> = out["refused"]
            .as_array()
            .unwrap()
            .iter()
            .map(|r| r["index"].as_u64().unwrap())
            .collect();
        assert_eq!(refused, [2, 3]);
        for i in 2..4 {
            refused_with(&seen, &format!("c#{i}"), "cap");
        }
        one_notice(
            &ctx,
            "Fan-out round c (rev) finished: spawned=2 ok=2 failed=0 refused=2",
        );
        assert_eq!(budget.spent().spawns, 2);
    }

    /// T-FANPROP: unattended write-capable fan-out: one canonical single-call row per item,
    /// no round; replaying one row runs exactly one child.
    #[test]
    fn t_fanout_proposals_per_item() {
        let f = Fixture::new("tfanprop", &writes("done"));
        let (mut ctx, budget, seen) = budgeted(&f, with_spawns(3));
        let probe = proposal_probe(&mut ctx, true);
        limits(&mut ctx, 2, 0);
        let out = fan(&ctx, "p", &fan_call(2).replace("\"rev\"", "\"fork\""));
        assert_eq!(out["round_id"], serde_json::Value::Null);
        assert_eq!(out["proposed"].as_array().unwrap().len(), 2, "{out}");
        assert!(out["spawned"].as_array().unwrap().is_empty());
        let rows = probe.rows.lock().unwrap().clone();
        assert_eq!(rows.len(), 2);
        for (i, row) in rows.iter().enumerate() {
            let value: serde_json::Value = serde_json::from_str(row).unwrap();
            assert_eq!(&value.to_string(), row, "canonical");
            assert!(value.get("items").is_none(), "{row}");
            assert_eq!(value["run_in_background"], false);
            assert_eq!(
                value["prompt"],
                format!("look\n\n## Item {}/2\nx{}", i + 1, i + 1)
            );
        }
        no_slots(&ctx);
        assert!(!ctx.background.has_done());
        assert_eq!(budget.spent().spawns, 0);
        let replay = &ctx.attendance.as_ref().unwrap().replay;
        replay.grant("proposal-7".into(), &rows[0]);
        assert!(ctx
            .dispatch("proposal-7", &rows[0])
            .unwrap()
            .contains("done"));
        assert_eq!(count_notes(&seen, false), 1);
        assert_eq!(budget.spent().spawns, 1);
        assert_eq!(probe.rows.lock().unwrap().len(), 2);
    }

    /// T-FANCOST: the round cost is the exact sum, or unknown when any member's is.
    #[test]
    fn t_round_cost_sum() {
        let unknown = r#"if grep -q "Item 2/2" "$P"; then echo '{"status":"completed","summary":"done"}' > "$R"; exit 0; fi"#;
        for (tag, body, want) in [
            ("tcost-u", unknown, "cost=unknown"),
            ("tcost-e", "", "cost=$0.20"),
        ] {
            let f = Fixture::new(tag, &fan_script(body));
            let ctx = capped(&f, 4, 8);
            fan(&ctx, "k", &fan_call(2));
            let text = one_notice(&ctx, "Fan-out round k (rev) finished: spawned=2 ok=2");
            assert!(text.lines().next().unwrap().ends_with(want), "{text}");
        }
    }

    /// T-EMPTY′: bad `items` is an input error with exactly one invalid_input decision.
    #[test]
    fn t_fanout_input_bounds() {
        let bg = r#","run_in_background":true"#;
        for (tag, input) in [
            ("empty", fan_call(0)),
            ("thirteen", fan_call(13)),
            (
                "fg",
                fan_call(2).replace(bg, r#","run_in_background":false"#),
            ),
            ("omitted", fan_call(2).replace(bg, "")),
        ] {
            let f = Fixture::new(&format!("tbounds-{tag}"), "exit 99");
            let (ctx, budget, seen) = budgeted(&f, with_spawns(5));
            let error = ctx.dispatch("b", &input).unwrap_err().to_string();
            assert!(
                error.starts_with("invalid agent input: items"),
                "{tag}: {error}"
            );
            one_decision(&seen, Down::Refused, "invalid_input");
            assert_eq!(decisions(&seen, "b").len(), 1);
            assert_eq!(budget.spent().spawns, 0);
            no_slots(&ctx);
        }
        assert!(parse_input(&fan_call(MAX_FANOUT)).is_ok());
    }

    /// T-ONE: one item is a round of one with one notice.
    #[test]
    fn t_fanout_single() {
        let f = Fixture::new("tone", &fan_script(""));
        let (ctx, _, seen) = budgeted(&f, with_spawns(2));
        let out = fan(&ctx, "one", &fan_call(1));
        assert_eq!(out["round_id"], "one");
        assert_eq!(out["spawned"][0]["agent_id"], "one#0");
        let text = one_notice(
            &ctx,
            "Fan-out round one (rev) finished: spawned=1 ok=1 failed=0 refused=0 proposed=0 cost=$0.10",
        );
        assert!(text.contains("### Item 1 (one#0): ok"), "{text}");
        assert_eq!(decisions(&seen, "one#0").len(), 1);
    }

    /// chela#1041: the refusal names the real remedy; removing the file no longer is one.
    #[test]
    fn hard_stop_msg_names_the_remedy() {
        assert_eq!(
            HARD_STOP_MSG,
            "proactive_hard_stop: a hard STOP is in force; background agents stay stopped until \
             the operator runs /proactive resume with no hard STOP file present, or restarts chela"
        );
    }

    // --- BUX-4 chela#759 AGENT-PROGRESS-DISPLAY-ONLY ---

    /// B-S3: one write of three `tool_call` lines and a `message` is folded whole (main
    /// stopped at the first line): `(3, last name)`.
    /// chela#512 r592a2: the progress scan reads the child's events log through `ChildLine`;
    /// a tool name the final write masked is withheld whole.
    #[test]
    fn p51_progress_tool_name_the_final_write_masked_is_withheld() {
        let dir = std::env::temp_dir().join(format!("chela-p51-progress-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("dir");
        let log = dir.join("events-a-a-20261227T000000-78.jsonl");
        let line = r#"{"agent":"a","type":"tool_call","name":"[REDACTED:square-token]SyAb"}"#;
        std::fs::write(&log, format!("{line}\n")).expect("log");
        let mut progress = Progress::new("a", std::time::SystemTime::now());
        assert_eq!(
            progress.advance(&dir, 78),
            Some((1, Some("[REDACTED:child-output]".to_string())))
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn progress_counts_every_tool_call_in_one_chunk() {
        let dir = std::env::temp_dir().join(format!("chela-759-progress-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("dir");
        let log = dir.join("events-a-a-20261211T000000-77.jsonl");
        let lines = [
            r#"{"agent":"a","type":"tool_call","name":"bash"}"#,
            r#"{"agent":"a","type":"tool_call","name":"grep"}"#,
            r#"{"agent":"a","type":"tool_call","name":"read_file"}"#,
            r#"{"agent":"a","type":"message","text":"x"}"#,
        ];
        std::fs::write(&log, format!("{}\n", lines.join("\n"))).expect("log");
        let mut progress = Progress::new("a", std::time::SystemTime::now());
        assert_eq!(
            progress.advance(&dir, 77),
            Some((3, Some("read_file".to_string())))
        );
        assert_eq!(progress.advance(&dir, 77), None, "nothing new");
        let mut more = std::fs::OpenOptions::new()
            .append(true)
            .open(&log)
            .expect("open");
        std::io::Write::write_all(&mut more, b"{\"agent\":\"a\",\"type\":\"heartbeat\"}\n")
            .expect("w");
        assert_eq!(
            progress.advance(&dir, 77),
            None,
            "a heartbeat is not progress"
        );
        std::io::Write::write_all(&mut more, b"{\"agent\":\"a\",\"type\":\"tool_result\"}\n")
            .expect("w");
        assert_eq!(
            progress.advance(&dir, 77),
            Some((3, Some("read_file".to_string())))
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn f212_final_progress_drains_all_chunks_after_last_poll() {
        let scratch = Scratch::new().unwrap();
        let log = scratch.0.join("events-a-a-stamp-77.jsonl");
        let record = "{\"agent\":\"a\",\"type\":\"tool_call\",\"name\":\"read_file\"}\n";
        std::fs::write(&log, record).unwrap();
        let mut progress = Progress::new("a", SystemTime::now());
        assert_eq!(progress.advance(&scratch.0, 77).unwrap().0, 1);

        let count = (256 * 1024) / record.len() + 10;
        let mut file = std::fs::OpenOptions::new().append(true).open(&log).unwrap();
        use std::io::Write;
        file.write_all(record.repeat(count).as_bytes()).unwrap();
        writeln!(
            file,
            "{{\"agent\":\"a\",\"type\":\"tool_call\",\"name\":\"{}\"}}",
            "x".repeat(256 * 1024)
        )
        .unwrap();
        writeln!(
            file,
            "{{\"agent\":\"a\",\"type\":\"tool_call\",\"name\":\"last\"}}"
        )
        .unwrap();
        drop(file);

        assert_eq!(
            progress.finish(&scratch.0, 77),
            Some((count + 2, Some("last".to_owned())))
        );
        assert_eq!(progress.finish(&scratch.0, 77), None);
    }

    #[test]
    fn f212_final_progress_ignores_appends_after_snapshot() {
        let (send, receive) = std::sync::mpsc::channel();
        let scan = std::thread::spawn(move || {
            let scratch = Scratch::new().unwrap();
            let log = scratch.0.join("events-a-a-stamp-77.jsonl");
            let before = "{\"agent\":\"a\",\"type\":\"tool_call\",\"name\":\"before\"}\n";
            let after = b"{\"agent\":\"a\",\"type\":\"tool_call\",\"name\":\"after\"}\n";
            let count = 256 * 1024 / before.len() + 2;
            std::fs::write(&log, before.repeat(count)).unwrap();
            let _lock = crate::SEAM_LOCK
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            let thread = std::thread::current().id();
            chela_policy::process_registry::set_seam_for_tests(Some(Box::new(move |point| {
                if point == "subagent-progress-after-snapshot"
                    && std::thread::current().id() == thread
                {
                    use std::io::Write;
                    // A single fixed-size append; no writer survives the hook.
                    std::fs::OpenOptions::new()
                        .append(true)
                        .open(&log)
                        .unwrap()
                        .write_all(after)
                        .unwrap();
                }
            })));
            let hook = SeamPanicHook;
            let mut progress = Progress::new("a", SystemTime::now());
            let final_count = progress.finish(&scratch.0, 77);
            drop(hook);
            let next_count = progress.advance(&scratch.0, 77);
            send.send((count, final_count, next_count)).unwrap();
        });
        let (count, final_count, next_count) = receive
            .recv_timeout(Duration::from_secs(10))
            .expect("final scan did not complete within the deadline");
        scan.join().unwrap();
        assert_eq!(final_count, Some((count, Some("before".to_owned()))));
        assert_eq!(next_count, Some((count + 1, Some("after".to_owned()))));
    }

    #[test]
    fn f212_progress_rejects_wrong_dispatch_identity() {
        let scratch = Scratch::new().unwrap();
        let log = scratch.0.join("events-a-a-stamp-77.jsonl");
        std::fs::write(
            &log,
            "{\"agent\":\"another-dispatch\",\"pid\":77,\"type\":\"tool_call\"}\n",
        )
        .unwrap();
        let mut progress = Progress::new("a", SystemTime::now());
        assert_eq!(progress.advance(&scratch.0, 77), None, "wrong dispatch");
        let mut more = std::fs::OpenOptions::new().append(true).open(log).unwrap();
        use std::io::Write;
        for (event, case) in [
            (r#"{"type":"message"}"#, "missing dispatch"),
            (r#"{"agent":"a","pid":78,"type":"message"}"#, "wrong pid"),
            (
                r#"{"agent":"a","pid":null,"type":"message"}"#,
                "invalid pid",
            ),
        ] {
            writeln!(more, "{event}").unwrap();
            assert_eq!(progress.advance(&scratch.0, 77), None, "{case}");
        }
        for event in [
            r#"{"agent":"a","pid":77,"type":"message"}"#,
            r#"{"agent":"a","type":"message"}"#,
        ] {
            writeln!(more, "{event}").unwrap();
            assert_eq!(progress.advance(&scratch.0, 77), Some((0, None)));
        }
    }

    #[test]
    fn f189_progress_discards_an_oversized_record_and_resumes_at_the_next_line() {
        let scratch = Scratch::new().unwrap();
        let log = scratch.0.join("events-a-a-stamp-77.jsonl");
        let mut input = b"{\"agent\":\"a\",\"type\":\"message\",\"text\":\"".to_vec();
        input.extend(std::iter::repeat_n(b'x', 256 * 1024));
        input.extend_from_slice(b"\"}\n");
        std::fs::write(&log, input).unwrap();
        let mut progress = Progress::new("a", SystemTime::now());
        assert_eq!(progress.advance(&scratch.0, 77), None);
        assert_eq!(
            progress.advance(&scratch.0, 77),
            None,
            "oversized line completed without progress"
        );
        let mut more = std::fs::OpenOptions::new().append(true).open(log).unwrap();
        std::io::Write::write_all(&mut more, b"{\"agent\":\"a\",\"type\":\"turn_end\"}\n").unwrap();
        assert_eq!(progress.advance(&scratch.0, 77), Some((0, None)));
    }

    /// The hook's events, and each note it drained with the index of its `Note` event.
    #[derive(Default)]
    struct Rec {
        events: Vec<ChildEvent>,
        notes: Vec<(usize, String)>,
    }

    type Seen = Arc<Mutex<Rec>>;

    fn recording(bg: &Background) -> Seen {
        let seen: Seen = Arc::default();
        let (s, inbox) = (Arc::clone(&seen), NoteInbox::default());
        let queue = Arc::clone(&inbox);
        bg.set_on_display(
            Arc::new(move |e| {
                let mut rec = s.lock().unwrap();
                let at = rec.events.len();
                if matches!(e, ChildEvent::Note) {
                    let lines = std::mem::take(&mut *queue.lock().unwrap());
                    rec.notes.extend(lines.into_iter().map(|l| (at, l)));
                }
                rec.events.push(e);
            }),
            inbox,
        );
        seen
    }

    fn dones(seen: &Seen) -> Vec<ChildDone> {
        let rec = seen.lock().unwrap();
        rec.events
            .iter()
            .filter_map(|e| match e {
                ChildEvent::Done(d) => Some(d.clone()),
                ChildEvent::Changed | ChildEvent::Note => None,
            })
            .collect()
    }

    /// chela#65 item 8b: every built-in tool name maps to its documented kind; an unknown
    /// or MCP-style name never comes back verbatim.
    #[test]
    fn tool_kind_maps_builtins_and_never_echoes_a_name() {
        let table = [
            ("read_file", "read"),
            ("read_files", "read"),
            ("content_peek", "read"),
            ("content_load", "read"),
            ("grep_search", "search"),
            ("glob_search", "search"),
            ("edit_file", "edit"),
            ("write_file", "edit"),
            ("content_store", "edit"),
            ("bash", "command"),
            ("http_fetch", "web"),
            ("web_search", "web"),
            ("x_search", "web"),
            ("mcp__canary_srv__canary_tool", "connector"),
            ("canary_unknown_tool", "other"),
            ("agent", "other"),
            ("", "other"),
        ];
        for (name, kind) in table {
            assert_eq!(tool_kind(name), kind, "{name}");
        }
        for name in ["mcp__canary_srv__canary_tool", "canary_unknown_tool"] {
            assert_ne!(tool_kind(name), name);
        }
    }

    /// chela#65 item 8b: 20 updates inside the interval give one sample; one after the
    /// interval gives another; none once the child ended or for an unknown id.
    #[test]
    fn child_progress_is_throttled_to_one_per_interval() {
        let bg = Background::default();
        bg.child_start("t", "rev", false);
        let t0 = Instant::now();
        let mut due = Vec::new();
        for n in 1..=20usize {
            let at = t0 + Duration::from_millis(90 * n as u64);
            if let Some(p) = bg.child_tools_at("t", n, Some("grep_search".into()), at) {
                due.push(p);
            }
        }
        assert_eq!(due.len(), 1, "{due:?}");
        assert_eq!((due[0].tools, due[0].last_tool_kind), (1, "search"));
        let later = bg
            .child_tools_at(
                "t",
                21,
                Some("bash".into()),
                t0 + Duration::from_millis(1800 + 2000),
            )
            .expect("one after the interval");
        assert_eq!((later.tools, later.last_tool_kind), (21, "command"));
        let same = bg.child_tools_at("t", 21, None, t0 + Duration::from_secs(60));
        assert!(same.is_none(), "an unchanged state is not re-sent");
        bg.child_end("t", "ok", Duration::from_secs(1), None);
        assert!(bg
            .child_tools_at("t", 22, None, t0 + Duration::from_secs(120))
            .is_none());
        assert!(bg
            .child_tools_at("nope", 1, None, t0 + Duration::from_secs(120))
            .is_none());
    }

    /// B-S1: start two, progress one, end it: one entry left, one `Done` with the count.
    #[test]
    fn children_track_start_progress_end() {
        let bg = Background::default();
        let seen = recording(&bg);
        bg.child_start("a", "rev", false);
        bg.child_start("b", "sec", true);
        bg.child_tools("a", 3, Some("grep".into()));
        bg.child_tools("a", 3, None);
        let kids = bg.children();
        assert_eq!(kids.len(), 2);
        assert_eq!(
            (kids[0].tools, kids[0].last_tool.as_deref()),
            (3, Some("grep"))
        );
        bg.child_end("a", "ok", Duration::from_secs(2), Some(0.5));
        bg.child_end("a", "ok", Duration::from_secs(2), None);
        bg.child_tools("gone", 9, None);
        let kids = bg.children();
        assert_eq!(kids.len(), 1);
        assert!(kids[0].background && kids[0].label == "sec");
        let done = dones(&seen);
        assert_eq!(done.len(), 1, "one Done per end");
        assert_eq!(
            (done[0].tools, done[0].status, done[0].cost),
            (3, "ok", Some(0.5))
        );
        let changed = seen
            .lock()
            .unwrap()
            .events
            .iter()
            .filter(|e| matches!(e, ChildEvent::Changed))
            .count();
        assert_eq!(changed, 3, "two starts and one real change");
        // The tray, `/bg` and the wake state are untouched.
        assert!(bg.snapshot().is_empty() && !bg.outstanding());
    }

    /// R4 S1: a run that panics after `child_start` (in a worker thread, as the
    /// background and `dispatch_all` arms see it) leaves no live row: one `error` Done.
    #[test]
    fn a_child_panicking_after_start_leaves_no_live_row() {
        let bg = Arc::new(Background::default());
        let seen = recording(&bg);
        let worker = Arc::clone(&bg);
        let joined = std::thread::spawn(move || {
            worker.child_start("pk", "rev", true);
            let _live = LiveRow(&worker, "pk", Instant::now());
            assert_eq!(worker.children().len(), 1);
            panic!("child run broke after start");
        })
        .join();
        assert!(joined.is_err());
        assert!(bg.children().is_empty(), "row unpinned");
        let done = dones(&seen);
        assert_eq!(done.len(), 1);
        assert_eq!((done[0].label.as_str(), done[0].status), ("rev", "error"));
        // A normal end first: the guard then changes nothing.
        bg.child_start("ok", "sec", false);
        let live = LiveRow(&bg, "ok", Instant::now());
        bg.child_end("ok", "ok", Duration::ZERO, None);
        drop(live);
        assert_eq!(dones(&seen).len(), 2);
    }

    /// B-S2: a panicking hook is caught: the child still ends, its result is unchanged,
    /// and row updates stop. S1 (chela#1360): the failure note is delivered at once, so
    /// the hook sees one extra Note before it is permanently disabled.
    #[test]
    fn a_panicking_display_hook_changes_nothing() {
        let f = Fixture::new("hookpanic", &writes("fine"));
        let plain = f.ctx().run_blocking("c", CALL).expect("ok");
        let ctx = f.ctx();
        let calls = Arc::new(AtomicU64::new(0));
        let c = Arc::clone(&calls);
        let inbox = NoteInbox::default();
        let hook: ChildHook = Arc::new(move |_| {
            c.fetch_add(1, Ordering::SeqCst);
            panic!("display broke");
        });
        ctx.background.set_on_display(hook, Arc::clone(&inbox));
        let out = ctx.run_blocking("c", CALL).expect("ok");
        let norm = |t: &str| {
            regex::Regex::new(r"· log \S+|\d+\.\d+s")
                .unwrap()
                .replace_all(t, "")
                .to_string()
        };
        assert_eq!(norm(&out), norm(&plain));
        // S1: Changed panics, then the immediate Note delivery panics too; nothing after.
        assert_eq!(calls.load(Ordering::SeqCst), 2);
        assert!(ctx.background.display_failed() && ctx.background.children().is_empty());
        assert_eq!(*inbox.lock().unwrap(), [DISPLAY_FAILED_NOTE]);
    }

    /// R2 I2 (b): the first hook panic queues ONE warning on the safe path and the rows
    /// stop (no children shown while one is live); later notes are still queued for the
    /// renderer, in order, never raw stderr (which would land under pinned rows).
    #[test]
    fn a_failed_display_hook_warns_once_then_shows_no_rows() {
        let bg = Background::default();
        let (calls, inbox) = (Arc::new(AtomicU64::new(0)), NoteInbox::default());
        let c = Arc::clone(&calls);
        let hook: ChildHook = Arc::new(move |_| {
            c.fetch_add(1, Ordering::SeqCst);
            panic!("display broke");
        });
        bg.set_on_display(hook, Arc::clone(&inbox));
        bg.child_start("hp-a", "rev", true);
        bg.child_start("hp-b", "sec", false);
        bg.log("[agents] hp later one".into());
        bg.child_tools("hp-a", 2, Some("grep".into()));
        bg.log("[agents] hp later two".into());
        // S1 (chela#1360): the first Changed panic sets display_failed; the Note arm
        // must still reach the hook (it only drains the queue), so the failure note
        // and each later logged note call it too. Row updates stay dropped.
        assert_eq!(
            calls.load(Ordering::SeqCst),
            4,
            "Changed stops; each Note still reaches the hook"
        );
        assert!(bg.display_failed());
        assert!(bg.children().is_empty(), "no rows once failed");
        let want = [
            DISPLAY_FAILED_NOTE,
            "[agents] hp later one",
            "[agents] hp later two",
        ];
        assert_eq!(*inbox.lock().unwrap(), want);
        assert!(!test_logs().iter().any(|l| l.contains("hp later")));
    }

    /// S1 (chela#1360): a note queued after the display hook failed is delivered on the
    /// spot, not left for an unrelated renderer drain (which may never come on Ctrl-C or
    /// exit). The Note arm is panic-safe; only row updates stop.
    #[test]
    fn a_note_after_a_failed_hook_is_delivered_now() {
        let bg = Background::default();
        let delivered = Arc::new(Mutex::new(Vec::new()));
        let d = Arc::clone(&delivered);
        let hook: ChildHook = Arc::new(move |e| {
            if matches!(e, ChildEvent::Note) {
                d.lock().unwrap().push("note");
            } else {
                panic!("display broke on a row update");
            }
        });
        let inbox = NoteInbox::default();
        bg.set_on_display(hook, Arc::clone(&inbox));
        // A row update panics: display_failed is set and the failure note is delivered now.
        bg.child_start("n1", "rev", false);
        assert!(bg.display_failed());
        assert_eq!(
            delivered.lock().unwrap().len(),
            1,
            "the failure note reached the hook now"
        );
        // A later note is delivered as it is queued, with no separate drain.
        bg.log("[agents] n1 after failure".into());
        assert_eq!(
            delivered.lock().unwrap().len(),
            2,
            "the later note reached the hook now"
        );
        let want = [DISPLAY_FAILED_NOTE, "[agents] n1 after failure"];
        assert_eq!(
            *inbox.lock().unwrap(),
            want,
            "exactly one failure note, then the log"
        );
    }

    /// R2 I2 (c): with a display, the credit-stop lines (logged after the state lock is
    /// released) and the spawn-time lines are queued notes, not raw stderr.
    #[test]
    fn credit_stop_lines_take_the_note_path() {
        let bg = Background::default();
        let seen = recording(&bg);
        let stop = || {
            ToolError::child_credit_status_unknown()
                .credit_stop()
                .unwrap()
        };
        bg.finish("np-first".into(), Err(stop()));
        bg.finish("np-second".into(), Err(stop()));
        assert!(bg.take_credit_stop().is_some());
        let rec = seen.lock().unwrap();
        let lines: Vec<&str> = rec.notes.iter().map(|n| n.1.as_str()).collect();
        assert_eq!(
            lines,
            [
                "[agents] background agent np-first hit a credit stop",
                "[agents] background agent np-second credit stop dropped: child_credit_status_unknown (one already pending)",
                "[agents] credit stop from background agent np-first applied",
            ]
        );
        assert!(!test_logs().iter().any(|l| l.contains("np-")));
    }

    /// R1/R2 I2: with a display hook, each run_child diagnostic is a queued `Note` (the
    /// renderer's note path, above the rows), never raw stderr, while the child is still
    /// live (before its `Done`); the floor note where main prints it (after the spawn).
    #[test]
    fn child_diagnostics_take_the_note_path() {
        let notes_before_done = |seen: &Seen, needle: &str| {
            let rec = seen.lock().unwrap();
            let events = &rec.events;
            let note = rec
                .notes
                .iter()
                .find(|(_, l)| l.contains(needle))
                .map(|n| n.0);
            let done = events.iter().position(|e| matches!(e, ChildEvent::Done(_)));
            assert!(note.is_some() && done.is_some(), "{events:?}");
            (
                note.unwrap(),
                done.unwrap(),
                events.iter().position(|e| matches!(e, ChildEvent::Changed)),
            )
        };
        let raw = |needle: &str| test_logs().iter().any(|l| l.contains(needle));
        // The timeout floor (a unique floor: TEST_LOG is process-global).
        let f = Fixture::new("note-floor", &writes("fine"));
        let mut ctx = f.ctx();
        ctx.caller_timeout_floor = Duration::from_secs(97);
        let seen = recording(&ctx.background);
        let mut input: serde_json::Value = serde_json::from_str(CALL).unwrap();
        input["timeout_secs"] = json!(3);
        ctx.run_blocking("c", &input.to_string()).expect("ok");
        let floor = "timeout_secs 3 raised to floor 97";
        let (note, done, changed) = notes_before_done(&seen, floor);
        assert!(
            changed.expect("pinned") < note && note < done,
            "after the spawn"
        );
        assert!(!raw(floor), "not raw stderr");
        // Default-off parity: a failed spawn prints no floor note, as on main.
        let mut ctx = f.ctx();
        ctx.caller_timeout_floor = Duration::from_secs(96);
        ctx.chela_bin = f.dir.join("does-not-exist");
        let seen = recording(&ctx.background);
        input["timeout_secs"] = json!(4);
        let _ = ctx
            .run_blocking("c", &input.to_string())
            .expect_err("no binary");
        // Only the spawn refusal itself is noted ([agents], chela#114 A1), never the floor.
        let notes = &seen.lock().unwrap().notes;
        assert!(
            notes
                .iter()
                .all(|(_, l)| l.starts_with("[agents] cannot start")),
            "{notes:?}"
        );
        let mut ctx = f.ctx();
        ctx.caller_timeout_floor = Duration::from_secs(95);
        ctx.chela_bin = f.dir.join("does-not-exist");
        let _ = ctx
            .run_blocking("c", &input.to_string())
            .expect_err("no binary");
        assert!(!raw("raised to floor 95"), "no hook: nothing raw either");
        // An unreadable result.json.
        let f = Fixture::new(
            "note-unreadable",
            r#"
            while [ $# -gt 0 ]; do [ "$1" = --result ] && R="$2"; shift; done
            mkdir "$R""#,
        );
        let ctx = f.ctx();
        let seen = recording(&ctx.background);
        let _ = ctx.run_blocking("c", CALL).expect_err("unreadable");
        let dir = f.dir.display().to_string();
        let (note, done, _) = notes_before_done(&seen, "unreadable: IsADirectory");
        assert!(note < done);
        assert!(!test_logs()
            .iter()
            .any(|l| l.contains(&dir) && l.contains("child result")));
        // No readable exit reason (no result, no events log).
        let f = Fixture::new("note-noreason", "exit 3");
        let ctx = f.ctx();
        let seen = recording(&ctx.background);
        let error = ctx.run_blocking("c", CALL).expect_err("exit 3");
        assert!(error.credit_stop().is_some(), "{error}");
        let (note, done, _) = notes_before_done(&seen, "no readable exit reason");
        assert!(note < done);
        // Without a hook the same line is raw stderr, unchanged.
        let f = Fixture::new("note-nohook", "exit 3");
        let _ = f.ctx().run_blocking("c", CALL).expect_err("exit 3");
        assert!(raw("no readable exit reason"));
    }

    /// R1: a child that logs its tool calls and exits between two scans still finishes with
    /// its full count (one last scan before `child_end`).
    #[test]
    fn finish_line_counts_tools_logged_just_before_exit() {
        let f = Fixture::new(
            "final-scan",
            &logging(&format!(
                "sleep 0.05\nfor i in 1 2 3; do echo '{{\"agent\":\"'\"$CHELA_AGENT_ID\"'\",\"type\":\"tool_call\",\"name\":\"grep\"}}' >> \"$L\"; done\n{}",
                writes("done")
            )),
        );
        let ctx = f.ctx();
        let seen = recording(&ctx.background);
        ctx.run_blocking("c", CALL).expect("ok");
        let done = dones(&seen);
        assert_eq!(done.len(), 1);
        assert_eq!(done[0].tools, 3, "{done:?}");
    }

    /// Children that log `$N` tool calls (by their call id), then wait for `go`; `c` exits 1.
    fn three_children() -> Fixture {
        Fixture::new(
            "three",
            &logging(&format!(
                "case \"$CHELA_PARENT_CALL_ID\" in a*) N=2;; b*) N=3;; *) N=4;; esac\n\
                 i=0; while [ $i -lt $N ]; do echo '{{\"agent\":\"'\"$CHELA_AGENT_ID\"'\",\"type\":\"tool_call\",\"name\":\"read_file\"}}' >> \"$L\"; i=$((i+1)); done\n\
                 while [ ! -f \"$(dirname \"$0\")/go\" ]; do sleep 0.05; done\n{}\n\
                 case \"$CHELA_PARENT_CALL_ID\" in c*) exit 1;; esac",
                writes("done")
            )),
        )
    }

    fn wait_counts(bg: &Background, want: &[usize]) -> Vec<usize> {
        let deadline = Instant::now() + Duration::from_secs(5);
        loop {
            let mut counts: Vec<usize> = bg.children().iter().map(|c| c.tools).collect();
            counts.sort_unstable();
            if counts == want || Instant::now() >= deadline {
                return counts;
            }
            std::thread::sleep(Duration::from_millis(20));
        }
    }

    fn round(f: &Fixture, hook: bool) -> (Vec<String>, Option<Seen>) {
        let _ = std::fs::remove_file(f.dir.join("go"));
        let ctx = ctx_arc(f);
        let seen = hook.then(|| recording(&ctx.background));
        let go = f.dir.join("go");
        let counts = std::thread::scope(|scope| {
            let watcher = scope.spawn(|| {
                let counts = wait_counts(&ctx.background, &[2, 3, 4]);
                std::fs::write(&go, "").expect("go");
                counts
            });
            let calls: Vec<_> = ["a", "b", "c"].iter().map(|id| call_for(id, "")).collect();
            let results = ctx.dispatch_all(&calls);
            (watcher.join().expect("watcher"), results)
        });
        assert_eq!(counts.0, [2, 3, 4], "all three were live mid-run");
        let norm = regex::Regex::new(r"· log \S+|\d+(\.\d+)?s\b").unwrap();
        let results = counts
            .1
            .iter()
            .map(|r| match r {
                Ok(t) => format!("ok {}", norm.replace_all(t, "")),
                Err(e) => format!("err {}", norm.replace_all(&e.to_string(), "")),
            })
            .collect();
        assert!(ctx.background.children().is_empty());
        (results, seen)
    }

    /// T-A1 (#759 AC1) and T-A2 (AC2): three parallel foreground children are all live
    /// mid-run, then exactly three `Done` with their counts and statuses; the results are
    /// identical with the hook installed or not.
    #[test]
    fn parallel_children_are_live_and_results_unchanged() {
        let f = three_children();
        let (with_hook, seen) = round(&f, true);
        let (without, _) = round(&f, false);
        assert_eq!(with_hook, without);
        let seen = seen.expect("hook");
        let mut done: Vec<(usize, &str)> =
            dones(&seen).iter().map(|d| (d.tools, d.status)).collect();
        done.sort_unstable();
        assert_eq!(done, [(2, "ok"), (3, "ok"), (4, "error")]);
        assert!(seen.lock().unwrap().events.len() > 3, "the hook really ran");
    }

    /// T-A2: a background fan-out round of three gives one notice, with or without the hook.
    #[test]
    fn fan_out_round_wakes_once_with_the_hook() {
        let f = Fixture::new("fanhook", &writes("item"));
        let run = |hook: bool| {
            let ctx = ctx_arc(&f);
            let seen = hook.then(|| recording(&ctx.background));
            let extra = r#","items":["x","y","z"],"run_in_background":true"#;
            ctx.dispatch("fan", &call_for("fan", extra).2)
                .expect("started");
            let deadline = Instant::now() + Duration::from_secs(30);
            while ctx.background.outstanding()
                && !ctx.background.has_done()
                && Instant::now() < deadline
            {
                ctx.background.wait(Duration::from_millis(200));
            }
            while ctx.background.children().len() + ctx.background.snapshot().len() > 0
                && Instant::now() < deadline
            {
                std::thread::sleep(Duration::from_millis(20));
            }
            let notices = ctx.background.take();
            let norm = regex::Regex::new(r"· log \S+|\d+(\.\d+)?s\b").unwrap();
            let notices: Vec<String> = notices
                .iter()
                .map(|n| norm.replace_all(n, "").to_string())
                .collect();
            (notices, seen.map(|s| dones(&s).len()))
        };
        let (on, done) = run(true);
        let (off, _) = run(false);
        assert_eq!(on.len(), 1, "{on:?}");
        assert_eq!(on, off);
        assert_eq!(done, Some(3));
    }

    // ---- chela#43 P3-d1: `run_granted` (typed in-process outcome, supervisor grant,
    // per-call cancel) ----

    /// The `--tools` value of the child's last argv (`None` when the flag was not passed).
    fn child_tools(f: &Fixture) -> Option<String> {
        f.argv0()
            .windows(2)
            .find(|w| w[0] == "--tools")
            .map(|w| w[1].clone())
    }

    fn tool_set(tools: Option<String>) -> BTreeSet<String> {
        tools
            .unwrap_or_default()
            .split(',')
            .filter(|t| !t.is_empty())
            .map(str::to_owned)
            .collect()
    }

    /// chela#43 P3-d1 (I2, one grant one carve): `run_granted` never calls
    /// `ceiling.admit`. The task guard has no allowance left after the supervisor's one
    /// admit, so a second admit inside would refuse with `BudgetExhausted`; the child
    /// still runs, its `--tools` is exactly `allowed_for(def, grant.tools())`, and the
    /// single carve is charged once.
    #[test]
    fn run_granted_uses_the_grant_and_never_admits() {
        use chela_context::paid_budget::{BudgetLedger, TaskGuard};
        let tmp = tempfile::tempdir().expect("tempdir");
        let ledger = BudgetLedger::new(tmp.path().join("chela-p3d1-i2.db"), 1_000_000);
        let guard = Arc::new(TaskGuard::new(ledger, None, Some(100)));
        let f = Fixture::new("grant-i2", &writes("done"));
        let mut ctx = f.ctx();
        ctx.ceiling = fixture_ceiling(&f.dir, |_| {})
            .with_budget(Arc::clone(&guard), 1.0)
            .0;
        let input: AgentInput = serde_json::from_str(CALL).expect("input");
        let def = ctx.registry.resolve("rev").expect("rev def");
        let grant = ctx
            .ceiling
            .admit(&Request::default())
            .expect("the supervisor's one admit");
        assert_eq!(
            guard.remaining(),
            Some(0),
            "the one admit carved the whole allowance"
        );
        let expected = allowed_for(def, grant.tools()).0;
        let out = ctx.run_granted(
            "ledger-i2",
            input,
            grant,
            CancellationToken::new(),
            None,
            None,
        );
        let result = match out {
            InprocOutcome::Ran(result) => result,
            other => panic!("expected Ran(Completed), got {other:?}"),
        };
        assert_eq!(result.status, WorkerStatus::Completed, "{result:?}");
        assert_eq!(result.summary, "done", "{result:?}");
        assert!(expected.contains("read_file"), "{expected:?}");
        assert_eq!(
            tool_set(child_tools(&f)),
            expected,
            "the child's --tools is allowed_for(def, grant.tools())"
        );
        assert_eq!(
            guard.remaining(),
            Some(0),
            "one carve charged once (a second admit would have carved again or refused)"
        );
    }

    /// R0 §4 / P3-d1 parity: the same definition through the `agent` path (`run_blocking`,
    /// the parent ceiling) and the ledger path (`run_granted`, a narrow grant admitted for
    /// the same tools) gives the child the same `--tools`. The grant is narrower than the
    /// parent's tools, so using `Request::default()` instead of the grant would show.
    #[test]
    fn ledger_and_agent_paths_same_tools_for_def() {
        for def in ["rev", "fork"] {
            let call = CALL.replace("\"rev\"", &format!("\"{def}\""));
            // Agent path: the parent ceiling exposes only `read_file`.
            let agent_f = Fixture::new(&format!("parity-agent-{def}"), &writes("agent"));
            let mut agent_ctx = agent_f.ctx();
            agent_ctx.ceiling = fixture_ceiling(&agent_f.dir, |c| {
                c.tools = ["read_file".to_string()].into();
            });
            agent_ctx
                .run_blocking(&format!("agent-{def}"), &call)
                .expect("agent path runs");

            // Ledger path: the parent ceiling exposes `bash` too, but the supervisor's
            // grant only asked for `read_file`.
            let ledger_f = Fixture::new(&format!("parity-ledger-{def}"), &writes("ledger"));
            let ledger_ctx = ledger_f.ctx();
            let grant = ledger_ctx
                .ceiling
                .admit(&Request {
                    tools: Some(vec!["read_file".to_string()]),
                    ..Request::default()
                })
                .expect("admit the narrower grant");
            let input: AgentInput = serde_json::from_str(&call).expect("input");
            let out = ledger_ctx.run_granted(
                &format!("ledger-{def}"),
                input,
                grant,
                CancellationToken::new(),
                None,
                None,
            );
            assert!(
                matches!(out, InprocOutcome::Ran(_)),
                "{def}: expected Ran, got {out:?}"
            );

            let agent_tools = child_tools(&agent_f);
            let ledger_tools = child_tools(&ledger_f);
            assert_eq!(agent_tools, ledger_tools, "{def}: same --tools");
            assert_eq!(
                tool_set(ledger_tools),
                BTreeSet::from(["read_file".to_string()]),
                "{def}: the grant narrowed the child's tools"
            );
        }
    }

    /// chela#43 P3-d1 typed outcome (L14 basis): an unattended write-capable child at
    /// `run_granted`'s gate is `Proposed(id)` and never spawned.
    #[test]
    fn run_granted_unattended_write_capable_is_proposed_and_never_spawns() {
        let f = Fixture::new("grant-proposal", "exit 99");
        let mut ctx = Arc::new(f.ctx());
        let probe = proposal_probe(&mut ctx, true);
        let input: AgentInput = serde_json::from_str(&write_call(false)).expect("input");
        let grant = ctx.ceiling.admit(&Request::default()).expect("grant");
        let before = SUBAGENT_SPAWNS.with(std::cell::Cell::get);
        let out = ctx.run_granted(
            "ledger-proposal",
            input,
            grant,
            CancellationToken::new(),
            None,
            None,
        );
        assert_eq!(out, InprocOutcome::Proposed(7));
        assert_eq!(probe.rows.lock().unwrap().len(), 1, "one proposal recorded");
        assert_eq!(
            SUBAGENT_SPAWNS.with(std::cell::Cell::get),
            before,
            "no child spawned for a proposal"
        );
        assert!(!f.dir.join("argv").exists(), "no child ran");
    }

    /// chela#43 P3-d1: a per-call token already cancelled refuses in the gate
    /// (`Refused("interrupted")`) before any child is spawned.
    #[test]
    fn run_granted_cancelled_before_start_is_refused_without_spawn() {
        let f = Fixture::new("grant-refused", "exit 99");
        let ctx = f.ctx();
        let input: AgentInput = serde_json::from_str(CALL).expect("input");
        let grant = ctx.ceiling.admit(&Request::default()).expect("grant");
        let cancel = CancellationToken::new();
        cancel.cancel();
        let before = SUBAGENT_SPAWNS.with(std::cell::Cell::get);
        let out = ctx.run_granted("ledger-refused", input, grant, cancel, None, None);
        assert_eq!(out, InprocOutcome::Refused("interrupted".to_string()));
        assert_eq!(SUBAGENT_SPAWNS.with(std::cell::Cell::get), before);
        assert!(!f.dir.join("argv").exists(), "no child spawned");
    }

    /// chela#43 P3-d1 per-call cancel: cancelling the token `run_granted` was given stops
    /// that child (TERM, grace, KILL) and reaps it -> `Ran(Stopped)`; the session token
    /// and other children are untouched.
    #[test]
    fn run_granted_per_call_cancel_stops_and_reaps_the_child() {
        let f = Fixture::new(
            "grant-cancel",
            "echo $$ > \"$(dirname \"$0\")/pid\"\nexec sleep 30",
        );
        let ctx = f.ctx();
        let input: AgentInput = serde_json::from_str(CALL).expect("input");
        let grant = ctx.ceiling.admit(&Request::default()).expect("grant");
        let cancel = CancellationToken::new();
        let trigger = cancel.clone();
        let pid_path = f.dir.join("pid");
        let waiter = std::thread::spawn(move || {
            wait_for_file(&pid_path);
            trigger.cancel();
        });
        let out = ctx.run_granted("ledger-cancel", input, grant, cancel, None, None);
        waiter.join().expect("cancel trigger thread");
        match out {
            InprocOutcome::Ran(result) => {
                assert_eq!(result.status, WorkerStatus::Stopped, "{result:?}");
                assert_eq!(result.exit_reason, "interrupted", "{result:?}");
            }
            other => panic!("expected Ran(Stopped), got {other:?}"),
        }
        assert_reaped(&f);
    }

    fn capture_notes(ctx: &mut SubagentContext) -> Arc<Mutex<Vec<SubagentNote>>> {
        let seen: Arc<Mutex<Vec<SubagentNote>>> = Arc::default();
        let sink = Arc::clone(&seen);
        ctx.on_note = Some(Arc::new(move |note| {
            sink.lock().expect("lock").push(note);
            Ok(())
        }));
        seen
    }

    /// chela#43 P3-d1 review M1: `run_granted` applies the same input validation as
    /// `parse_input` (`timeout_secs: 0`, `items` without background) and refuses through
    /// the decision note, never spawning.
    #[test]
    fn run_granted_refuses_invalid_input_with_a_decision_note() {
        for (tag, call, expect) in [
            (
                "timeout",
                r#"{"subagent_type":"rev","description":"d","prompt":"look","timeout_secs":0}"#,
                "invalid agent input: timeout_secs must be at least 1",
            ),
            (
                "items",
                r#"{"subagent_type":"rev","description":"d","prompt":"look","items":["x"]}"#,
                "invalid agent input: items requires run_in_background: true",
            ),
        ] {
            let f = Fixture::new(&format!("grant-invalid-{tag}"), &writes("done"));
            let mut ctx = f.ctx();
            let seen = capture_notes(&mut ctx);
            let input: AgentInput = serde_json::from_str(call).expect("input");
            let grant = ctx.ceiling.admit(&Request::default()).expect("grant");
            let before = SUBAGENT_SPAWNS.with(std::cell::Cell::get);
            let out = ctx.run_granted(
                "ledger-invalid",
                input,
                grant,
                CancellationToken::new(),
                None,
                None,
            );
            assert_eq!(out, InprocOutcome::Refused(expect.to_string()));
            assert_eq!(SUBAGENT_SPAWNS.with(std::cell::Cell::get), before);
            assert!(!f.dir.join("argv").exists(), "{tag}: no child spawned");
            let seen = seen.lock().unwrap();
            assert!(
                matches!(
                    seen.as_slice(),
                    [SubagentNote::Decision {
                        decision: Decision {
                            downgraded_to: Down::Refused,
                            reason: "invalid_input",
                            ..
                        },
                        ..
                    }]
                ),
                "{tag}: {seen:?}"
            );
        }
    }

    /// chela#43 P3-d1 review M2: the `run_in_background` refusal in `run_granted` goes
    /// through `self.refuse` (a Decision note), not a bare `Refused`.
    #[test]
    fn run_granted_background_refusal_emits_a_decision_note() {
        let f = Fixture::new("grant-bg-refusal", &writes("done"));
        let mut ctx = f.ctx();
        let seen = capture_notes(&mut ctx);
        let input: AgentInput = serde_json::from_str(&call_for("bg", BG).2).expect("input");
        let grant = ctx.ceiling.admit(&Request::default()).expect("grant");
        let before = SUBAGENT_SPAWNS.with(std::cell::Cell::get);
        let out = ctx.run_granted(
            "ledger-bg",
            input,
            grant,
            CancellationToken::new(),
            None,
            None,
        );
        assert_eq!(
            out,
            InprocOutcome::Refused(
                "run_granted does not take run_in_background; use dispatch".to_string()
            )
        );
        assert_eq!(SUBAGENT_SPAWNS.with(std::cell::Cell::get), before);
        assert!(!f.dir.join("argv").exists(), "no child spawned");
        let seen = seen.lock().unwrap();
        assert!(
            matches!(
                seen.as_slice(),
                [SubagentNote::Decision {
                    decision: Decision {
                        downgraded_to: Down::Refused,
                        reason: "invalid_input",
                        ..
                    },
                    ..
                }]
            ),
            "{seen:?}"
        );
    }

    /// chela#43 P3-d1 review M3: the gate's `write_capable` comes from the tools the child
    /// will actually get (`allowed_for(def, grant.tools())`), not from the context ceiling:
    /// a write-capable grant under a read-only context ceiling is still Proposed, and a
    /// read-only grant under a write-capable ceiling runs.
    #[test]
    fn run_granted_gate_write_capable_uses_the_grant_not_the_ceiling() {
        let f = Fixture::new("grant-m3", &writes("ran"));
        let mut ctx = Arc::new(f.ctx());
        let probe = proposal_probe(&mut ctx, true);
        let input: AgentInput = serde_json::from_str(&write_call(false)).expect("input");
        let grant = ctx
            .ceiling
            .admit(&Request::default())
            .expect("write-capable grant");
        let ctx_mut = Arc::get_mut(&mut ctx).unwrap();
        // The context ceiling now exposes only a read tool, while the grant stays write-capable.
        ctx_mut.ceiling = fixture_ceiling(&f.dir, |c| {
            c.tools = ["read_file".to_string()].into();
            c.approval_tools = ["bash".to_string()].into();
        });
        let before = SUBAGENT_SPAWNS.with(std::cell::Cell::get);
        let out = ctx.run_granted(
            "ledger-m3",
            input,
            grant,
            CancellationToken::new(),
            None,
            None,
        );
        assert_eq!(out, InprocOutcome::Proposed(7));
        assert_eq!(probe.rows.lock().unwrap().len(), 1, "one proposal recorded");
        assert_eq!(SUBAGENT_SPAWNS.with(std::cell::Cell::get), before);
        assert!(
            !f.dir.join("argv").exists(),
            "no child ran for a write-capable grant"
        );

        // Reverse: a read-only grant under a write-capable ceiling runs (not Proposed).
        let f2 = Fixture::new("grant-m3-read", &writes("ran"));
        let mut ctx2 = Arc::new(f2.ctx());
        let probe2 = proposal_probe(&mut ctx2, true);
        let input2: AgentInput = serde_json::from_str(&write_call(false)).expect("input");
        let grant2 = ctx2
            .ceiling
            .admit(&Request {
                tools: Some(vec!["read_file".to_string()]),
                ..Request::default()
            })
            .expect("read-only grant");
        let out2 = ctx2.run_granted(
            "ledger-m3-read",
            input2,
            grant2,
            CancellationToken::new(),
            None,
            None,
        );
        assert!(
            matches!(out2, InprocOutcome::Ran(_)),
            "a read-only grant is not write-capable: {out2:?}"
        );
        assert!(
            probe2.rows.lock().unwrap().is_empty(),
            "no proposal for a read-only grant"
        );
    }

    /// chela#43 P3-d1 review L5: a child's `exit_reason` is capped (500 chars) and flagged
    /// `truncated`, like the summary, so an oversized reason never bloats the WorkerResult.
    #[test]
    fn run_granted_caps_a_long_exit_reason() {
        let f = Fixture::new(
            "grant-exit-reason",
            "while [ $# -gt 0 ]; do [ \"$1\" = --result ] && R=\"$2\"; shift; done\n\
             LONG=$(printf '%0600d' 0 | tr '0' 'x')\n\
             printf '{\"summary\":\"ok\",\"exit_reason\":\"%s\"}' \"$LONG\" > \"$R\"",
        );
        let ctx = f.ctx();
        let input: AgentInput = serde_json::from_str(CALL).expect("input");
        let grant = ctx.ceiling.admit(&Request::default()).expect("grant");
        let out = ctx.run_granted(
            "ledger-long-reason",
            input,
            grant,
            CancellationToken::new(),
            None,
            None,
        );
        let result = match out {
            InprocOutcome::Ran(result) => result,
            other => panic!("expected Ran(Completed), got {other:?}"),
        };
        assert_eq!(result.status, WorkerStatus::Completed, "{result:?}");
        assert_eq!(result.exit_reason.chars().count(), 500, "{result:?}");
        assert!(result.truncated, "{result:?}");
    }

    /// chela#43 P3-d1 per-call cancel: only that child is stopped; a sibling child keeps
    /// running and completes, and the process-wide session token is not cancelled.
    #[test]
    fn run_granted_per_call_cancel_leaves_a_sibling_and_the_session_token_alone() {
        let cancelled_f = Fixture::new(
            "grant-cancel-sibling",
            "echo $$ > \"$(dirname \"$0\")/pid\"\nexec sleep 30",
        );
        let sibling_f = Fixture::new(
            "grant-cancel-other",
            &format!("sleep 1\n{}", writes("sibling")),
        );
        let ctx_c = Arc::new(cancelled_f.ctx());
        let ctx_s = Arc::new(sibling_f.ctx());
        let input_c: AgentInput = serde_json::from_str(CALL).expect("input");
        let input_s: AgentInput = serde_json::from_str(CALL).expect("input");
        let grant_c = ctx_c.ceiling.admit(&Request::default()).expect("grant");
        let grant_s = ctx_s.ceiling.admit(&Request::default()).expect("grant");
        let cancel_c = CancellationToken::new();
        let trigger = cancel_c.clone();
        let pid_path = cancelled_f.dir.join("pid");
        let sibling = std::thread::spawn(move || {
            ctx_s.run_granted(
                "ledger-sibling",
                input_s,
                grant_s,
                CancellationToken::new(),
                None,
                None,
            )
        });
        let waiter = std::thread::spawn(move || {
            wait_for_file(&pid_path);
            trigger.cancel();
        });
        let out_c = ctx_c.run_granted("ledger-cancelled", input_c, grant_c, cancel_c, None, None);
        waiter.join().expect("cancel trigger thread");
        let out_s = sibling.join().expect("sibling thread");
        match out_c {
            InprocOutcome::Ran(result) => {
                assert_eq!(result.status, WorkerStatus::Stopped, "{result:?}");
            }
            other => panic!("expected Ran(Stopped), got {other:?}"),
        }
        match out_s {
            InprocOutcome::Ran(result) => {
                assert_eq!(result.status, WorkerStatus::Completed, "{result:?}");
                assert_eq!(result.summary, "sibling", "{result:?}");
            }
            other => panic!("expected sibling Ran(Completed), got {other:?}"),
        }
        assert!(
            chela_kernel::interrupt::session_token().is_none_or(|t| !t.is_cancelled()),
            "the session token stays uncancelled"
        );
        assert_reaped(&cancelled_f);
    }

    /// chela#145 items 8 and 10b: the reserve of a real subagent's carve.
    #[cfg(unix)]
    mod reserve {
        use super::*;
        use chela_context::paid_budget::{BudgetLedger, TaskGuard};
        use chela_kernel::capability::{Request, SpawnRequest, SpawnedChild};

        fn guard(tag: &str) -> (tempfile::TempDir, Arc<TaskGuard>) {
            let tmp = tempfile::tempdir().expect("tempdir");
            let ledger = BudgetLedger::new(tmp.path().join(format!("{tag}.db")), 1_000_000);
            (tmp, Arc::new(TaskGuard::new(ledger, None, Some(100))))
        }

        /// A real launch through the ceiling: the child holds a charged 50 carve.
        fn spawn_carved(f: &Fixture, guard: &Arc<TaskGuard>) -> SpawnedChild {
            let ceiling = fixture_ceiling(&f.dir, |_| {})
                .with_budget(Arc::clone(guard), 0.5)
                .0;
            let prepared = ceiling.admit(&Request::default()).expect("admit").render();
            let mut req = SpawnRequest::new(f.dir.join("fake-chela"));
            req.stdin = Some(Stdio::null());
            req.stdout = Some(Stdio::null());
            req.stderr = Some(Stdio::null());
            req.process_group = Some(0);
            let spawned = prepared.spawn_with(req, |s| spawn_with_retry(s, || false));
            spawned.expect("spawn")
        }

        fn kill_and_reap(pid: i32) {
            // SAFETY: ends the test's own child group and reaps its leader.
            unsafe {
                libc::kill(-pid, libc::SIGKILL);
                libc::waitpid(pid, std::ptr::null_mut(), 0);
            }
        }

        /// The missing coverage: a real subagent with a live child across a reset. The next
        /// task cannot spend the carve while the child runs. It is freed only when the child is
        /// confirmed reaped; a leaked reserve stays held until the process exits.
        #[test]
        fn live_child_keeps_its_carve_across_a_reset() {
            let (_tmp, guard) = guard("live-reset");
            let dir = tempfile::tempdir().expect("ready dir");
            let ready = dir.path().join("ready");
            let f = Fixture::new(
                "reserve-live",
                &format!("touch '{}'; sleep 30", ready.display()),
            );
            let mut ctx = f.ctx();
            ctx.ceiling = fixture_ceiling(&f.dir, |_| {})
                .with_budget(Arc::clone(&guard), 0.5)
                .0;
            let token = CancellationToken::new();
            ctx.cancel = Some(token.clone());
            std::thread::scope(|scope| {
                let run = scope.spawn(|| ctx.run_blocking("c", CALL));
                let deadline = Instant::now() + Duration::from_secs(10);
                while !ready.exists() {
                    assert!(Instant::now() < deadline, "the child never started");
                    std::thread::sleep(Duration::from_millis(10));
                }
                assert_eq!(guard.reset().held_by_live_children, 50);
                // The new task has 50 left, not a full cap, while the child runs.
                assert_eq!(guard.remaining(), Some(50));
                token.cancel();
                let _ = run.join().expect("run thread");
            });
            assert_eq!(
                guard.remaining(),
                Some(100),
                "freed after the confirmed reap"
            );
        }

        /// A reserve is freed by a confirmed reap, and by nothing earlier.
        #[test]
        fn reserve_is_released_on_a_confirmed_reap_only() {
            let (_tmp, guard) = guard("confirmed");
            let f = Fixture::new("reserve-confirmed", "sleep 30");
            let owner = ReapOwner::new(spawn_carved(&f, &guard));
            guard.reset();
            assert!(owner.terminate().is_none(), "the leader ends on SIGTERM");
            assert!(matches!(owner.state(), reap::LeaderState::Reaped(_)));
            assert_eq!(guard.remaining(), Some(50), "held while the owner lives");
            drop(owner);
            assert_eq!(guard.remaining(), Some(100));
        }

        /// A leader reaped elsewhere has no exit status for us: the reserve is leaked, so the
        /// carve stays charged, through a reset as well.
        #[test]
        fn reserve_leaks_when_the_leader_was_reaped_elsewhere() {
            let (_tmp, guard) = guard("elsewhere");
            let f = Fixture::new("reserve-elsewhere", "exit 0");
            let ctx = f.ctx();
            let owner = ReapOwner::new(spawn_carved(&f, &guard));
            let pid = owner.pid() as i32;
            let group =
                TrackedGroup::with_owner(owner.pid(), ReapOwner::sweep_handle(&owner)).unwrap();
            // SAFETY: reaps the leader this test spawned.
            assert_eq!(unsafe { libc::waitpid(pid, std::ptr::null_mut(), 0) }, pid);
            let outcome = ctx.wait("c", &owner, None, group, "a", SystemTime::now(), None, None);
            assert!(
                matches!(outcome, Wait::Failed(_)),
                "{}",
                outcome_name(&outcome)
            );
            assert!(matches!(owner.state(), reap::LeaderState::ReapedElsewhere));
            drop(owner);
            assert_eq!(guard.remaining(), Some(50), "the carve stays charged");
            let outcome = guard.reset();
            assert_eq!((outcome.held_by_live_children, outcome.leaked), (0, 50));
            assert_eq!(guard.remaining(), Some(50), "and across a reset");
        }

        /// An owner dropped while its leader is unreaped (the child may still run) keeps the
        /// carve charged across a reset.
        #[test]
        fn reserve_leaks_when_the_owner_drops_with_an_unreaped_leader() {
            let (_tmp, guard) = guard("unreaped");
            let f = Fixture::new("reserve-unreaped", "sleep 30");
            let owner = ReapOwner::new(spawn_carved(&f, &guard));
            let pid = owner.pid() as i32;
            drop(owner);
            let outcome = guard.reset();
            assert_eq!((outcome.held_by_live_children, outcome.leaked), (0, 50));
            assert_eq!(guard.remaining(), Some(50));
            kill_and_reap(pid);
        }
    }
}
