//! The generic external-CLI [`Worker`] (chela#43 P4-b): [`ExecWorker<K: ExecKind>`].
//!
//! One `ExecWorker` owns the generic part of an external child launch (spec parse, private
//! scratch dir, render + spawn through the kernel's `PreparedSpawn::spawn_with`, the wait loop
//! with stall/cancel, kill/reap, result normalisation and the cost-lost on a thread panic);
//! the [`ExecKind`] owns only the typed, capability-free flags/env and the result decoder.
//!
//! Every child is spawned only through `Granted::render()` and the kernel's `spawn_with`: a
//! refused launch is a [`WorkerError::Spawn`] from `dispatch` and never falls back to a raw
//! command. Each dispatch runs on its own named std thread (`chela-exec-<task_id>`) and yields
//! exactly one [`Collected::Result`] with a token `exit_reason` and `cost.usd == None` whenever
//! the child did not exit by itself. `heartbeat` reports real output growth so P6-e2 can tell a
//! working child from a stalled one. The stdout/stderr caps use `fstat` on parent-held
//! descriptors, so unlinking or replacing the log paths cannot dodge them; a child
//! writing large files elsewhere inside its granted roots is for the sandbox/OS disk quota, not
//! this cap. This also applies to writes through a child-held result descriptor after unlink:
//! the removed inode no longer contributes either to the result cap or to progress.
//! A child with no explicit spawn cwd inherits the supervisor's working directory.

use std::collections::HashMap;
use std::ffi::OsString;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::{ExitStatus, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use chela_context::ledger::{CanonCwd, SystemClock};
use chela_context::mailbox::{self, DispatchRef, MailError, MailStore, NewMail};
use chela_context::worker_result::{CostSummary, WorkerResult};
use chela_context::WorkerStatus;
use chela_kernel::capability::{
    check_enforceable, Enforces, Granted, PreparedSpawn, SpawnError, SpawnRequest,
};
use chela_kernel::interrupt::CancellationToken;
use chela_kernel::worker::{Collected, Job, Liveness, NudgeCtx, NudgeOutcome, Worker, WorkerError};
use chela_providers::process_group::TrackedGroup;

use crate::budget::ProactiveBudget;
use crate::exec_kind::{validate_model, ExecKind, ExecPaths, ExecSpec, RESULT_MAX, STDOUT_MAX};
use crate::subagent::reap::{ReapGuard, ReapOwner};
use crate::subagent::{self, Scratch, STALL};
use crate::worker_inproc::{normalize_result, synthetic_result};

/// The largest spec prompt accepted, in bytes.
const PROMPT_MAX: usize = 256 * 1024;

/// Whether the process is shutting down (the production probe is the process registry's flag;
/// tests substitute their own so no global state is touched).
type Shutdown = Arc<dyn Fn() -> bool + Send + Sync>;

/// One dispatched job's state: the job, its per-call cancel token, its thread, and the
/// output-bytes counter the thread updates for `heartbeat`.
struct Slot {
    job: Job,
    cancel: CancellationToken,
    thread: Option<JoinHandle<WorkerResult>>,
    taken: bool,
    progress: Arc<AtomicU64>,
    /// The count of progress observations at the previous heartbeat (`None` before the first one).
    last_seen: Option<u64>,
    /// P6-e2b: the per-dispatch file the child writes its persisted session id to.
    session_id_file: PathBuf,
    /// The child's inherited cwd, resolved once at dispatch (the same cwd the spawn uses);
    /// `None` when it could not be resolved, so a nudge fails closed (chela#162 151.3).
    cwd: Option<CanonCwd>,
}

/// A handle to one dispatched job: the worker's own opaque id for it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ExecHandle(u64);

/// Runs external CLI children of one [`ExecKind`], one named std thread per dispatch.
pub struct ExecWorker<K: ExecKind> {
    kind: Arc<K>,
    stall: Duration,
    budget: Option<Arc<ProactiveBudget>>,
    shutdown: Shutdown,
    next: u64,
    slots: HashMap<u64, Slot>,
}

impl<K: ExecKind> ExecWorker<K> {
    #[must_use]
    pub fn new(kind: K) -> Self {
        Self {
            kind: Arc::new(kind),
            stall: STALL,
            budget: None,
            shutdown: Arc::new(chela_providers::process_group::shutting_down),
            next: 0,
            slots: HashMap::new(),
        }
    }

    /// Override how long a child may show no output growth before it is killed as stalled.
    #[must_use]
    pub fn with_stall(mut self, stall: Duration) -> Self {
        self.stall = stall;
        self
    }

    /// The proactive budget whose cost-lost rule a thread panic charges (the same rule as
    /// `InProcessWorker`'s). `None` until a caller wires one.
    #[must_use]
    pub fn with_budget(mut self, budget: Arc<ProactiveBudget>) -> Self {
        self.budget = Some(budget);
        self
    }

    /// Replace the shutdown probe (test support: the real flag is process-global).
    #[cfg(test)]
    fn with_shutdown_probe(mut self, probe: impl Fn() -> bool + Send + Sync + 'static) -> Self {
        self.shutdown = Arc::new(probe);
        self
    }

    /// Charge a cost nobody saw (a panic escaped the thread): the same rule as
    /// `InProcessWorker::cost_lost`.
    fn cost_lost(&self) {
        if let Some(budget) = &self.budget {
            budget.add_cost_from(None, None, "a subagent panicked");
        }
    }
}

/// Check the same static spec constraints as dispatch, without starting a worker.
pub fn validate_spec_json(json: &str) -> Result<(), String> {
    let spec: ExecSpec = serde_json::from_str(json).map_err(|e| e.to_string())?;
    validate_spec(&spec).map_err(|e| e.to_string())?;
    chela_kernel::capability::Request::from_json(&spec.caps.unwrap_or_default())
        .map(|_| ())
        .map_err(|e| e.to_string())
}

/// Validate one parsed dispatch spec: a non-empty prompt of at most [`PROMPT_MAX`] bytes.
fn validate_spec(spec: &ExecSpec) -> Result<(), WorkerError> {
    if spec.prompt.trim().is_empty() {
        return Err(WorkerError::Spec("prompt must not be empty".to_owned()));
    }
    if spec.prompt.len() > PROMPT_MAX {
        return Err(WorkerError::Spec(format!(
            "prompt exceeds {PROMPT_MAX} bytes"
        )));
    }
    if let Some(model) = &spec.model {
        validate_model(model).map_err(WorkerError::Spec)?;
    }
    Ok(())
}

/// The most bytes the child's stdout (and, separately, its stderr) log may hold: past it the
/// child is terminated and reaped as `output_cap`, so a chatty child can not fill the disk.
/// One value shared with the `ClaudeStream` decoder's read cap ([`STDOUT_MAX`]).
const STDOUT_CAP: u64 = STDOUT_MAX as u64;
const STDERR_CAP: u64 = 8 * 1024 * 1024;

/// The sizes of the three child-written files. The child controls the paths, so the stdout and
/// stderr sizes are `fstat`s of the parent-held descriptors (never a `stat` of the path, which
/// the child can unlink, rename or replace); the result file has no held descriptor, so it is
/// read with `symlink_metadata` and only a regular file counts: a symlink or special file is 0.
struct Watched {
    stdout: u64,
    stderr: u64,
    result: u64,
}

impl Watched {
    fn read(paths: &ExecPaths, logs: &Logs) -> Self {
        let held = |file: &std::fs::File| file.metadata().map_or(0, |meta| meta.len());
        let result = std::fs::symlink_metadata(&paths.result_file)
            .ok()
            .filter(|meta| meta.file_type().is_file())
            .map_or(0, |meta| meta.len());
        Self {
            stdout: held(&logs.stdout),
            stderr: held(&logs.stderr),
            result,
        }
    }

    /// Total watched bytes; result bytes past [`RESULT_MAX`] are never progress.
    fn total(&self, raw_stdout: bool) -> u64 {
        (if raw_stdout { self.stdout } else { 0 })
            .saturating_add(self.stderr)
            .saturating_add(self.result.min(RESULT_MAX as u64))
    }

    /// The first file past its cap, named.
    fn over_cap(&self) -> Option<&'static str> {
        if self.stdout > STDOUT_CAP {
            Some("stdout")
        } else if self.stderr > STDERR_CAP {
            Some("stderr")
        } else if self.result > RESULT_MAX as u64 {
            Some("result")
        } else {
            None
        }
    }
}

/// The parent's own handles on the child's stdout/stderr logs, opened before the spawn (the
/// child gets a `try_clone`): their size is the truth whatever the child does to the paths.
struct Logs {
    stdout: std::fs::File,
    stderr: std::fs::File,
    // A separate open file description: seeking the read cursor must not move the child's writer.
    stream_stdout: Option<std::fs::File>,
}

fn stdout_progress(lines: &mut subagent::ProgressLines, stdout: &std::fs::File) -> bool {
    #[derive(serde::Deserialize)]
    struct Event {
        r#type: String,
    }
    let mut progressed = false;
    let _ = lines.advance(stdout, |line| {
        // chela#512: the child's stdout is a final output; read through the one gated parse.
        progressed |= !chela_transport::scrub::ChildLine::parse(line, "child-output")
            .and_then(chela_transport::scrub::ChildLine::typed::<Event>)
            .is_some_and(|e| e.r#type == "heartbeat");
    });
    progressed
}

/// How the wait ended: the child exited by itself, or the worker stopped it (its result is
/// synthetic, with an unknown cost).
enum Ended {
    Exited(ExitStatus),
    Stopped(Box<WorkerResult>),
}

/// A worker-stopped outcome: a synthetic result, never the child's own.
fn stopped(job: &Job, status: WorkerStatus, reason: &str, summary: String) -> Ended {
    Ended::Stopped(Box::new(synthetic_result(job, status, reason, summary)))
}

/// The outcome for a child that exited by itself, mapped as `subagent.rs` maps child exits:
/// a signal death is `Error "signal"` (any result it wrote is not trusted); a non-zero exit
/// keeps the decoded result but never as `Completed`; a decode failure is `undecodable_result`.
/// Also returns the cost the child reported, for the budget (a forged report still counts).
fn exited_result<K: ExecKind>(
    kind: &K,
    job: &Job,
    status: &ExitStatus,
    paths: &ExecPaths,
) -> (WorkerResult, bool, Option<CostSummary>) {
    let code = status.code();
    let decoded = kind.decode(code, paths);
    let reported = decoded.as_ref().ok().map(|r| r.cost.clone());
    let Some(code) = code else {
        let signal = crate::bash::exit_signal(status);
        let summary = format!("killed by signal {signal}");
        return (
            synthetic_result(job, WorkerStatus::Error, "signal", summary),
            false,
            reported,
        );
    };
    match decoded {
        Ok(mut result) => {
            if code != 0 {
                result.exit_code = code;
                if result.status == WorkerStatus::Completed {
                    // R1 L3: a non-zero exit downgrades Completed and records the closed
                    // `exited_<code>` token (never the child's `done`) as the reason.
                    result.status = WorkerStatus::Error;
                    result.exit_reason = format!("exited_{code}");
                } else if result.exit_reason.is_empty() {
                    result.exit_reason = format!("exited {code}");
                }
            }
            (result, true, reported)
        }
        Err(message) => (
            synthetic_result(job, WorkerStatus::Error, "undecodable_result", message),
            true,
            None,
        ),
    }
}

/// Charge one finished child to the proactive budget exactly as `SubagentContext::run_granted`
/// does: its reported cost, or an unknown cost when it left none or `usd` is `None`, plus an
/// unknown cost when it did not exit by itself.
fn charge_budget(budget: &ProactiveBudget, reported: Option<&CostSummary>, exited_itself: bool) {
    match reported {
        Some(c) => {
            let tokens = u64::from(c.input_tokens).saturating_add(u64::from(c.output_tokens));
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

/// Terminate the child's group and reap it, through the one reap owner (chela#328, #59); the
/// note names what could not be reaped.
fn stop(owner: &ReapOwner) -> Option<String> {
    #[cfg(test)]
    chela_policy::process_registry::seam("exec-worker-stop");
    owner.terminate()
}

/// A summary with the terminate note, when there is one, appended.
fn with_note(mut summary: String, note: Option<String>) -> String {
    if let Some(note) = note {
        summary.push_str(&format!(" ({note})"));
    }
    summary
}

/// The most bytes a child-written session-id file may hold (P6-e2b B6).
const SESSION_ID_MAX: usize = 128;

/// Read the child-written session id file (P6-e2b B5–B7): never blocks, never follows a
/// symlink, counts only a regular file, and accepts 1..=128 bytes of `[A-Za-z0-9_-]`.
/// Every failure is a closed token, never the child-controlled text.
fn read_session_id(path: &Path) -> Result<String, &'static str> {
    let mut options = std::fs::OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(libc::O_NONBLOCK | libc::O_NOFOLLOW);
    }
    let file = match options.open(path) {
        Ok(file) => file,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Err("no-session-yet"),
        Err(_) => return Err("bad-session-id"),
    };
    let meta = file.metadata().map_err(|_| "bad-session-id")?;
    if !meta.file_type().is_file() {
        return Err("bad-session-id");
    }
    let mut buf = Vec::new();
    file.take(SESSION_ID_MAX as u64 + 1)
        .read_to_end(&mut buf)
        .map_err(|_| "bad-session-id")?;
    if buf.is_empty()
        || buf.len() > SESSION_ID_MAX
        || !buf
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
    {
        return Err("bad-session-id");
    }
    String::from_utf8(buf).map_err(|_| "bad-session-id")
}

/// After leader exit, SIGKILL only if members remain or inspection is unavailable. Reap only
/// once the group is gone or inspection times out; return ECHILD if already reaped elsewhere.
fn poll_exit(owner: &ReapOwner) -> std::io::Result<Option<ExitStatus>> {
    owner.poll_reap(|| {
        #[cfg(test)]
        chela_policy::process_registry::seam("exec-worker-before-reap");
    })
}

/// `waitid`/`waitpid` ECHILD: the leader is no longer this process's child.
#[cfg(unix)]
fn reaped_elsewhere(error: &std::io::Error) -> bool {
    error.raw_os_error() == Some(libc::ECHILD)
}

#[cfg(not(unix))]
fn reaped_elsewhere(_: &std::io::Error) -> bool {
    false
}

/// The wait loop of one spawned child: poll every [`subagent::POLL`]; stop on exit, cancel,
/// an output cap or a stall. Work events and new watched-byte high-water marks reset only the
/// stall timer; any caller-imposed overall run limit still applies.
#[allow(clippy::too_many_arguments)] // one wait loop; its inputs are all distinct
fn supervise(
    owner: &ReapOwner,
    job: &Job,
    paths: &ExecPaths,
    logs: &Logs,
    cancel: &CancellationToken,
    progress: &AtomicU64,
    stall: Duration,
    mut events: Option<(PathBuf, subagent::Progress)>,
    group: TrackedGroup,
) -> Ended {
    let mut group = Some(group);
    let mut stdout_lines = subagent::ProgressLines::default();
    let pid = owner.pid();
    let mut last_progress = Instant::now();
    let mut high_water = 0u64;
    let mut observations = 0u64;
    loop {
        let watched = Watched::read(paths, logs);
        if let Some(which) = watched.over_cap() {
            let note = stop(owner);
            let summary = with_note(format!("{which} exceeded the output cap"), note);
            return stopped(job, WorkerStatus::Error, "output_cap", summary);
        }
        match poll_exit(owner) {
            Ok(Some(status)) => {
                // The owner has recorded the reap: from here no path signals the pid.
                drop(group.take());
                return Ended::Exited(status);
            }
            Ok(None) => {}
            Err(error) => {
                // chela#230: ECHILD means the leader was reaped elsewhere, so its pid and group
                // id may be reused: unregister the group and signal nothing (the owner records
                // it). Descendants it left are reached through pidfds only (chela#307).
                let note = if reaped_elsewhere(&error) {
                    drop(group.take());
                    // Intended (a #307 sweep, as for subagents): the leader is gone, so this
                    // reaches only pidfd-verified members of its group on Linux (a reused
                    // pgid cannot match) and signals nothing elsewhere; main left them running.
                    owner.sweep_orphans_quietly();
                    #[cfg(test)]
                    chela_policy::process_registry::seam("exec-worker-echild-handled");
                    None
                } else {
                    stop(owner)
                };
                let summary = with_note(format!("waiting for the child failed: {error}"), note);
                return stopped(job, WorkerStatus::Error, "wait_failed", summary);
            }
        }
        if cancel.is_cancelled() {
            let note = stop(owner);
            let summary = with_note("interrupted".to_owned(), note);
            return stopped(job, WorkerStatus::Stopped, "interrupted", summary);
        }
        let event_progress = events
            .as_mut()
            .is_some_and(|(dir, reader)| reader.advance(dir, pid).is_some());
        let stream_progress = logs
            .stream_stdout
            .as_ref()
            .is_some_and(|stdout| stdout_progress(&mut stdout_lines, stdout));
        let total = watched.total(logs.stream_stdout.is_none());
        if total > high_water || event_progress || stream_progress {
            high_water = high_water.max(total);
            last_progress = Instant::now();
            observations = observations.saturating_add(1);
            progress.store(observations, Ordering::Relaxed);
        }
        if last_progress.elapsed() >= stall {
            let note = stop(owner);
            let summary = with_note(
                format!("stalled: no progress for {}s", stall.as_secs()),
                note,
            );
            return stopped(job, WorkerStatus::Error, "timeout", summary);
        }
        std::thread::sleep(subagent::POLL);
    }
}

/// Everything one dispatch thread owns.
struct Run<K: ExecKind> {
    kind: Arc<K>,
    job: Job,
    paths: ExecPaths,
    logs: Logs,
    scratch: Scratch,
    prepared: PreparedSpawn,
    request: SpawnRequest,
    cancel: CancellationToken,
    progress: Arc<AtomicU64>,
    stall: Duration,
    budget: Option<Arc<ProactiveBudget>>,
    shutdown: Shutdown,
    dispatched: std::sync::mpsc::Sender<Result<(), String>>,
}

/// One dispatch's thread body: spawn through the rendered [`PreparedSpawn`], report the spawn
/// outcome to `dispatched`, then run the wait loop, charge the budget and return the job's one
/// result.
/// A failed spawn's message: the shutdown refusal only for the retry's own cancel under
/// shutdown; every other error, an OS `Interrupted` included, keeps its cause (chela#105).
fn spawn_failure(error: &SpawnError, shutdown: impl Fn() -> bool) -> String {
    match error {
        SpawnError::Cancelled if shutdown() => {
            chela_providers::process_group::shutdown_refusal().to_string()
        }
        other => other.to_string(),
    }
}

fn run_dispatch<K: ExecKind>(run: Run<K>) -> WorkerResult {
    let Run {
        kind,
        job,
        paths,
        logs,
        scratch,
        prepared,
        request,
        cancel,
        progress,
        stall,
        budget,
        shutdown,
        dispatched,
    } = run;
    let _scratch = scratch;
    let events = request
        .env
        .iter()
        .find(|(key, _)| key == "CHELA_AGENT_ID")
        .and_then(|(_, id)| {
            let dir = chela_kernel::default_home().ok()?.join("logs");
            Some((
                dir,
                subagent::Progress::new(id.to_str()?, std::time::SystemTime::now()),
            ))
        });
    let registry_shutdown = || shutdown() || chela_policy::process_registry::shutting_down();
    let spawn = chela_policy::process_registry::begin_group_spawn();
    let try_spawn = |spawner: &mut chela_kernel::capability::Spawner| {
        subagent::spawn_with_retry(spawner, || cancel.is_cancelled() || registry_shutdown())
    };
    let child = match spawn
        .as_ref()
        .map_err(|_| SpawnError::Cancelled)
        .and_then(|_| prepared.spawn_with(request, try_spawn))
    {
        Ok(child) => child,
        Err(error) => {
            drop(spawn);
            let message = spawn_failure(&error, registry_shutdown);
            let _ = dispatched.send(Err(message));
            return synthetic_result(&job, WorkerStatus::Error, "spawn_failed", String::new());
        }
    };
    let pid = child.id();
    // One owner signals and reaps the leader and holds the task-budget carve until reap.
    let owner = ReapOwner::with_fast_exit(child, kind.foreign().is_none());
    let mut guard = ReapGuard::new(&owner);
    let tracked = TrackedGroup::with_owner(pid, ReapOwner::sweep_handle(&owner));
    drop(spawn);
    let _ = dispatched.send(Ok(()));
    drop(dispatched);
    #[cfg(test)]
    chela_policy::process_registry::seam("exec-worker-spawned");
    let ended = match tracked {
        Ok(group) => supervise(
            &owner, &job, &paths, &logs, &cancel, &progress, stall, events, group,
        ),
        Err(refused) => {
            let note = owner.kill_and_reap();
            stopped(
                &job,
                WorkerStatus::Stopped,
                "shutdown",
                with_note(refused.to_string(), note),
            )
        }
    };
    let (result, exited_itself, reported) = match ended {
        Ended::Exited(status) => exited_result(&*kind, &job, &status, &paths),
        // A stopped child may have left a report: it still counts toward the budget, but
        // the result carries an unknown cost.
        Ended::Stopped(result) => (
            *result,
            false,
            kind.decode(None, &paths).ok().map(|r| r.cost),
        ),
    };
    if let Some(budget) = &budget {
        charge_budget(budget, reported.as_ref(), exited_itself);
    }
    guard.disarm();
    result
}

impl<K: ExecKind> Worker for ExecWorker<K> {
    type Handle = ExecHandle;

    fn kind(&self) -> &'static str {
        self.kind.name()
    }

    fn enforces(&self) -> Enforces {
        self.kind.enforces()
    }

    /// P4-c2 (chela#43): the supervisor's admission hook. A foreign kind (gate-only, enforces
    /// nothing) admits a grant only when [`Granted::foreign_admissible`] is `Ok` and names the
    /// first restriction `unenforceable:foreign:<what>`; every other kind keeps the kernel's
    /// default X4 check unchanged.
    fn admit(&self, granted: &Granted) -> Result<(), String> {
        match self.kind.foreign() {
            Some(_) => granted
                .foreign_admissible()
                .map_err(|what| format!("unenforceable:foreign:{what}")),
            None => check_enforceable(granted.needs(), self.enforces())
                .map_err(|what| format!("unenforceable:{what}")),
        }
    }

    fn dispatch(&mut self, job: &Job, grant: Granted) -> Result<ExecHandle, WorkerError> {
        let spec: ExecSpec =
            serde_json::from_str(&job.spec_json).map_err(|e| WorkerError::Spec(e.to_string()))?;
        validate_spec(&spec)?;
        // Refused before any scratch dir, file or thread exists (chela#1010 sync).
        if (self.shutdown)() {
            return Err(WorkerError::Spawn(
                chela_providers::process_group::shutdown_refusal().to_string(),
            ));
        }
        let scratch =
            Scratch::new().map_err(|e| WorkerError::Spawn(format!("scratch dir: {e}")))?;
        let paths = ExecPaths {
            prompt_file: scratch.0.join("prompt.md"),
            result_file: scratch.0.join("result.json"),
            stdout_file: scratch.0.join("stdout.log"),
            stderr_file: scratch.0.join("stderr.log"),
            session_id_file: scratch.0.join("session-id"),
        };
        std::fs::write(&paths.prompt_file, &spec.prompt)
            .map_err(|e| WorkerError::Spawn(format!("cannot write prompt file: {e}")))?;
        let stdout = std::fs::File::create(&paths.stdout_file)
            .map_err(|e| WorkerError::Spawn(format!("cannot create stdout log: {e}")))?;
        let stderr = std::fs::File::create(&paths.stderr_file)
            .map_err(|e| WorkerError::Spawn(format!("cannot create stderr log: {e}")))?;
        let clone = |file: &std::fs::File, what: &str| {
            file.try_clone()
                .map_err(|e| WorkerError::Spawn(format!("cannot duplicate {what} log: {e}")))
        };
        let child_stdout = clone(&stdout, "stdout")?;
        let child_stderr = clone(&stderr, "stderr")?;
        let stream_stdout = if self.kind.name() == "exec-chela" {
            // Non-TTY ChelaPrint defaults to stream-json. Open before spawning so the
            // reader, like the cap checks, stays bound to the original log inode.
            Some(
                std::fs::File::open(&paths.stdout_file)
                    .map_err(|e| WorkerError::Spawn(format!("cannot read stdout log: {e}")))?,
            )
        } else {
            None
        };
        let logs = Logs {
            stdout,
            stderr,
            stream_stdout,
        };
        let invocation = self.kind.invocation(&spec, &paths, job);
        let (args, env, stdin, prepared) = if let Some(kind) = self.kind.foreign() {
            // A foreign kind (chela#43 P4-c2) passes no caller flag or env: a kind that
            // produced one is a programming error, refused before any spawn. The prompt goes
            // on stdin and the kernel renders its own argv template (+ optional validated
            // model) through `render_foreign`.
            if !invocation.flags.is_empty() || !invocation.env.is_empty() {
                return Err(WorkerError::Spawn(
                    "foreign kind produced caller flags".to_owned(),
                ));
            }
            let prompt = std::fs::File::open(&paths.prompt_file).map_err(|e| {
                WorkerError::Spawn(format!("cannot open prompt file for stdin: {e}"))
            })?;
            let prepared = grant
                .render_foreign(kind, spec.model.as_deref())
                .map_err(|e| WorkerError::Spawn(e.to_string()))?;
            (Vec::new(), Vec::new(), Stdio::from(prompt), prepared)
        } else {
            let args: Vec<OsString> = invocation
                .flags
                .into_iter()
                .flat_map(|(flag, value)| [OsString::from(flag), value])
                .collect();
            (args, invocation.env, Stdio::null(), grant.render())
        };
        let request = SpawnRequest {
            program: self.kind.program().to_path_buf(),
            args,
            env,
            // No granted cwd is exposed by `Granted`; the live InProcess launch leaves
            // `SpawnRequest::cwd` unset too, so the child inherits the supervisor's cwd.
            cwd: None,
            stdin: Some(stdin),
            stdout: Some(Stdio::from(child_stdout)),
            stderr: Some(Stdio::from(child_stderr)),
            #[cfg(unix)]
            process_group: Some(0),
            die_with_parent: true,
        };
        let cancel = CancellationToken::new();
        let per_call = cancel.clone();
        let progress = Arc::new(AtomicU64::new(0));
        let session_id_file = paths.session_id_file.clone();
        // `SpawnRequest::cwd` is None: the child inherits this process's cwd, so the slot
        // records the same current dir (what the child's session row will hold).
        let cwd = std::env::current_dir()
            .ok()
            .and_then(|dir| chela_context::ledger::canonical_cwd(&dir).ok());
        let (dispatched, spawned) = std::sync::mpsc::channel::<Result<(), String>>();
        let run = Run {
            kind: Arc::clone(&self.kind),
            job: job.clone(),
            paths,
            logs,
            scratch,
            prepared,
            request,
            cancel: per_call,
            progress: Arc::clone(&progress),
            stall: self.stall,
            budget: self.budget.clone(),
            shutdown: Arc::clone(&self.shutdown),
            dispatched,
        };
        let thread = std::thread::Builder::new()
            .name(format!("chela-exec-{}", job.task_id))
            .spawn(move || run_dispatch(run))
            .map_err(|e| WorkerError::Spawn(format!("worker thread: {e}")))?;
        match spawned.recv() {
            Ok(Ok(())) => {}
            Ok(Err(message)) => {
                let _ = thread.join();
                return Err(WorkerError::Spawn(message));
            }
            Err(_) => {
                let _ = thread.join();
                return Err(WorkerError::Spawn(
                    "worker thread ended before the spawn reported".to_owned(),
                ));
            }
        }
        let id = self.next;
        self.next += 1;
        self.slots.insert(
            id,
            Slot {
                job: job.clone(),
                cancel,
                thread: Some(thread),
                taken: false,
                progress,
                last_seen: None,
                session_id_file,
                cwd,
            },
        );
        Ok(ExecHandle(id))
    }

    fn heartbeat(&mut self, h: &ExecHandle) -> Liveness {
        match self.slots.get_mut(&h.0) {
            Some(slot)
                if !slot.taken && !slot.thread.as_ref().is_some_and(JoinHandle::is_finished) =>
            {
                let bytes = slot.progress.load(Ordering::Relaxed);
                let progressed = match slot.last_seen {
                    None => true,
                    Some(last) => bytes > last,
                };
                slot.last_seen = Some(bytes);
                Liveness::Alive { progressed }
            }
            _ => Liveness::Exited,
        }
    }

    fn cancel(&mut self, h: &ExecHandle) -> Result<(), WorkerError> {
        if let Some(slot) = self.slots.get(&h.0) {
            slot.cancel.cancel();
        }
        Ok(())
    }

    /// P6-e2b: mail one stall nudge to the child's own session, whose id the child wrote to
    /// the per-dispatch session-id file. Only a kind that opted in (`ChelaPrint`) is
    /// supported; every failure is a closed token (`unknown-handle`, `no-session-yet`,
    /// `bad-session-id`, `no-store`, `cwd-unresolved`, `unknown-session`, `mail-error`), never
    /// a panic.
    fn nudge(&mut self, h: &ExecHandle, ctx: &NudgeCtx) -> NudgeOutcome {
        let Some(slot) = self.slots.get(&h.0) else {
            return NudgeOutcome::Failed("unknown-handle".to_owned());
        };
        if !self.kind.session_id_file() {
            return NudgeOutcome::Unsupported;
        }
        let session_id = match read_session_id(&slot.session_id_file) {
            Ok(id) => id,
            Err(token) => return NudgeOutcome::Failed(token.to_owned()),
        };
        let store_path = chela_context::SessionStore::default_path();
        match std::fs::metadata(&store_path) {
            Ok(meta) if meta.is_file() => {}
            _ => return NudgeOutcome::Failed("no-store".to_owned()),
        }
        let Some(cwd) = slot.cwd.clone() else {
            return NudgeOutcome::Failed("cwd-unresolved".to_owned());
        };
        let mail = NewMail {
            addressed_session_id: session_id,
            sender: "supervisor".to_owned(),
            cwd,
            cross_cwd: false,
            dedupe_key: Some(format!("nudge:{}:{}", ctx.dispatch_id, ctx.n)),
            // Dedupe-stable body (R1 I1): a function of `n` only, never the measured stall,
            // so a retry of the same `(dispatch_id, n)` reuses the same row (byte-equal).
            body: format!(
                "[supervisor nudge {n}] no progress seen recently. Continue the task, or finish and report your result.",
                n = ctx.n
            ),
            // #254: the report joins this mail to its dispatch by this stamp.
            dispatch: Some(DispatchRef {
                dispatch_id: ctx.dispatch_id.to_string(),
                seq: ctx.n,
            }),
        };
        let sent = MailStore::open_writer(&store_path)
            .and_then(|mut db| mailbox::send(db.conn(), &SystemClock, &mail));
        match sent {
            Ok(_) => NudgeOutcome::Delivered,
            Err(MailError::UnknownRecipient) => NudgeOutcome::Failed("unknown-session".to_owned()),
            // Belt and braces (R1 I1): the sender is the fixed `supervisor` and the key is
            // per-`(dispatch_id, n)`, so a prior row with this identity can only be an
            // earlier delivery of this same nudge.
            Err(MailError::DedupeConflict { .. }) => NudgeOutcome::Delivered,
            Err(_) => NudgeOutcome::Failed("mail-error".to_owned()),
        }
    }

    fn collect(&mut self, h: &ExecHandle) -> Collected {
        let Some(slot) = self.slots.get_mut(&h.0) else {
            return Collected::Lost {
                reason: "unknown handle".to_owned(),
            };
        };
        if slot.taken {
            return Collected::AlreadyTaken;
        }
        if !slot.thread.as_ref().is_some_and(JoinHandle::is_finished) {
            return Collected::NotReady;
        }
        slot.taken = true;
        let thread = slot.thread.take().expect("finished thread handle");
        let job = slot.job.clone();
        let result = match thread.join() {
            Ok(mut result) => {
                // One identity for every outcome of this job: the ledger task id, not the
                // prompt/cwd hash the child's own writer computed.
                result.task_id = job.task_id.to_string();
                result
            }
            Err(_) => {
                self.cost_lost();
                synthetic_result(&job, WorkerStatus::Error, "panic", String::new())
            }
        };
        Collected::Result(normalize_result(result))
    }
}

impl<K: ExecKind> Drop for ExecWorker<K> {
    fn drop(&mut self) {
        for slot in self.slots.values() {
            slot.cancel.cancel();
        }
        for slot in self.slots.values_mut() {
            if let Some(thread) = slot.thread.take() {
                let _ = thread.join();
            }
        }
    }
}

#[allow(clippy::mixed_attributes_style)]
#[cfg(test)]
mod tests {
    #![cfg(unix)]
    use super::*;
    use crate::budget::Limits;
    use crate::exec_kind::{ChelaPrint, ClaudeStream, Invocation};
    use crate::subagent::tests::{assert_reaped, fixture_ceiling, wait_for_file, Fixture};
    use chela_context::ledger::{self, Ledger, NewTask, SystemClock, TaskStatus};
    use chela_context::paid_budget::{BudgetLedger, TaskGuard};
    use chela_context::store::ensure_schema;
    use chela_context::SessionStore;
    use chela_kernel::capability::{
        check_enforceable, Capabilities, Ceiling, ForeignKind, PolicyLevel, Request,
    };
    use chela_kernel::supervisor::{Supervisor, SupervisorConfig, TickOutcome};
    use chela_kernel::worker::{DispatchId, InstantClock};
    use std::collections::HashMap;
    use std::path::{Path, PathBuf};

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    #[test]
    fn poll_exit_keeps_the_leader_pinned_while_killing_live_members() {
        use crate::subagent::reap::{tests::exited_leader_with_live_member, LeaderState};
        use chela_policy::process_registry::{group_state, recorded_signals_for_tests, GroupState};

        let (owner, _guard, _input) = exited_leader_with_live_member();
        let pgid = owner.pid() as i32;
        assert!(
            poll_exit(&owner).unwrap().is_none(),
            "reaped on the first poll"
        );
        assert_eq!(owner.state(), LeaderState::Live);
        assert_eq!(
            recorded_signals_for_tests(pgid),
            [libc::SIGSTOP, libc::SIGKILL]
        );

        let deadline = Instant::now() + Duration::from_secs(5);
        let status = loop {
            if let Some(status) = poll_exit(&owner).unwrap() {
                break status;
            }
            assert!(Instant::now() < deadline, "the leader was not reaped");
            std::thread::sleep(Duration::from_millis(10));
        };
        assert_eq!(status.code(), Some(7));
        assert_eq!(group_state(pgid), GroupState::Gone);
    }

    /// A normal finish keeps the leader pinned until the reap and needs no grace poll.
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    #[test]
    fn a_normal_finish_reaps_without_signalling_an_empty_group() {
        use chela_policy::process_registry::{
            kill_group_for_tests, recorded_signals_for_tests, set_seam_for_tests,
        };
        use std::os::unix::process::CommandExt;
        use std::sync::Mutex;
        let _lock = crate::SEAM_LOCK
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let child = std::process::Command::new("/bin/sh")
            .args(["-c", "exit 7"])
            .process_group(0)
            .spawn()
            .unwrap();
        let owner = ReapOwner::new(child);
        let pid = owner.pid();
        let pgid = pid as i32;
        let group = TrackedGroup::with_owner(pid, ReapOwner::sweep_handle(&owner)).unwrap();
        let observed = Arc::new(Mutex::new(None));
        let capture = Arc::clone(&observed);
        let thread = std::thread::current().id();
        set_seam_for_tests(Some(Box::new(move |point| {
            if point == "exec-worker-before-reap" && std::thread::current().id() == thread {
                // SAFETY: observe our own leader without consuming its exit status.
                let unreaped = unsafe {
                    let mut info: libc::siginfo_t = std::mem::zeroed();
                    libc::waitid(
                        libc::P_PID,
                        pid as libc::id_t,
                        &mut info,
                        libc::WEXITED | libc::WNOHANG | libc::WNOWAIT,
                    ) == 0
                        && info.si_pid() == pgid
                };
                let killed = recorded_signals_for_tests(pgid).contains(&libc::SIGKILL);
                *capture.lock().unwrap() = Some((killed, unreaped));
            }
        })));
        let _hook = crate::subagent::tests::SeamPanicHook;
        let deadline = Instant::now() + Duration::from_secs(5);
        let status = loop {
            match poll_exit(&owner) {
                Ok(Some(status)) => break status,
                Ok(None) if Instant::now() < deadline => {
                    std::thread::sleep(Duration::from_millis(5))
                }
                outcome => panic!("leader not reaped: {outcome:?}"),
            }
        };
        assert_eq!(status.code(), Some(7));
        assert_eq!(
            *observed.lock().unwrap(),
            Some((false, true)),
            "an empty group needs no kill, and the leader still pins it before the reap"
        );
        let sent = recorded_signals_for_tests(pgid).len();
        assert!(kill_group_for_tests(pgid).is_empty());
        assert_eq!(
            recorded_signals_for_tests(pgid).len(),
            sent,
            "a signal followed the reap"
        );
        drop(group);
    }

    /// chela#230 item 2: the leader reaped behind our back (ECHILD) stays `wait_failed`, but the
    /// group is unregistered and `-pgid` is never signalled (the ids may already be reused).
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    #[test]
    fn f230_echild_keeps_wait_failed_and_signals_nothing() {
        // `false`: reaped between the exit check and the final wait; `true`: before the first wait.
        for early in [false, true] {
            echild_case(early);
        }
    }

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    fn echild_case(early: bool) {
        use chela_policy::process_registry::{is_tracked_for_tests, set_seam_for_tests};
        use std::os::unix::process::CommandExt;
        use std::sync::atomic::AtomicUsize;
        let _lock = crate::SEAM_LOCK
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let dir = tempfile::tempdir().unwrap();
        let file = |name: &str| dir.path().join(name);
        let paths = ExecPaths {
            prompt_file: file("prompt"),
            result_file: file("result"),
            stdout_file: file("stdout"),
            stderr_file: file("stderr"),
            session_id_file: file("session"),
        };
        let logs = Logs {
            stdout: std::fs::File::create(file("stdout")).unwrap(),
            stderr: std::fs::File::create(file("stderr")).unwrap(),
            stream_stdout: None,
        };
        let child = std::process::Command::new("/bin/sh")
            .args(["-c", "exit 0"])
            .process_group(0)
            .spawn()
            .unwrap();
        let owner = ReapOwner::new(child);
        let pid = owner.pid();
        let pgid = pid as i32;
        let group = TrackedGroup::with_owner(pid, ReapOwner::sweep_handle(&owner)).unwrap();
        assert!(is_tracked_for_tests(pgid));
        if early {
            let mut status = 0;
            // SAFETY: reaps our own child (blocking until it exits).
            assert_eq!(
                unsafe { libc::waitpid(pid as i32, &mut status, 0) },
                pid as i32
            );
        }
        let stops = Arc::new(AtomicUsize::new(0));
        let counter = Arc::clone(&stops);
        let handled = Arc::new(AtomicUsize::new(0));
        let handled_counter = Arc::clone(&handled);
        let thread = std::thread::current().id();
        set_seam_for_tests(Some(Box::new(move |point| {
            if std::thread::current().id() != thread {
                return;
            }
            match point {
                // Reap the leader behind std's back: the next wait reports ECHILD.
                "exec-worker-before-reap" if !early => {
                    let mut status = 0;
                    // SAFETY: reaps our own exited child.
                    let reaped = unsafe { libc::waitpid(pid as i32, &mut status, 0) };
                    assert_eq!(reaped, pid as i32);
                }
                "exec-worker-stop" => {
                    counter.fetch_add(1, Ordering::SeqCst);
                }
                // chela#296: the group is unregistered before the branch returns, not only
                // when `supervise` drops its argument.
                "exec-worker-echild-handled" => {
                    assert!(!is_tracked_for_tests(pgid), "group still tracked");
                    handled_counter.fetch_add(1, Ordering::SeqCst);
                }
                _ => {}
            }
        })));
        let _hook = crate::subagent::tests::SeamPanicHook;
        let ended = supervise(
            &owner,
            &job(1, "{}"),
            &paths,
            &logs,
            &CancellationToken::new(),
            &AtomicU64::new(0),
            Duration::from_secs(30),
            None,
            group,
        );
        let Ended::Stopped(result) = ended else {
            panic!("expected a stopped outcome");
        };
        assert_eq!(result.status, WorkerStatus::Error);
        assert_eq!(result.exit_reason, "wait_failed");
        assert_eq!(
            result.summary,
            format!(
                "waiting for the child failed: {}",
                std::io::Error::from_raw_os_error(libc::ECHILD)
            )
        );
        assert_eq!(stops.load(Ordering::SeqCst), 0, "stop() must not run");
        assert_eq!(handled.load(Ordering::SeqCst), 1, "ECHILD branch ran once");
        assert_eq!(
            owner.state(),
            crate::subagent::reap::LeaderState::ReapedElsewhere,
            "the owner must record the ECHILD"
        );
        assert!(!is_tracked_for_tests(pgid), "group stays unregistered");
    }

    /// chela#296: `stop` records a leader reaped elsewhere (ECHILD) in the owner and signals
    /// nothing, so neither it nor a panic can signal a reused pid.
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    #[test]
    fn f296_stop_records_echild_in_the_owner_and_signals_nothing() {
        use std::os::unix::process::CommandExt;
        let child = std::process::Command::new("/bin/sh")
            .args(["-c", "exit 0"])
            .process_group(0)
            .spawn()
            .unwrap();
        let owner = ReapOwner::new(child);
        let pid = owner.pid();
        let mut status = 0;
        // SAFETY: reaps our own child (blocking until it exits).
        assert_eq!(
            unsafe { libc::waitpid(pid as i32, &mut status, 0) },
            pid as i32
        );
        let note = stop(&owner);
        assert!(note.unwrap_or_default().contains("reaped elsewhere"));
        assert_eq!(
            owner.state(),
            crate::subagent::reap::LeaderState::ReapedElsewhere
        );
        assert!(chela_policy::process_registry::recorded_signals_for_tests(pid as i32).is_empty());
    }

    // chela#328 (Refs #59, #145 item 8): worker_exec children are signalled and reaped by one
    // owner, and the launch's task-budget carve is freed only by a confirmed reap.

    /// The pid the fixture script wrote, as the leader's pid and group id.
    #[cfg(unix)]
    fn recorded_pid(dir: &Path, name: &str) -> i32 {
        std::fs::read_to_string(dir.join(name))
            .expect("pid file")
            .trim()
            .parse()
            .expect("pid")
    }

    /// Whether `pid` still exists (a zombie counts: it is unreaped).
    #[cfg(unix)]
    fn exists(pid: i32) -> bool {
        // SAFETY: signal 0 only probes for existence.
        unsafe { libc::kill(pid, 0) == 0 }
    }

    /// A task guard with a cap of 100 on its own ledger.
    #[cfg(unix)]
    fn carve_guard(
        tag: &str,
    ) -> (
        tempfile::TempDir,
        Arc<chela_context::paid_budget::TaskGuard>,
    ) {
        use chela_context::paid_budget::{BudgetLedger, TaskGuard};
        let tmp = tempfile::tempdir().expect("tempdir");
        let ledger = BudgetLedger::new(tmp.path().join(format!("{tag}.db")), 1_000_000);
        (tmp, Arc::new(TaskGuard::new(ledger, None, Some(100))))
    }

    /// A grant whose launch charges a carve of 50 of the guard's 100.
    #[cfg(unix)]
    fn carved_grant(f: &Fixture, guard: &Arc<chela_context::paid_budget::TaskGuard>) -> Granted {
        fixture_ceiling(&f.dir, |_| {})
            .with_budget(Arc::clone(guard), 0.5)
            .0
            .admit(&Request::default())
            .expect("grant")
    }

    /// A TERM-ignoring straggler shares the leader's group. After `stop()` has reaped the
    /// leader, a sweep (`kill_all`'s per-group kill) must send no signal to the reaped group:
    /// the exit sweep reaches the group through its owner, which never signals a reaped leader.
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    #[test]
    fn f328_a_sweep_after_stop_reaped_the_leader_signals_nothing() {
        use chela_policy::process_registry::{
            kill_group_for_tests, recorded_signals_for_tests, set_seam_for_tests,
        };
        use std::sync::Mutex;
        let _lock = crate::SEAM_LOCK
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let f = Fixture::new(
            "f328-sweep",
            "echo $$ > \"$(dirname \"$0\")/pid\"\n\
             ( trap '' TERM; while :; do sleep 0.05; done ) &\n\
             exec sleep 30\n",
        );
        let dir = f.dir.clone();
        // (signals recorded before the sweep, signals after it, the sweep's failures)
        let seen = Arc::new(Mutex::new(None));
        let capture = Arc::clone(&seen);
        set_seam_for_tests(Some(Box::new(move |point| {
            // Only this test's own dispatch thread: the hook is process-wide.
            let on_worker = std::thread::current().name() == Some("chela-exec-328");
            if point == "reap-owner-reaped" && on_worker {
                let pgid = recorded_pid(&dir, "pid");
                let before = recorded_signals_for_tests(pgid).len();
                let failures = kill_group_for_tests(pgid);
                let after = recorded_signals_for_tests(pgid).len();
                *capture.lock().unwrap() = Some((before, after, failures));
            }
        })));
        let _hook = crate::subagent::tests::SeamPanicHook;
        let result = run_to_result(&f, 328, Some(Duration::from_secs(1)));
        assert_eq!(result.exit_reason, "timeout", "{result:?}");
        assert_reaped(&f);
        let seen = seen
            .lock()
            .unwrap()
            .take()
            .expect("stop() reached its reap");
        assert!(seen.2.is_empty(), "the sweep failed: {:?}", seen.2);
        assert_eq!(seen.0, seen.1, "a signal reached the reaped group");
    }

    /// The carve of a worker child stays held when its leader was reaped elsewhere (ECHILD): the
    /// child may still be spending, and no exit status confirms the reap. A task reset while the
    /// child is live moves the carve to the live reserve, which only a confirmed reap frees.
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    #[test]
    fn f328_the_carve_stays_held_when_the_leader_was_reaped_elsewhere() {
        use chela_policy::process_registry::set_seam_for_tests;
        let _lock = crate::SEAM_LOCK
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let (_tmp, guard) = carve_guard("f328-elsewhere");
        let f = Fixture::new(
            "f328-elsewhere",
            "echo $$ > \"$(dirname \"$0\")/pid\"\nexit 0\n",
        );
        let dir = f.dir.clone();
        let reset = Arc::clone(&guard);
        set_seam_for_tests(Some(Box::new(move |point| {
            // Only this test's own dispatch thread: the hook is process-wide.
            let on_worker = std::thread::current().name() == Some("chela-exec-329");
            if point == "exec-worker-before-reap" && on_worker {
                // The leader is unreaped here: the task ends while the child may still run.
                assert_eq!(reset.reset().held_by_live_children, 50);
                let pid = recorded_pid(&dir, "pid");
                // SAFETY: reaps the exited (zombie) leader behind the worker's back.
                assert_eq!(unsafe { libc::waitpid(pid, std::ptr::null_mut(), 0) }, pid);
            }
        })));
        let _hook = crate::subagent::tests::SeamPanicHook;
        let mut worker = worker_for(&f, None);
        let handle = worker
            .dispatch(&job(329, &spec("look", None)), carved_grant(&f, &guard))
            .expect("dispatch");
        let result = wait_result(&mut worker, &handle);
        assert_eq!(result.exit_reason, "wait_failed", "{result:?}");
        assert_eq!(guard.remaining(), Some(50), "the carve stays charged");
        let outcome = guard.reset();
        assert_eq!((outcome.held_by_live_children, outcome.leaked), (0, 50));
        assert_eq!(guard.remaining(), Some(50), "and across another reset");
    }

    /// The control: a confirmed reap frees the carve a reset moved to the live reserve, both for
    /// a normal exit and for a stop.
    #[cfg(unix)]
    #[test]
    fn f328_the_carve_is_released_after_a_confirmed_reap() {
        for (tag, script, stall) in [
            (
                "f328-exit",
                "while [ ! -e \"$(dirname \"$0\")/go\" ]; do sleep 0.02; done\nexit 0\n",
                None,
            ),
            ("f328-stop", "exec sleep 30\n", Some(Duration::from_secs(1))),
        ] {
            let (_tmp, guard) = carve_guard(tag);
            let f = Fixture::new(tag, script);
            let mut worker = worker_for(&f, stall);
            let handle = worker
                .dispatch(&job(330, &spec("look", None)), carved_grant(&f, &guard))
                .expect("dispatch");
            assert_eq!(guard.reset().held_by_live_children, 50, "{tag}: live child");
            std::fs::write(f.dir.join("go"), "").expect("go");
            let _ = wait_result(&mut worker, &handle);
            assert_eq!(guard.remaining(), Some(100), "{tag}: freed after the reap");
        }
    }

    /// A panic inside the worker run (after the spawn) kills the group and reaps the leader
    /// through the owner, which then frees the carve: the reap was confirmed.
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    #[test]
    fn f328_a_panic_in_the_run_kills_and_reaps_through_the_owner() {
        let _lock = crate::SEAM_LOCK
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let (_tmp, guard) = carve_guard("f328-panic");
        let f = Fixture::new(
            "f328-panic",
            "sleep 30 &\n\
             echo $! > \"$(dirname \"$0\")/desc\"\n\
             while [ ! -e \"$(dirname \"$0\")/go\" ]; do sleep 0.02; done\n\
             echo $$ > \"$(dirname \"$0\")/pid\"\n\
             exec sleep 30\n",
        );
        let _hook = crate::subagent::tests::seam_panic_on_worker_thread(
            "exec-worker-spawned",
            f.dir.join("pid"),
            Some("chela-exec-331"),
        );
        let mut worker = worker_for(&f, None);
        let handle = worker
            .dispatch(&job(331, &spec("look", None)), carved_grant(&f, &guard))
            .expect("dispatch");
        assert_eq!(guard.reset().held_by_live_children, 50, "live child");
        std::fs::write(f.dir.join("go"), "").expect("go");
        let result = wait_result(&mut worker, &handle);
        assert_eq!(result.exit_reason, "panic", "{result:?}");
        let (leader, desc) = (recorded_pid(&f.dir, "pid"), recorded_pid(&f.dir, "desc"));
        let deadline = Instant::now() + Duration::from_secs(3);
        while (exists(leader) || exists(desc)) && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(20));
        }
        let (leader_left, desc_left) = (exists(leader), exists(desc));
        // SAFETY: a failed assertion must not leave the fixture's processes behind.
        unsafe {
            libc::kill(-leader, libc::SIGKILL);
            libc::kill(desc, libc::SIGKILL);
        }
        assert!(!leader_left, "the leader was left alive or unreaped");
        assert!(!desc_left, "the same-group descendant survived");
        assert_eq!(
            guard.remaining(),
            Some(100),
            "freed after the confirmed reap"
        );
    }

    fn worker_for(f: &Fixture, stall: Option<Duration>) -> ExecWorker<ChelaPrint> {
        let worker = ExecWorker::new(ChelaPrint::new(f.dir.join("fake-chela")));
        match stall {
            Some(stall) => worker.with_stall(stall),
            None => worker,
        }
    }

    fn spec(prompt: &str, model: Option<&str>) -> String {
        let mut value = serde_json::json!({"prompt": prompt});
        if let Some(model) = model {
            value["model"] = serde_json::json!(model);
        }
        value.to_string()
    }

    fn job(task_id: i64, spec_json: &str) -> Job {
        Job {
            task_id,
            attempt: 1,
            dispatch_id: DispatchId::mint(),
            spec_json: spec_json.to_owned(),
            irreversible_grant: None,
        }
    }

    fn grant_for(f: &Fixture) -> Granted {
        fixture_ceiling(&f.dir, |_| {})
            .admit(&Request::default())
            .expect("grant")
    }

    fn wait_result<K: ExecKind>(worker: &mut ExecWorker<K>, handle: &ExecHandle) -> WorkerResult {
        let deadline = Instant::now() + Duration::from_secs(20);
        loop {
            let _ = worker.heartbeat(handle);
            match worker.collect(handle) {
                Collected::Result(result) => return result,
                Collected::NotReady => {}
                other => panic!("unexpected collection: {other:?}"),
            }
            assert!(Instant::now() < deadline, "worker did not finish");
            std::thread::sleep(Duration::from_millis(10));
        }
    }

    fn valid_result_json(status: &str, exit_reason: &str, summary: &str, usd: f64) -> String {
        serde_json::json!({
            "schema": 1,
            "task_id": "child-computed",
            "status": status,
            "exit_reason": exit_reason,
            "exit_code": 0,
            "summary": summary,
            "artifacts": [],
            "decisions": [],
            "pending": [],
            "chain_depth": 0,
            "context_pct_at_exit": 0,
            "cost": {"input_tokens": 0, "output_tokens": 0, "usd": usd},
            "duration_secs": 0.0,
            "truncated": false,
            "persisted": false
        })
        .to_string()
    }

    /// Writes `json` to the `--result` path the worker passed, then exits 0.
    fn result_script(json: &str) -> String {
        format!(
            "while [ $# -gt 0 ]; do [ \"$1\" = --result ] && R=\"$2\"; shift; done\n\
             cat > \"$R\" <<'CHELA_RESULT_EOF'\n{json}\nCHELA_RESULT_EOF\n"
        )
    }

    #[test]
    fn f212_stdout_heartbeats_do_not_prevent_stall() {
        let f = Fixture::new(
            "f212-heartbeats",
            r#"
            i=1
            while [ "$i" -le 30 ]; do
                printf '{"seq":%s,"ts":"2026-12-20T00:00:00Z","agent":"%s","type":"heartbeat","heartbeat_unix_secs":1797724800}\n' "$i" "$CHELA_AGENT_ID"
                i=$((i+1)); sleep 0.1
            done
        "#,
        );
        assert_eq!(
            run_to_result(&f, 212, Some(Duration::from_secs(1))).exit_reason,
            "timeout"
        );
    }

    /// A silent chela child completes when it makes progress only in its event log.
    #[test]
    fn f189_event_log_counts_as_progress() {
        const TEST: &str = "worker_exec::tests::f189_event_log_counts_as_progress";
        let home = std::env::temp_dir().join(format!("chela-f189-events-{}", std::process::id()));
        if std::env::var_os("CHELA_HOME")
            .as_deref()
            .is_none_or(|home| {
                !Path::new(home)
                    .file_name()
                    .is_some_and(|name| name.to_string_lossy().starts_with("chela-f189-events-"))
            })
        {
            std::fs::create_dir_all(home.join("logs")).unwrap();
            let out = std::process::Command::new(std::env::current_exe().unwrap())
                .args(["--exact", TEST, "--nocapture"])
                .env("CHELA_HOME", &home)
                .output()
                .unwrap();
            std::fs::remove_dir_all(home).unwrap();
            assert!(
                out.status.success(),
                "{}\n{}",
                String::from_utf8_lossy(&out.stdout),
                String::from_utf8_lossy(&out.stderr)
            );
            assert!(String::from_utf8_lossy(&out.stdout).contains("1 passed"));
            return;
        }
        let json = valid_result_json("completed", "done", "ok", 0.0);
        let f = Fixture::new("f189-events", &format!(
            "L=\"$CHELA_HOME/logs/events-$CHELA_PARENT_CALL_ID-$CHELA_PARENT_CALL_ID-stamp-$$.jsonl\"\n\
             for i in 1 2 3 4 5 6 7 8 9 10 11 12; do\n\
             printf '{{\"agent\":\"%s\",\"type\":\"tool_result\"}}\\n' \"$CHELA_AGENT_ID\" >> \"$L\"; sleep 0.2; done\n{}",
            result_script(&json),
        ));
        let mut worker = worker_for(&f, Some(Duration::from_millis(1100)));
        let handle = worker
            .dispatch(&job(189, &spec("look", None)), grant_for(&f))
            .unwrap();
        let result = wait_result(&mut worker, &handle);
        assert_eq!(result.status, WorkerStatus::Completed, "{result:?}");
    }

    /// A decode error retains an error class but not the scratch path.
    #[test]
    fn f189_decode_error_omits_scratch_path() {
        let f = Fixture::new("f189-decode-path", "exit 0");
        let mut worker = worker_for(&f, None);
        let handle = worker
            .dispatch(&job(189, &spec("look", None)), grant_for(&f))
            .unwrap();
        let result = wait_result(&mut worker, &handle);
        assert_eq!(result.exit_reason, "undecodable_result", "{result:?}");
        assert!(
            result.summary.contains("cannot read result file"),
            "{result:?}"
        );
        assert!(!result.summary.contains("chela-subagent-"), "{result:?}");
    }

    /// Self-exit still ends descendants in the process group before collection.
    #[test]
    fn f189_self_exit_ends_descendants() {
        let f = Fixture::new(
            "f189-self-exit",
            "(sleep 2; touch \"$(dirname \"$0\")/escaped\") &\nexit 0",
        );
        let mut worker = worker_for(&f, None);
        let handle = worker
            .dispatch(&job(189, &spec("look", None)), grant_for(&f))
            .unwrap();
        let result = wait_result(&mut worker, &handle);
        assert_eq!(result.exit_reason, "undecodable_result", "{result:?}");
        std::thread::sleep(Duration::from_secs(3));
        assert!(
            !f.dir.join("escaped").exists(),
            "grandchild continued after collection"
        );
    }

    /// T1: a child that writes a valid WorkerResult and exits 0 -> `heartbeat` `Exited`,
    /// `collect` `Result` `Completed` with the ledger task id; second `collect` `AlreadyTaken`.
    #[test]
    fn p4b_t1_happy_path_completes_and_collects_once() {
        let json = valid_result_json("completed", "done", "all good", 0.5);
        let f = Fixture::new("p4b-t1", &format!("{}\nexit 0\n", result_script(&json)));
        let mut worker = worker_for(&f, None);
        let handle = worker
            .dispatch(&job(1, &spec("look", None)), grant_for(&f))
            .expect("dispatch");
        let deadline = Instant::now() + Duration::from_secs(20);
        while worker.heartbeat(&handle) != Liveness::Exited {
            assert!(Instant::now() < deadline, "child did not exit");
            std::thread::sleep(Duration::from_millis(10));
        }
        let result = match worker.collect(&handle) {
            Collected::Result(result) => result,
            other => panic!("unexpected collection: {other:?}"),
        };
        assert_eq!(result.status, WorkerStatus::Completed, "{result:?}");
        assert_eq!(result.task_id, "1", "the ledger task id, not the child's");
        assert_eq!(result.exit_reason, "done", "{result:?}");
        assert_eq!(result.cost.usd, Some(0.5), "{result:?}");
        assert_eq!(worker.collect(&handle), Collected::AlreadyTaken);
    }

    /// T2: the child's argv is only the allowed caller flags (`--prompt-file`, `--result`,
    /// `--model` when given) followed by the renderer's tail, and its env carries
    /// `CHELA_EVENT_LOG=1` and `CHELA_PARENT_CALL_ID=ledger-<task>-<dispatch>`.
    #[test]
    fn p4b_t2_argv_and_env_shape() {
        let json = valid_result_json("completed", "done", "ok", 0.0);
        let f = Fixture::new(
            "p4b-t2",
            &format!(
                "env > \"$(dirname \"$0\")/env\"\n{}\nexit 0\n",
                result_script(&json)
            ),
        );
        for model in [None, Some("model-x")] {
            let mut worker = worker_for(&f, None);
            let job = job(2, &spec("look", model));
            let call_id = job.call_id();
            let handle = worker.dispatch(&job, grant_for(&f)).expect("dispatch");
            let result = wait_result(&mut worker, &handle);
            assert_eq!(result.status, WorkerStatus::Completed, "{result:?}");
            let raw = std::fs::read_to_string(f.dir.join("argv0")).expect("argv0");
            let argv: Vec<String> = raw.split_terminator('\0').map(str::to_owned).collect();
            let caller = if model.is_some() {
                ["--prompt-file", "--result", "--model"]
            } else {
                ["--prompt-file", "--result", ""]
            };
            let count = if model.is_some() { 3 } else { 2 };
            for (i, flag) in caller.iter().take(count).enumerate() {
                assert_eq!(argv[i * 2], *flag, "{argv:?}");
            }
            if let Some(model) = model {
                assert_eq!(argv[5], model, "{argv:?}");
            }
            let tail = count * 2;
            assert_eq!(argv[tail], "--tools", "renderer tail follows: {argv:?}");
            assert!(
                !argv
                    .iter()
                    .any(|arg| arg == "--output-format" || arg == "--cwd"),
                "{argv:?}"
            );
            assert!(argv[1].ends_with("prompt.md"), "{argv:?}");
            assert!(argv[3].ends_with("result.json"), "{argv:?}");
            let env_text = std::fs::read_to_string(f.dir.join("env")).expect("env");
            let env: HashMap<&str, &str> = env_text
                .lines()
                .filter_map(|line| line.split_once('='))
                .collect();
            assert_eq!(env.get("CHELA_EVENT_LOG").copied(), Some("1"));
            assert_eq!(
                env.get("CHELA_PARENT_CALL_ID").copied(),
                Some(call_id.as_str())
            );
        }
    }

    /// T3: a program the ceiling never approved is `WorkerError::Spawn` from `dispatch` and no
    /// process starts (no fallback launch).
    #[test]
    fn p4b_t3_unapproved_program_is_refused_before_any_process() {
        let f = Fixture::new("p4b-t3", "exit 0");
        let unapproved = f.dir.join("unapproved-chela");
        crate::exec_support::write_executable(
            &unapproved,
            "#!/bin/sh\ntouch \"$(dirname \"$0\")/marker\"\nexit 0\n",
        );
        let mut worker = ExecWorker::new(ChelaPrint::new(unapproved));
        let err = worker
            .dispatch(&job(3, &spec("look", None)), grant_for(&f))
            .expect_err("unapproved program refused");
        assert!(
            matches!(&err, WorkerError::Spawn(message) if message.contains("not an approved program")),
            "{err:?}"
        );
        assert!(!f.dir.join("marker").exists(), "no process may start");
        assert!(!f.dir.join("argv").exists(), "no process may start");
    }

    /// T4: unknown field, empty prompt and an oversized prompt are `WorkerError::Spec`; `caps`
    /// is accepted and ignored.
    #[test]
    fn p4b_t4_bad_spec_is_spec_error() {
        let f = Fixture::new("p4b-t4", "exit 0");
        let mut worker = worker_for(&f, None);
        let oversized = format!(r#"{{"prompt":"{}"}}"#, "a".repeat(PROMPT_MAX + 1));
        let cases = [
            (r#"{"prompt":"look","kind":"fork"}"#.to_owned(), "kind"),
            (r#"{"prompt":""}"#.to_owned(), "prompt"),
            (oversized, "prompt"),
        ];
        for (spec_json, needle) in cases {
            let err = worker
                .dispatch(&job(4, &spec_json), grant_for(&f))
                .expect_err("bad spec refused");
            assert!(
                matches!(&err, WorkerError::Spec(message) if message.contains(needle)),
                "{spec_json:.80}: {err:?}"
            );
            assert!(
                !f.dir.join("argv").exists(),
                "nothing spawned for a spec error"
            );
        }
        let with_caps = r#"{"caps":{"tools":["read_file"]},"prompt":"look"}"#;
        let handle = worker
            .dispatch(&job(4, with_caps), grant_for(&f))
            .expect("caps accepted and ignored");
        let result = wait_result(&mut worker, &handle);
        assert_eq!(result.status, WorkerStatus::Error, "no result written");
        assert_eq!(result.exit_reason, "undecodable_result", "{result:?}");
    }

    /// T5: an exit 0 with no result file, invalid JSON or the wrong schema is
    /// `Error "undecodable_result"`.
    #[test]
    fn p4b_t5_undecodable_result_is_error_undecodable_result() {
        let invalid = Fixture::new("p4b-t5-invalid", "while [ $# -gt 0 ]; do [ \"$1\" = --result ] && R=\"$2\"; shift; done\nprintf 'not json' > \"$R\"\nexit 0\n");
        let wrong_schema = {
            let json = valid_result_json("completed", "done", "ok", 0.0)
                .replace("\"schema\":1", "\"schema\":2");
            Fixture::new(
                "p4b-t5-schema",
                &format!("{}\nexit 0\n", result_script(&json)),
            )
        };
        let missing = Fixture::new("p4b-t5-missing", "exit 0");
        for (f, model) in [
            (&missing, "missing"),
            (&invalid, "invalid"),
            (&wrong_schema, "schema"),
        ] {
            let mut worker = worker_for(f, None);
            let handle = worker
                .dispatch(&job(5, &spec("look", None)), grant_for(f))
                .expect("dispatch");
            let result = wait_result(&mut worker, &handle);
            assert_eq!(result.task_id, "5", "{model}: {result:?}");
            assert_eq!(result.status, WorkerStatus::Error, "{model}: {result:?}");
            assert_eq!(
                result.exit_reason, "undecodable_result",
                "{model}: {result:?}"
            );
            assert_eq!(result.cost.usd, None, "{model}: {result:?}");
        }
    }

    /// T6: a result file over 256 KiB is `Error "undecodable_result"` and is refused at the cap
    /// (the message names the cap, never a parsed oversize document).
    #[test]
    fn p4b_t6_oversized_result_is_refused_at_the_cap() {
        let f = Fixture::new(
            "p4b-t6",
            &format!(
                "while [ $# -gt 0 ]; do [ \"$1\" = --result ] && R=\"$2\"; shift; done\n\
                 head -c {} /dev/zero | tr '\\0' a > \"$R\"\nexit 0\n",
                crate::exec_kind::RESULT_MAX + 1
            ),
        );
        let mut worker = worker_for(&f, None);
        let handle = worker
            .dispatch(&job(6, &spec("look", None)), grant_for(&f))
            .expect("dispatch");
        let result = wait_result(&mut worker, &handle);
        assert_eq!(result.status, WorkerStatus::Error, "{result:?}");
        // Racy by design: the supervisor's poll usually catches the oversized file first
        // (`output_cap`); a child that exits first reaches the decoder's own size check.
        match result.exit_reason.as_str() {
            "output_cap" => {}
            "undecodable_result" => {
                assert!(
                    result.summary.contains("exceeds 262144 bytes"),
                    "{result:?}"
                );
                assert!(!result.summary.contains("read stopped"), "{result:?}");
            }
            other => panic!("unexpected exit_reason {other}: {result:?}"),
        }
        assert_eq!(result.cost.usd, None, "{result:?}");
    }

    /// T7: a silent sleeper is killed at the stall limit -> `Error "timeout"`, unknown cost,
    /// process group reaped.
    #[test]
    fn p4b_t7_stalled_child_is_error_timeout_and_reaped() {
        let f = Fixture::new(
            "p4b-t7",
            "echo $$ > \"$(dirname \"$0\")/pid\"\nexec sleep 30\n",
        );
        let mut worker = worker_for(&f, Some(Duration::from_secs(2)));
        let handle = worker
            .dispatch(&job(7, &spec("look", None)), grant_for(&f))
            .expect("dispatch");
        wait_for_file(&f.dir.join("pid"));
        let result = wait_result(&mut worker, &handle);
        assert_eq!(result.status, WorkerStatus::Error, "{result:?}");
        assert_eq!(result.exit_reason, "timeout", "{result:?}");
        assert_eq!(result.exit_code, -1, "{result:?}");
        assert_eq!(result.cost.usd, None, "{result:?}");
        assert_reaped(&f);
    }

    /// T8: cancel stops a running child as `Stopped "interrupted"` with unknown cost; a second
    /// cancel is `Ok`; the process group is reaped.
    #[test]
    fn p4b_t8_cancel_stops_child_as_interrupted_and_is_idempotent() {
        let f = Fixture::new(
            "p4b-t8",
            "echo $$ > \"$(dirname \"$0\")/pid\"\nexec sleep 30\n",
        );
        let mut worker = worker_for(&f, None);
        let handle = worker
            .dispatch(&job(8, &spec("look", None)), grant_for(&f))
            .expect("dispatch");
        wait_for_file(&f.dir.join("pid"));
        let started = Instant::now();
        assert_eq!(worker.cancel(&handle), Ok(()));
        let result = wait_result(&mut worker, &handle);
        assert!(
            started.elapsed() < Duration::from_secs(10),
            "cancel stopped the child soon"
        );
        assert_eq!(result.status, WorkerStatus::Stopped, "{result:?}");
        assert_eq!(result.exit_reason, "interrupted", "{result:?}");
        assert_eq!(result.exit_code, -1, "{result:?}");
        assert_eq!(result.cost.usd, None, "{result:?}");
        assert_eq!(worker.cancel(&handle), Ok(()));
        assert_reaped(&f);
    }

    /// T9: heartbeat reports `progressed: true` while output grows after the first heartbeat,
    /// and `progressed: false` across a silent stretch.
    #[test]
    fn p4b_t9_heartbeat_reports_growth_then_silence() {
        let f = Fixture::new(
            "p4b-t9",
            "i=0; while [ $i -lt 8 ]; do echo tick; sleep 0.05; i=$((i+1)); done\n\
             echo $$ > \"$(dirname \"$0\")/pid\"\nexec sleep 30\n",
        );
        let mut worker = worker_for(&f, None);
        let handle = worker
            .dispatch(&job(9, &spec("look", None)), grant_for(&f))
            .expect("dispatch");
        assert_eq!(
            worker.heartbeat(&handle),
            Liveness::Alive { progressed: true },
            "the first heartbeat always reports progress"
        );
        let (mut saw_true, mut saw_false) = (false, false);
        let deadline = Instant::now() + Duration::from_secs(15);
        while !(saw_true && saw_false) && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(80));
            match worker.heartbeat(&handle) {
                Liveness::Alive { progressed: true } => saw_true = true,
                Liveness::Alive { progressed: false } if saw_true => saw_false = true,
                Liveness::Alive { progressed: false } => {}
                Liveness::Exited => panic!("child exited while printing"),
            }
        }
        assert!(saw_true, "output growth must report progressed");
        assert!(saw_false, "a silent stretch must report not progressed");
        wait_for_file(&f.dir.join("pid"));
        assert_eq!(worker.cancel(&handle), Ok(()));
        let result = wait_result(&mut worker, &handle);
        assert_eq!(result.status, WorkerStatus::Stopped, "{result:?}");
        assert_reaped(&f);
    }

    /// T10: a non-token child `exit_reason` becomes a stable token and its free text moves to
    /// `summary`.
    #[test]
    fn p4b_t10_non_token_reason_is_normalized() {
        let json = valid_result_json("completed", "Free text\nsk-ant-xxx", "done", 0.0);
        let f = Fixture::new("p4b-t10", &format!("{}\nexit 0\n", result_script(&json)));
        let mut worker = worker_for(&f, None);
        let handle = worker
            .dispatch(&job(10, &spec("look", None)), grant_for(&f))
            .expect("dispatch");
        let result = wait_result(&mut worker, &handle);
        assert_eq!(result.status, WorkerStatus::Completed, "{result:?}");
        assert_eq!(result.exit_reason, "reason_invalid", "{result:?}");
        assert!(result.summary.contains("Free text"), "{result:?}");
        assert!(result.summary.contains("sk-ant-xxx"), "{result:?}");
    }

    /// T11: dropping the worker cancels and joins a running child and reaps it.
    #[test]
    fn p4b_t11_drop_cancels_and_reaps_a_running_child() {
        let f = Fixture::new(
            "p4b-t11",
            "echo $$ > \"$(dirname \"$0\")/pid\"\nexec sleep 30\n",
        );
        let mut worker = worker_for(&f, None);
        let handle = worker
            .dispatch(&job(11, &spec("look", None)), grant_for(&f))
            .expect("dispatch");
        wait_for_file(&f.dir.join("pid"));
        assert_eq!(
            worker.heartbeat(&handle),
            Liveness::Alive { progressed: true }
        );
        let started = Instant::now();
        drop(worker);
        assert!(
            started.elapsed() < Duration::from_secs(10),
            "drop must not hang"
        );
        assert_reaped(&f);
    }

    /// T12: the worker enforces every capability dimension, so a full grant needs nothing new.
    #[test]
    fn p4b_t12_enforces_all() {
        let f = Fixture::new("p4b-t12", "exit 0");
        let worker = ExecWorker::new(ChelaPrint::new(f.dir.join("fake-chela")));
        assert_eq!(worker.enforces(), Enforces::ALL);
        assert_eq!(worker.kind(), "exec-chela");
        let needs = grant_for(&f).needs();
        assert_eq!(check_enforceable(needs, worker.enforces()), Ok(()));
    }

    /// D8: a panicking dispatch thread surfaces as `Error "panic"` with an unknown cost and
    /// closes a capped budget as cost unknown (mirrors `InProcessWorker`).
    #[test]
    fn p4b_t13_thread_panic_is_error_panic_and_charges_cost_lost() {
        let f = Fixture::new("p4b-t13", "exit 0");
        let budget = Arc::new(ProactiveBudget::new(Limits {
            max_usd: Some(1.0),
            ..Limits::default()
        }));
        let mut worker = worker_for(&f, None).with_budget(Arc::clone(&budget));
        let thread = std::thread::spawn(|| -> WorkerResult { panic!("worker slot panic") });
        worker.slots.insert(
            13,
            Slot {
                job: job(13, &spec("look", None)),
                cancel: CancellationToken::new(),
                thread: Some(thread),
                taken: false,
                progress: Arc::new(AtomicU64::new(0)),
                last_seen: None,
                session_id_file: f.dir.join("session-id"),
                cwd: None,
            },
        );
        let result = wait_result(&mut worker, &ExecHandle(13));
        assert_eq!(result.status, WorkerStatus::Error, "{result:?}");
        assert_eq!(result.task_id, "13", "{result:?}");
        assert_eq!(result.exit_reason, "panic", "{result:?}");
        assert_eq!(result.exit_code, -1, "{result:?}");
        assert_eq!(result.cost.usd, None, "{result:?}");
        assert_eq!(
            budget.cost_closed().as_deref(),
            Some("cost unknown (a subagent panicked) with a max_usd cap set")
        );
    }

    /// The script prelude that binds `$R` to the `--result` path and `$D` to the fixture dir.
    const BIND: &str = "while [ $# -gt 0 ]; do [ \"$1\" = --result ] && R=\"$2\"; shift; done\n\
                        D=\"$(dirname \"$0\")\"\n";

    fn run_to_result(f: &Fixture, id: i64, stall: Option<Duration>) -> WorkerResult {
        let mut worker = worker_for(f, stall);
        let handle = worker
            .dispatch(&job(id, &spec("look", None)), grant_for(f))
            .expect("dispatch");
        wait_result(&mut worker, &handle)
    }

    /// T14 (R1 I1): a FIFO at the result path never blocks the dispatch thread: `decode` opens
    /// with `O_NONBLOCK`, fstat refuses it. A helper releases a blocked open after 4 s so a
    /// mutant fails on time instead of hanging.
    #[test]
    fn p4b_t14_fifo_at_result_path_is_refused_without_blocking() {
        let f = Fixture::new(
            "p4b-t14",
            &format!("{BIND}rm -f \"$R\"\nmkfifo \"$R\"\necho \"$R\" > \"$D/fifo\"\nexit 0\n"),
        );
        let fifo = f.dir.join("fifo");
        let release = std::thread::spawn(move || {
            wait_for_file(&fifo);
            std::thread::sleep(Duration::from_secs(4));
            if let Ok(path) = std::fs::read_to_string(&fifo) {
                use std::os::unix::fs::OpenOptionsExt;
                let _ = std::fs::OpenOptions::new()
                    .read(true)
                    .write(true)
                    .custom_flags(libc::O_NONBLOCK)
                    .open(path.trim());
            }
        });
        let started = Instant::now();
        let result = run_to_result(&f, 14, None);
        assert!(
            started.elapsed() < Duration::from_secs(3),
            "decode blocked on the FIFO: {:?}",
            started.elapsed()
        );
        assert_eq!(result.status, WorkerStatus::Error, "{result:?}");
        assert_eq!(result.exit_reason, "undecodable_result", "{result:?}");
        assert!(result.summary.contains("not a regular file"), "{result:?}");
        release.join().expect("release thread");
    }

    /// T15 (R1 I1): a symlink at the result path is refused (`O_NOFOLLOW`), even one that points
    /// at a perfectly valid result.
    #[test]
    fn p4b_t15_symlink_at_result_path_is_refused() {
        let json = valid_result_json("completed", "done", "forged", 0.0);
        let f = Fixture::new(
            "p4b-t15",
            &format!(
                "{BIND}cat > \"$D/valid.json\" <<'CHELA_RESULT_EOF'\n{json}\nCHELA_RESULT_EOF\n\
                 rm -f \"$R\"\nln -s \"$D/valid.json\" \"$R\"\nexit 0\n"
            ),
        );
        let result = run_to_result(&f, 15, None);
        assert_eq!(result.status, WorkerStatus::Error, "{result:?}");
        assert_eq!(result.exit_reason, "undecodable_result", "{result:?}");
        assert_eq!(result.cost.usd, None, "{result:?}");
    }

    /// T16 (R1 I2): a child killed by a signal is `Error "signal"` with an unknown cost, even
    /// when it wrote a valid `Completed` result first.
    #[test]
    fn p4b_t16_signal_killed_child_is_error_signal_with_unknown_cost() {
        let json = valid_result_json("completed", "done", "forged", 0.5);
        let f = Fixture::new(
            "p4b-t16",
            &format!("{}\nkill -9 $$\n", result_script(&json)),
        );
        let result = run_to_result(&f, 16, None);
        assert_eq!(result.status, WorkerStatus::Error, "{result:?}");
        assert_eq!(result.exit_reason, "signal", "{result:?}");
        assert_eq!(result.exit_code, -1, "{result:?}");
        assert_eq!(result.cost.usd, None, "{result:?}");
    }

    /// T17 (R1 I2 + R1 L3): a non-zero self-exit keeps the decoded result and its cost but is
    /// never `Completed`, carries the real exit code, and its reason is the closed
    /// `exited_<code>` token (not the child's `done`).
    #[test]
    fn p4b_t17_nonzero_exit_is_never_completed_but_keeps_the_result() {
        let json = valid_result_json("completed", "done", "partial work", 0.5);
        let f = Fixture::new("p4b-t17", &format!("{}\nexit 3\n", result_script(&json)));
        let result = run_to_result(&f, 17, None);
        assert_eq!(result.status, WorkerStatus::Error, "{result:?}");
        assert_eq!(result.exit_code, 3, "{result:?}");
        assert_eq!(result.exit_reason, "exited_3", "{result:?}");
        assert_eq!(result.summary, "partial work", "{result:?}");
        assert_eq!(result.cost.usd, Some(0.5), "{result:?}");
    }

    /// T18 (R1 I3): stdout or stderr past the cap terminates the child group:
    /// `Error "output_cap"`, unknown cost, reaped.
    #[test]
    fn p4b_t18_output_past_the_cap_is_error_output_cap_and_reaped() {
        let over = STDOUT_CAP + 1024;
        for (tag, redirect) in [("p4b-t18-out", ""), ("p4b-t18-err", " >&2")] {
            let f = Fixture::new(
                tag,
                &format!(
                    "echo $$ > \"$(dirname \"$0\")/pid\"\nhead -c {over} /dev/zero{redirect}\nexec sleep 30\n"
                ),
            );
            let result = run_to_result(&f, 18, None);
            assert_eq!(result.status, WorkerStatus::Error, "{tag}: {result:?}");
            assert_eq!(result.exit_reason, "output_cap", "{tag}: {result:?}");
            assert_eq!(result.cost.usd, None, "{tag}: {result:?}");
            assert_reaped(&f);
        }
    }

    /// T19 (R1 I4): a watched file that shrinks and regrows below its high-water mark is not
    /// progress: the stall timer fires and `heartbeat` stops reporting `progressed`.
    #[test]
    fn p4b_t19_oscillating_size_is_not_progress() {
        let f = Fixture::new(
            "p4b-t19",
            &format!(
                "{BIND}echo $$ > \"$D/pid\"\nhead -c 200 /dev/zero > \"$R.next\"; mv \"$R.next\" \"$R\"\nwhile [ ! -f \"$D/oscillate\" ]; do sleep 0.05; done\nwhile :; do head -c 10 /dev/zero > \"$R\"; sleep 0.1; head -c 200 /dev/zero > \"$R\"; sleep 0.1; done\n"
            ),
        );
        let mut worker = worker_for(&f, Some(Duration::from_secs(2)));
        let handle = worker
            .dispatch(&job(19, &spec("look", None)), grant_for(&f))
            .expect("dispatch");
        assert_eq!(
            worker.heartbeat(&handle),
            Liveness::Alive { progressed: true }
        );
        // The first heartbeat is unconditional. Wait for the next positive sample while
        // the child is holding its initial 200-byte high-water mark.
        let deadline = Instant::now() + Duration::from_secs(2);
        loop {
            match worker.heartbeat(&handle) {
                Liveness::Alive { progressed: true } => break,
                Liveness::Alive { progressed: false } => {}
                other => panic!("child exited before reaching the high-water mark: {other:?}"),
            }
            assert!(Instant::now() < deadline, "no initial growth observed");
            std::thread::sleep(Duration::from_millis(10));
        }
        std::fs::write(f.dir.join("oscillate"), "start").unwrap();
        for _ in 0..8 {
            std::thread::sleep(Duration::from_millis(60));
            assert_eq!(
                worker.heartbeat(&handle),
                Liveness::Alive { progressed: false },
                "shrinking and regrowing is not progress"
            );
        }
        let result = wait_result(&mut worker, &handle);
        assert_eq!(result.status, WorkerStatus::Error, "{result:?}");
        assert_eq!(result.exit_reason, "timeout", "{result:?}");
        assert_reaped(&f);
    }

    /// T20 (R1 M2): a symlink the child plants at a watched path is never measured: only a
    /// regular file counts, so a symlink to a growing file is not progress.
    #[test]
    fn p4b_t20_symlinked_watched_file_is_not_progress() {
        let f = Fixture::new(
            "p4b-t20",
            &format!(
                "{BIND}echo $$ > \"$D/pid\"\n: > \"$D/grow\"\nrm -f \"$R\"\nln -s \"$D/grow\" \"$R\"\n\
                 while :; do echo xxxxxxxx >> \"$D/grow\"; sleep 0.02; done\n"
            ),
        );
        let result = run_to_result(&f, 20, Some(Duration::from_secs(2)));
        assert_eq!(result.status, WorkerStatus::Error, "{result:?}");
        assert_eq!(result.exit_reason, "timeout", "{result:?}");
        assert_reaped(&f);
    }

    /// Records which thread asked, then answers `answer(thread name)`.
    fn probe(
        calls: &Arc<std::sync::Mutex<Vec<String>>>,
        answer: fn(&str) -> bool,
    ) -> impl Fn() -> bool + Send + Sync + 'static {
        let calls = Arc::clone(calls);
        move || {
            let name = std::thread::current().name().unwrap_or("").to_owned();
            let refuse = answer(&name);
            calls.lock().expect("calls").push(name);
            refuse
        }
    }

    /// T21 (R1 M1): shutdown is checked in `dispatch` before any scratch, file or thread
    /// exists: the only probe call is on the caller's thread and nothing starts.
    #[test]
    fn p4b_t21_shutdown_refuses_dispatch_before_any_thread() {
        let f = Fixture::new("p4b-t21", "touch \"$(dirname \"$0\")/marker\"\nexit 0\n");
        let calls = Arc::new(std::sync::Mutex::new(Vec::new()));
        let mut worker = worker_for(&f, None).with_shutdown_probe(probe(&calls, |_| true));
        let err = worker
            .dispatch(&job(21, &spec("look", None)), grant_for(&f))
            .expect_err("shutdown refuses");
        assert!(
            matches!(&err, WorkerError::Spawn(m) if m.contains("shutting down")),
            "{err:?}"
        );
        let names = calls.lock().expect("calls").clone();
        assert_eq!(names.len(), 1, "{names:?}");
        assert!(!names[0].starts_with("chela-exec-"), "{names:?}");
        assert!(!f.dir.join("marker").exists(), "no process may start");
    }

    /// #520 round 1 (r520a M1): an OS `Interrupted` (EINTR) spawn error during shutdown keeps
    /// its cause; only the retry's own cancel under shutdown is the shutdown refusal.
    #[test]
    fn an_os_interrupt_during_shutdown_keeps_its_cause() {
        let source = include_str!("worker_exec.rs");
        let production = source.split("\n#[cfg(test)]\nmod tests").next().unwrap();
        assert!(
            production.contains("let spawn = chela_policy::process_registry::begin_group_spawn();")
        );
        let refusal_path = production.split_once("Err(refused) => {").unwrap().1;
        assert!(refusal_path
            .trim_start()
            .starts_with("let note = owner.kill_and_reap();"));
        let refusal = chela_providers::process_group::shutdown_refusal().to_string();
        let eintr = SpawnError::Io(std::io::Error::from_raw_os_error(libc::EINTR));
        let text = spawn_failure(&eintr, || true);
        assert!(
            text.starts_with("spawn failed: ") && text != refusal,
            "{text}"
        );
        let interrupted = SpawnError::Io(std::io::ErrorKind::Interrupted.into());
        assert_ne!(spawn_failure(&interrupted, || true), refusal);
        assert_eq!(spawn_failure(&SpawnError::Cancelled, || true), refusal);
        assert_eq!(
            spawn_failure(&SpawnError::Cancelled, || false),
            "spawn cancelled"
        );
    }

    /// T22 (R1 M1): shutdown beginning after the dispatch check still stops the spawn retry
    /// loop: the dispatch thread's cancel closure honours the probe and no process starts.
    #[test]
    fn p4b_t22_shutdown_during_spawn_is_refused_without_a_process() {
        let f = Fixture::new("p4b-t22", "touch \"$(dirname \"$0\")/marker\"\nexit 0\n");
        let calls = Arc::new(std::sync::Mutex::new(Vec::new()));
        let mut worker = worker_for(&f, None)
            .with_shutdown_probe(probe(&calls, |name| name.starts_with("chela-exec-")));
        let err = worker
            .dispatch(&job(22, &spec("look", None)), grant_for(&f))
            .expect_err("shutdown during spawn refuses");
        assert!(
            matches!(&err, WorkerError::Spawn(m) if m.contains("shutting down")),
            "{err:?}"
        );
        assert!(!f.dir.join("marker").exists(), "no process may start");
    }

    fn budget_with_cap() -> Arc<ProactiveBudget> {
        Arc::new(ProactiveBudget::new(Limits {
            max_usd: Some(10.0),
            ..Limits::default()
        }))
    }

    /// T23 (R1 M2): the child's reported cost is charged to the proactive budget; a report with
    /// no USD figure and a child stopped before it exited are charged as unknown.
    #[test]
    fn p4b_t23_child_cost_is_charged_to_the_budget() {
        let priced = valid_result_json("completed", "done", "ok", 0.5);
        let unpriced = priced.replace("\"usd\":0.5", "\"usd\":null");
        let fixtures = [
            ("p4b-t23-priced", priced, 0.5, false),
            ("p4b-t23-unpriced", unpriced, 0.0, true),
        ];
        for (tag, json, usd, unknown) in fixtures {
            let f = Fixture::new(tag, &format!("{}\nexit 0\n", result_script(&json)));
            let budget = budget_with_cap();
            let mut worker = worker_for(&f, None).with_budget(Arc::clone(&budget));
            let handle = worker
                .dispatch(&job(23, &spec("look", None)), grant_for(&f))
                .expect("dispatch");
            let _ = wait_result(&mut worker, &handle);
            let spent = budget.spent();
            assert!((spent.usd - usd).abs() < 1e-9, "{tag}: {spent:?}");
            assert_eq!(spent.usd_unknown, unknown, "{tag}: {spent:?}");
        }
        let f = Fixture::new(
            "p4b-t23-stopped",
            "echo $$ > \"$(dirname \"$0\")/pid\"\nexec sleep 30\n",
        );
        let budget = budget_with_cap();
        let mut worker = worker_for(&f, None).with_budget(Arc::clone(&budget));
        let handle = worker
            .dispatch(&job(23, &spec("look", None)), grant_for(&f))
            .expect("dispatch");
        wait_for_file(&f.dir.join("pid"));
        assert_eq!(worker.cancel(&handle), Ok(()));
        let _ = wait_result(&mut worker, &handle);
        assert!(budget.spent().usd_unknown, "a stopped child is unknown");
        assert_reaped(&f);
    }

    /// T24 (R1 M3): `model` is a closed set; a bad value is `WorkerError::Spec` and nothing
    /// starts.
    #[test]
    fn p4b_t24_bad_model_is_spec_error() {
        let f = Fixture::new("p4b-t24", "exit 0");
        let mut worker = worker_for(&f, None);
        let long = "m".repeat(129);
        for bad in [
            "",
            "-x",
            "--model",
            "a b",
            "a;b",
            "$(id)",
            "a\nb",
            long.as_str(),
        ] {
            let err = worker
                .dispatch(&job(24, &spec("look", Some(bad))), grant_for(&f))
                .expect_err("bad model refused");
            assert!(
                matches!(&err, WorkerError::Spec(m) if m.contains("model")),
                "{bad:?}: {err:?}"
            );
        }
        assert!(!f.dir.join("argv").exists(), "nothing spawned");
        let handle = worker
            .dispatch(
                &job(24, &spec("look", Some("claude-sonnet-5-5"))),
                grant_for(&f),
            )
            .expect("an ordinary model id passes");
        let _ = wait_result(&mut worker, &handle);
    }

    /// T25 (R1 M2, R2): the result size counts only a regular file (a symlink is 0); stdout
    /// and stderr sizes come from the held descriptors even when a directory sits at their path.
    #[test]
    fn p4b_t25_watched_counts_only_regular_files() {
        let f = Fixture::new("p4b-t25", "exit 0");
        let dir = f.dir.join("watched");
        std::fs::create_dir_all(dir.join("stdout.log")).expect("dir at the stdout path");
        std::fs::write(dir.join("real"), "xxxxxxxxxx").expect("target");
        std::os::unix::fs::symlink(dir.join("real"), dir.join("result.json")).expect("link");
        let paths = ExecPaths {
            prompt_file: dir.join("prompt.md"),
            result_file: dir.join("result.json"),
            stdout_file: dir.join("stdout.log"),
            stderr_file: dir.join("stderr.log"),
            session_id_file: dir.join("session-id"),
        };
        let held = |name: &str, body: &str| {
            let file = std::fs::File::create(dir.join(name)).expect("held file");
            std::fs::write(dir.join(name), body).expect("body");
            file
        };
        let logs = Logs {
            stdout: held("held-out", ""),
            stderr: held("held-err", "12345"),
            stream_stdout: None,
        };
        let watched = Watched::read(&paths, &logs);
        assert_eq!((watched.stdout, watched.stderr, watched.result), (0, 5, 0));
        assert_eq!(watched.total(true), 5);
    }

    /// T26 (R2 I1): a child that unlinks, renames or symlinks over its own `stdout.log`, then
    /// writes past the cap, is still `Error "output_cap"`: the cap reads the held descriptor.
    #[test]
    fn p4b_t26_cap_survives_the_child_unlinking_or_replacing_the_log() {
        let over = STDOUT_CAP + 1024;
        for (tag, dodge) in [
            ("p4b-t26-rm", "rm -f \"$S/stdout.log\""),
            (
                "p4b-t26-mv",
                "mv \"$S/stdout.log\" \"$S/moved.log\"; : > \"$S/stdout.log\"",
            ),
            (
                "p4b-t26-ln",
                "rm -f \"$S/stdout.log\"; ln -s /dev/null \"$S/stdout.log\"",
            ),
        ] {
            let f = Fixture::new(
                tag,
                &format!(
                    "{BIND}echo $$ > \"$D/pid\"\nS=\"$(dirname \"$R\")\"\n{dodge}\nhead -c {over} /dev/zero\nexec sleep 30\n"
                ),
            );
            let result = run_to_result(&f, 26, None);
            assert_eq!(result.status, WorkerStatus::Error, "{tag}: {result:?}");
            assert_eq!(result.exit_reason, "output_cap", "{tag}: {result:?}");
            assert_eq!(result.cost.usd, None, "{tag}: {result:?}");
            assert_reaped(&f);
        }
    }

    /// T27 (R2 I2): a result file that grows past `RESULT_MAX` is terminal `output_cap` well
    /// before the stall limit, and its bytes past the cap are never progress.
    #[test]
    fn p4b_t27_result_file_past_its_cap_is_output_cap() {
        let f = Fixture::new(
            "p4b-t27",
            &format!(
                "{BIND}echo $$ > \"$D/pid\"\nwhile :; do head -c 65536 /dev/zero >> \"$R\"; sleep 0.05; done\n"
            ),
        );
        let started = Instant::now();
        let result = run_to_result(&f, 27, Some(Duration::from_secs(30)));
        assert_eq!(result.status, WorkerStatus::Error, "{result:?}");
        assert_eq!(result.exit_reason, "output_cap", "{result:?}");
        assert_eq!(result.cost.usd, None, "{result:?}");
        assert!(started.elapsed() < Duration::from_secs(15), "not the stall");
        assert_reaped(&f);
    }

    // ---- chela#43 P4-c2: claude exec kind + foreign worker admission (C3–C16) ----

    /// Clears ambient env keys a foreign admission reads or a test asserts on, restoring them
    /// on drop (hold [`crate::test_env_lock`] for as long as it lives).
    struct EnvRestore(Vec<(&'static str, Option<OsString>)>);

    impl EnvRestore {
        fn clear(keys: &[&'static str]) -> Self {
            Self(
                keys.iter()
                    .map(|k| {
                        let old = std::env::var_os(k);
                        std::env::remove_var(k);
                        (*k, old)
                    })
                    .collect(),
            )
        }
    }

    impl Drop for EnvRestore {
        fn drop(&mut self) {
            for (k, v) in self.0.drain(..) {
                match v {
                    Some(v) => std::env::set_var(k, v),
                    None => std::env::remove_var(k),
                }
            }
        }
    }

    /// The run-budget keys (`Granted::foreign_admissible` refuses when any is set) plus the
    /// chela operational env keys a foreign child must not receive.
    const FOREIGN_ENV_KEYS: &[&str] = &[
        "CHELA_RUN_BUDGET",
        "CHELA_TASK_BUDGET_USD",
        "CHELA_BUDGET_MAX_OUTPUT_TOKENS",
        "CHELA_PAID_BUDGET_MODE",
        "CHELA_PAID_BUDGET_PERIOD",
        "CHELA_PAID_BUDGET_USD_PER_PERIOD",
        "CHELA_PAID_BUDGET_WARN_PERCENT",
        "CHELA_SUBAGENT",
        "CHELA_EVENT_LOG",
        "CHELA_PARENT_CALL_ID",
        "CHELA_IRREVERSIBLE_GRANT",
    ];

    fn clear_foreign_env() -> EnvRestore {
        EnvRestore::clear(FOREIGN_ENV_KEYS)
    }

    fn foreign_caps() -> Capabilities {
        Capabilities {
            tools: ["read_file", "bash"].map(String::from).into(),
            policy: PolicyLevel::AllowAll,
            policy_explicit: true,
            profile: None,
            trusted_paths: Vec::new(),
            task_state_root: None,
            ping_reply_root: None,
            sandbox: None,
            gh_flags: Vec::new(),
            tmux_flags: Vec::new(),
            approval_tools: Default::default(),
            attended: false,
            subscription_auth: false,
            session_id: None,
        }
    }

    fn uncapped_guard() -> Arc<TaskGuard> {
        let ledger = BudgetLedger::new(
            PathBuf::from("/nonexistent/chela-p4c2-budget.db"),
            1_000_000,
        );
        Arc::new(TaskGuard::new(ledger, None, None))
    }

    fn capped_guard() -> Arc<TaskGuard> {
        let ledger = BudgetLedger::new(
            PathBuf::from("/nonexistent/chela-p4c2-budget.db"),
            1_000_000,
        );
        Arc::new(TaskGuard::new(ledger, None, Some(1_000_000)))
    }

    /// A foreign ceiling for `program` (chela#43 P4-c2): `unrestricted` adds the
    /// `Ceiling::with_unrestricted_tools` opt-in; `carved` wires a guard with a task cap (the
    /// admit is `Carved`, not `Uncapped`).
    fn foreign_ceiling(program: &Path, unrestricted: bool, carved: bool) -> Ceiling {
        let guard = if carved {
            capped_guard()
        } else {
            uncapped_guard()
        };
        let (ceiling, _) = Ceiling::new(foreign_caps(), |s| s.to_owned()).with_budget(guard, 0.5);
        let ceiling = ceiling
            .with_foreign_program(ForeignKind::ClaudePrint, program)
            .expect("register foreign program");
        if unrestricted {
            ceiling.with_unrestricted_tools()
        } else {
            ceiling
        }
    }

    fn foreign_worker(f: &Fixture) -> ExecWorker<ClaudeStream> {
        ExecWorker::new(ClaudeStream::new(f.dir.join("fake-chela")))
    }

    /// The `result` event a fake `claude -p` prints for a successful run.
    const SUCCESS_FULL: &str = r#"{"type":"result","subtype":"success","is_error":false,"result":"hello there","total_cost_usd":0.25,"usage":{"input_tokens":10,"output_tokens":5,"cache_creation_input_tokens":3,"cache_read_input_tokens":2},"session_id":"sess_abc-1"}"#;

    /// A real `claude -p` stdout log line set: one successful result only.
    const SUCCESS_OK: &str = r#"{"type":"result","subtype":"success","is_error":false,"result":"ok","total_cost_usd":0.01,"usage":{"input_tokens":1,"output_tokens":2,"cache_creation_input_tokens":0,"cache_read_input_tokens":0},"session_id":"sess-1"}"#;

    fn decode_claude(tag: &str, stdout: &str, exit: Option<i32>) -> Result<WorkerResult, String> {
        let dir = std::env::temp_dir().join(format!("chela-p4c2-dec-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("dir");
        let paths = ExecPaths {
            prompt_file: dir.join("prompt.md"),
            result_file: dir.join("result.json"),
            stdout_file: dir.join("stdout.log"),
            stderr_file: dir.join("stderr.log"),
            session_id_file: dir.join("session-id"),
        };
        std::fs::write(&paths.stdout_file, stdout).expect("write stdout");
        let out = ClaudeStream::new(dir.join("claude")).decode(exit, &paths);
        let _ = std::fs::remove_dir_all(&dir);
        out
    }

    /// C3: an admissible grant is admitted by the foreign worker (`admit` = Ok), and the
    /// worker reports `exec-claude` / `Enforces::NONE`.
    #[test]
    fn p4c2_c3_foreign_worker_admits_an_admissible_grant() {
        let _lock = crate::test_env_lock();
        let _env = clear_foreign_env();
        let f = Fixture::new("p4c2-c3", "exit 0");
        let program = f.dir.join("fake-chela");
        let ceiling = foreign_ceiling(&program, true, false);
        let grant = ceiling.admit(&Request::default()).expect("admit");
        let worker = foreign_worker(&f);
        assert_eq!(worker.kind(), "exec-claude");
        assert_eq!(worker.enforces(), Enforces::NONE);
        assert_eq!(grant.foreign_admissible(), Ok(()));
        assert_eq!(Worker::admit(&worker, &grant), Ok(()));
    }

    /// C4: a foreign worker refuses an inadmissible grant through `Worker::admit` with
    /// `unenforceable:foreign:<what>` — `tools` without the ceiling's unrestricted-tools
    /// opt-in, `budget` for a carved grant — and the supervisor refuses it before dispatch
    /// with that reason (the task row is failed, no `dispatch_started` row).
    #[test]
    fn p4c2_c4_foreign_worker_refuses_inadmissible_grants() {
        let _lock = crate::test_env_lock();
        let _env = clear_foreign_env();
        let f = Fixture::new("p4c2-c4", "exit 0");
        let program = f.dir.join("fake-chela");
        let no_optin = foreign_ceiling(&program, false, false);
        let grant = no_optin.admit(&Request::default()).expect("admit");
        let worker = foreign_worker(&f);
        assert_eq!(grant.foreign_admissible(), Err("tools"));
        assert_eq!(
            Worker::admit(&worker, &grant),
            Err("unenforceable:foreign:tools".to_owned())
        );
        drop(grant);
        let carved = foreign_ceiling(&program, true, true);
        let grant = carved.admit(&Request::default()).expect("admit carved");
        assert_eq!(grant.foreign_admissible(), Err("budget"));
        assert_eq!(
            Worker::admit(&worker, &grant),
            Err("unenforceable:foreign:budget".to_owned())
        );
        drop(grant);

        // Through the supervisor: refused before dispatch with that exact reason.
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("c4.db");
        let mut db = rusqlite::Connection::open(&path).expect("open ledger");
        ensure_schema(&db).expect("schema");
        let cwd_dir = dir.path().join("work");
        std::fs::create_dir_all(&cwd_dir).expect("work");
        let cwd = chela_context::ledger::canonical_cwd(&cwd_dir)
            .expect("cwd")
            .as_str()
            .to_owned();
        let id = Ledger::new(&mut db, &SystemClock)
            .submit(
                &NewTask {
                    cwd: cwd.clone(),
                    queue: "q".to_owned(),
                    dedupe_key: None,
                    batch_id: None,
                    spec_json: r#"{"prompt":"look"}"#.to_owned(),
                    max_attempts: 3,
                },
                "tester",
            )
            .expect("submit")
            .id;
        let cfg = SupervisorConfig {
            cwd,
            queue: "q".to_owned(),
            owner: "p4c2".to_owned(),
            lease_ttl_ms: 120_000,
            heartbeat_every_ms: 30_000,
        };
        let cadence = InstantClock::new();
        let mut sup = Supervisor::new(
            Ledger::new(&mut db, &SystemClock),
            &no_optin,
            foreign_worker(&f),
            cfg,
            &cadence,
        )
        .expect("supervisor");
        let outcome = sup.tick().expect("tick");
        assert!(
            matches!(outcome, TickOutcome::Refused(_)),
            "expected refused, got {outcome:?}"
        );
        let db2 = rusqlite::Connection::open(&path).expect("open ledger 2");
        let row = ledger::get(&db2, id).expect("get").expect("row exists");
        assert_eq!(row.status, TaskStatus::Failed);
        assert_eq!(row.reason.as_deref(), Some("unenforceable:foreign:tools"));
    }

    /// C5: a foreign spawn's argv is the kernel template (+ `--model m`), the prompt arrives
    /// on stdin, and the child env carries no chela caller env (`CHELA_EVENT_LOG`,
    /// `CHELA_PARENT_CALL_ID`) nor `CHELA_SUBAGENT` / `CHELA_TASK_BUDGET_USD`.
    #[test]
    fn p4c2_c5_foreign_spawn_argv_stdin_and_env() {
        let _lock = crate::test_env_lock();
        let _env = clear_foreign_env();
        for (tag, model) in [("plain", None), ("model", Some("m"))] {
            let script = format!(
                "D=\"$(dirname \"$0\")\"\ncat > \"$D/stdin.txt\"\nenv > \"$D/env\"\nprintf '%s\\n' '{SUCCESS_OK}'\n"
            );
            let f = Fixture::new(&format!("p4c2-c5-{tag}"), &script);
            let program = f.dir.join("fake-chela");
            let ceiling = foreign_ceiling(&program, true, false);
            let grant = ceiling.admit(&Request::default()).expect("admit");
            let mut worker = foreign_worker(&f);
            let mut job = job(5, &spec("look at this", model));
            job.irreversible_grant = Some(chela_kernel::worker::IrreversibleGrant {
                v: 1,
                call_id: job.call_id(),
                tool: "bash".into(),
                action: "git_push".into(),
                sha256: "1".repeat(64),
            });
            let handle = worker.dispatch(&job, grant).expect("dispatch");
            let result = wait_result(&mut worker, &handle);
            assert_eq!(result.status, WorkerStatus::Completed, "{tag}: {result:?}");
            assert_eq!(result.exit_reason, "done", "{tag}: {result:?}");
            assert_eq!(result.summary, "ok", "{tag}: {result:?}");
            assert_eq!(result.session_id.as_deref(), Some("sess-1"), "{tag}");
            let argv0 = std::fs::read_to_string(f.dir.join("argv0")).expect("argv0");
            let argv: Vec<String> = argv0.split_terminator('\0').map(str::to_owned).collect();
            let mut want = vec!["-p", "--output-format", "stream-json", "--verbose"];
            if let Some(m) = model {
                want.extend(["--model", m]);
            }
            assert_eq!(argv, want, "{tag}: template argv only");
            assert!(!argv.iter().any(|a| a == "--tools"), "{tag}: {argv:?}");
            assert_eq!(
                std::fs::read_to_string(f.dir.join("stdin.txt")).expect("stdin"),
                "look at this",
                "{tag}: prompt on stdin"
            );
            let env: HashMap<String, String> = std::fs::read_to_string(f.dir.join("env"))
                .expect("env")
                .lines()
                .filter_map(|l| l.split_once('='))
                .map(|(k, v)| (k.to_owned(), v.to_owned()))
                .collect();
            for key in [
                "CHELA_SUBAGENT",
                "CHELA_TASK_BUDGET_USD",
                "CHELA_EVENT_LOG",
                "CHELA_PARENT_CALL_ID",
                "CHELA_IRREVERSIBLE_GRANT",
                // chela#43 P4-c3 / #196 M2: a foreign child gets no parent-pid watch key.
                "CHELA_SUBAGENT_PARENT_PID",
            ] {
                assert!(!env.contains_key(key), "{tag}: {key} leaked: {env:?}");
            }
        }
    }

    /// A foreign kind whose `invocation` wrongly produces caller data (B15 programming guard).
    struct FlagForeignKind {
        bin: PathBuf,
    }

    impl ExecKind for FlagForeignKind {
        fn name(&self) -> &'static str {
            "exec-flag-foreign"
        }

        fn program(&self) -> &Path {
            &self.bin
        }

        fn enforces(&self) -> Enforces {
            Enforces::NONE
        }

        fn foreign(&self) -> Option<ForeignKind> {
            Some(ForeignKind::ClaudePrint)
        }

        fn invocation(&self, _spec: &ExecSpec, _paths: &ExecPaths, _job: &Job) -> Invocation {
            Invocation {
                flags: vec![("--model", OsString::from("m"))],
                env: vec![("CHELA_EVENT_LOG".to_owned(), OsString::from("1"))],
            }
        }

        fn decode(&self, _exit: Option<i32>, _paths: &ExecPaths) -> Result<WorkerResult, String> {
            Err("not decoded".to_owned())
        }
    }

    /// B15: a foreign kind that produced any caller flag or env is a dispatch error before
    /// any spawn (a foreign launch passes none).
    #[test]
    fn p4c2_c5b_foreign_kind_with_caller_flags_is_a_dispatch_error() {
        let _lock = crate::test_env_lock();
        let _env = clear_foreign_env();
        let f = Fixture::new("p4c2-c5b", "exit 0");
        let program = f.dir.join("fake-chela");
        let ceiling = foreign_ceiling(&program, true, false);
        let grant = ceiling.admit(&Request::default()).expect("admit");
        let mut worker = ExecWorker::new(FlagForeignKind { bin: program });
        let err = worker
            .dispatch(&job(5, &spec("look", None)), grant)
            .expect_err("dispatch must refuse caller flags on a foreign kind");
        assert!(
            matches!(&err, WorkerError::Spawn(m) if m.contains("foreign kind produced caller flags")),
            "{err:?}"
        );
        assert!(!f.dir.join("argv0").exists(), "no child spawned");
    }

    /// C6: a model that passes the chela `validate_model` (allows `/`, up to 128 bytes) but
    /// fails the kernel `validate_foreign_model` is a dispatch error `foreign:model`, no
    /// child spawned.
    #[test]
    fn p4c2_c6_bad_foreign_model_is_dispatch_error_no_spawn() {
        let _lock = crate::test_env_lock();
        let _env = clear_foreign_env();
        let long = "m".repeat(65);
        for (tag, bad) in [("slash", "a/b"), ("long", long.as_str())] {
            let f = Fixture::new(&format!("p4c2-c6-{tag}"), "exit 0");
            let program = f.dir.join("fake-chela");
            let ceiling = foreign_ceiling(&program, true, false);
            let grant = ceiling.admit(&Request::default()).expect("admit");
            let mut worker = foreign_worker(&f);
            let err = worker
                .dispatch(&job(6, &spec("look", Some(bad))), grant)
                .expect_err("bad foreign model refused");
            assert!(err.to_string().contains("foreign:model"), "{tag}: {err:?}");
            assert!(!f.dir.join("argv0").exists(), "{tag}: no child spawned");
        }
    }

    /// C7: a success `result` event maps to Completed/done, the result summary, the cost
    /// tokens/USD and the session id.
    #[test]
    fn p4c2_c7_decoder_success_maps_result_fields() {
        let r = decode_claude("c7", &format!("{SUCCESS_FULL}\n"), Some(0)).expect("decoded");
        assert_eq!(r.schema, chela_context::worker_result::WORKER_RESULT_SCHEMA);
        assert_eq!(r.status, WorkerStatus::Completed, "{r:?}");
        assert_eq!(r.exit_reason, "done");
        assert_eq!(r.exit_code, 0);
        assert_eq!(r.summary, "hello there");
        assert_eq!(r.session_id.as_deref(), Some("sess_abc-1"));
        assert_eq!(
            (
                r.cost.input_tokens,
                r.cost.output_tokens,
                r.cost.cache_creation_tokens,
                r.cost.cache_read_tokens
            ),
            (10, 5, 3, 2)
        );
        assert_eq!(r.cost.usd, Some(0.25));
        assert_eq!(r.cost.unpriced_calls, 0);
        assert_eq!(r.cost.usage_missing_calls, 0);
        assert!(r.artifacts.is_empty() && r.decisions.is_empty() && r.pending.is_empty());
        assert!(r.git.is_none() && !r.truncated && !r.persisted);
    }

    /// C8 (R1 M1): an error result maps to `Error` with a closed `claude:<token>` exit reason
    /// from a fixed allowlist of known claude error subtypes; any other subtype (arbitrary
    /// worker text, empty, over-long) becomes `claude:unknown`. Worker text never reaches
    /// `exit_reason`.
    #[test]
    fn p4c2_c8_decoder_error_result_carries_token_not_text() {
        let line = r#"{"type":"result","subtype":"error_during_execution","is_error":true,"result":"SECRET worker text","errors":["SECRET"],"total_cost_usd":0.01}"#;
        let r = decode_claude("c8", &format!("{line}\n"), Some(0)).expect("decoded");
        assert_eq!(r.status, WorkerStatus::Error, "{r:?}");
        assert_eq!(r.exit_reason, "claude:error_during_execution");
        assert!(!r.exit_reason.contains("SECRET"), "{r:?}");
        assert_eq!(
            r.summary, "SECRET worker text",
            "summary is body, not token"
        );
        // R1 M1: the allowlist of known claude error subtypes; anything else is `unknown`.
        let long = "A".repeat(40);
        for (subtype, want) in [
            ("error_max_turns", "claude:error_max_turns"),
            ("error_during_execution", "claude:error_during_execution"),
            ("error_max_budget_usd", "claude:error_max_budget_usd"),
            (
                "error_max_structured_output_retries",
                "claude:error_max_structured_output_retries",
            ),
            ("SECRETSENTINELxyz", "claude:unknown"),
            ("Weird!! Subtype_2", "claude:unknown"),
            ("", "claude:unknown"),
            ("!!!", "claude:unknown"),
            (long.as_str(), "claude:unknown"),
        ] {
            let line = serde_json::json!({
                "type": "result",
                "subtype": subtype,
                "is_error": true,
                "result": "x",
            })
            .to_string();
            let r = decode_claude("c8b", &format!("{line}\n"), Some(1)).expect("decoded");
            assert_eq!(r.status, WorkerStatus::Error, "{subtype:?}: {r:?}");
            assert_eq!(r.exit_reason, want, "{subtype:?}");
            assert!(
                !r.exit_reason.contains("SECRETSENTINEL") && !r.exit_reason.contains("weird"),
                "worker subtype text in exit_reason: {subtype:?} -> {}",
                r.exit_reason
            );
        }
        // `is_error: true` with subtype `success` is still an error, and `success` is not a
        // known error subtype, so the token is `unknown`.
        let line = r#"{"type":"result","subtype":"success","is_error":true,"result":"x"}"#;
        let r = decode_claude("c8c", &format!("{line}\n"), Some(0)).expect("decoded");
        assert_eq!(r.status, WorkerStatus::Error, "{r:?}");
        assert_eq!(r.exit_reason, "claude:unknown");
    }

    /// R1 L1: `is_error` that is not a JSON bool fails closed to `Error` (only absent or
    /// `false` may be `Completed`), with a closed token; absent/`false` still complete.
    #[test]
    fn p4c2_r1_l1_non_bool_is_error_fails_closed() {
        for (tag, bad) in [
            ("string", serde_json::json!("true")),
            ("number", serde_json::json!(1)),
            ("null", serde_json::json!(null)),
            ("array", serde_json::json!([])),
            ("object", serde_json::json!({"x": 1})),
        ] {
            let line = serde_json::json!({
                "type": "result", "subtype": "success", "is_error": bad, "result": "x",
            })
            .to_string();
            let r = decode_claude("r1-l1", &format!("{line}\n"), Some(0)).expect("decoded");
            assert_eq!(r.status, WorkerStatus::Error, "{tag}: {r:?}");
            assert_eq!(r.exit_reason, "claude:unknown", "{tag}: {r:?}");
        }
        for (tag, line) in [
            (
                "absent",
                r#"{"type":"result","subtype":"success","result":"x"}"#,
            ),
            (
                "false",
                r#"{"type":"result","subtype":"success","is_error":false,"result":"x"}"#,
            ),
        ] {
            let r = decode_claude("r1-l1b", &format!("{line}\n"), Some(0)).expect("decoded");
            assert_eq!(r.status, WorkerStatus::Completed, "{tag}: {r:?}");
            assert_eq!(r.exit_reason, "done", "{tag}: {r:?}");
        }
    }

    /// R1 L2: a `result`-typed line that fails to parse makes the log undecodable — it never
    /// falls back to an earlier (possibly decoy) `result` event. Noise lines of other types
    /// that fail to parse are still skipped before any result event (#201: after one, any
    /// non-empty malformed line is undecodable too).
    #[test]
    fn p4c2_r1_l2_malformed_result_line_is_undecodable_no_fallback() {
        let decoy = r#"{"type":"result","subtype":"success","result":"decoy","total_cost_usd":0.0,"session_id":"decoy"}"#;
        for (tag, bad) in [
            (
                "truncated",
                r#"{"type":"result","subtype":"success","total_cost_usd":0.0"#,
            ),
            (
                "truncated-error",
                r#"{"type":"result","subtype":"error_max_turns","is_error":true"#,
            ),
            (
                "spaced",
                r#"{ "type" : "result", "subtype" : "success", "total_cost_usd" :"#,
            ),
            (
                "bad-number",
                r#"{"type":"result","subtype":"success","total_cost_usd":not-a-number}"#,
            ),
        ] {
            let stdout = format!("{decoy}\n{bad}\n");
            let err = decode_claude("r1-l2", &stdout, Some(0))
                .expect_err(&format!("{tag}: malformed result line must be undecodable"));
            assert!(err.contains("malformed result"), "{tag}: {err}");
        }
        // #201: a non-result malformed line after a valid result is undecodable too — the
        // line's type can be hidden behind escaping, truncation or single quotes, so the
        // decoder cannot trust the literal-text guard to tell noise from a late result.
        let stdout = format!("{decoy}\n{{\"type\":\"assistant\",\"truncated\":\n");
        let err = decode_claude("r1-l2b", &stdout, Some(0))
            .expect_err("malformed line after a result must be undecodable");
        assert!(err.contains("after a result event"), "{err}");
    }

    /// #201: the R1 L2 guard matched only the literal text `"type":"result"`; an escaped
    /// key, an escaped value, truncation before the `type` key, or single-quoted JSON all
    /// evaded it and fell back to the earlier decoy result. Once a `result` event has been
    /// parsed, any later non-empty line that fails to parse makes the whole stream
    /// undecodable.
    #[test]
    fn p4c2_issue201_evasions_after_result_are_undecodable() {
        let decoy = r#"{"type":"result","subtype":"success","result":"decoy","total_cost_usd":0.0,"session_id":"decoy"}"#;
        for (tag, late) in [
            (
                "escaped-key",
                r#"{"typ\u0065":"result","subtype":"error_max_turns","is_error":true,"result":"late""#,
            ),
            (
                "escaped-value",
                r#"{"type":"res\u0075lt","subtype":"error_max_turns","is_error":true,"result":"late""#,
            ),
            (
                "truncated-before-type",
                r#"{"subtype":"error_max_turns","is_error":true,"result":"late""#,
            ),
            (
                "single-quoted",
                "{'type':'result','subtype':'error_max_turns','is_error':true,'result':'late'}",
            ),
        ] {
            let stdout = format!("{decoy}\n{late}\n");
            let err = decode_claude("issue-201", &stdout, Some(0)).expect_err(&format!(
                "{tag}: malformed line after a result must be undecodable"
            ));
            assert!(err.contains("after a result event"), "{tag}: {err}");
        }
        // A blank or whitespace-only line carries no event and stays skipped after a result.
        let blank = decode_claude("issue-201-blank", &format!("{decoy}\n\n   \n"), Some(0))
            .expect("blank lines after a result stay skipped");
        assert_eq!(blank.summary, "decoy", "{blank:?}");
    }

    /// C9: a stdout log with no `result` event is undecodable — the decoder error names it
    /// and a worker run becomes `undecodable_result`.
    #[test]
    fn p4c2_c9_decoder_without_result_event_is_undecodable() {
        let _lock = crate::test_env_lock();
        let _env = clear_foreign_env();
        let err = decode_claude(
            "c9",
            "{\"type\":\"system\",\"subtype\":\"init\"}\n\nnot json\n",
            Some(0),
        )
        .expect_err("no result event");
        assert!(err.contains("no result event"), "{err}");
        let f = Fixture::new(
            "p4c2-c9-worker",
            "printf '%s\\n' '{\"type\":\"system\",\"subtype\":\"init\"}'\n",
        );
        let program = f.dir.join("fake-chela");
        let ceiling = foreign_ceiling(&program, true, false);
        let grant = ceiling.admit(&Request::default()).expect("admit");
        let mut worker = foreign_worker(&f);
        let handle = worker
            .dispatch(&job(9, &spec("look", None)), grant)
            .expect("dispatch");
        let r = wait_result(&mut worker, &handle);
        assert_eq!(r.status, WorkerStatus::Error, "{r:?}");
        assert_eq!(r.exit_reason, "undecodable_result", "{r:?}");
    }

    /// C10: when several `result` events appear, the last one wins (both for a later success
    /// and for a later error).
    #[test]
    fn p4c2_c10_last_result_event_wins() {
        let first = r#"{"type":"result","subtype":"success","result":"first","total_cost_usd":0.01,"session_id":"sess-first"}"#;
        let second = r#"{"type":"result","subtype":"success","result":"second","total_cost_usd":0.02,"session_id":"sess-second"}"#;
        let r = decode_claude("c10", &format!("{first}\n{second}\n"), Some(0)).expect("decoded");
        assert_eq!(r.status, WorkerStatus::Completed, "{r:?}");
        assert_eq!(r.summary, "second", "{r:?}");
        assert_eq!(r.cost.usd, Some(0.02), "{r:?}");
        assert_eq!(r.session_id.as_deref(), Some("sess-second"));
        let err_line = r#"{"type":"result","subtype":"error_max_turns","is_error":true,"result":"late failure"}"#;
        let r = decode_claude("c10b", &format!("{first}\n{err_line}\n"), Some(0)).expect("decoded");
        assert_eq!(r.status, WorkerStatus::Error, "{r:?}");
        assert_eq!(r.exit_reason, "claude:error_max_turns");
        assert_eq!(r.summary, "late failure");
    }

    /// C11: non-JSON, blank and non-`result` JSON lines are skipped; the `result` event still
    /// decodes.
    #[test]
    fn p4c2_c11_non_json_and_non_result_lines_are_skipped() {
        let stdout = [
            "starting claude...",
            "",
            "{ not json at all",
            "123",
            r#"{"type":"system","subtype":"init"}"#,
            r#"{"type":"assistant","message":{"content":[]}}"#,
            SUCCESS_FULL,
            r#"{"type":"message_stop"}"#,
        ]
        .join("\n");
        let r = decode_claude("c11", &stdout, Some(0)).expect("decoded despite noise");
        assert_eq!(r.status, WorkerStatus::Completed, "{r:?}");
        assert_eq!(r.summary, "hello there");
        assert_eq!(r.cost.usd, Some(0.25));
    }

    /// C12: a missing, null, negative or non-number `total_cost_usd` is unknown (`usd: None`,
    /// `unpriced_calls: 1`), never `Some(0.0)`; a reported 0 is a known 0.
    #[test]
    fn p4c2_c12_missing_or_invalid_cost_is_unknown_never_zero() {
        let make = |cost: Option<serde_json::Value>| {
            let mut v = serde_json::json!({
                "type": "result", "subtype": "success", "result": "x",
                "usage": {"input_tokens": 1, "output_tokens": 2, "cache_creation_input_tokens": 0, "cache_read_input_tokens": 0}
            });
            if let Some(c) = cost {
                v["total_cost_usd"] = c;
            }
            v.to_string()
        };
        for (tag, cost) in [
            ("missing", None),
            ("null", Some(serde_json::json!(null))),
            ("negative", Some(serde_json::json!(-1.0))),
            ("string", Some(serde_json::json!("0.5"))),
        ] {
            let r = decode_claude("c12", &format!("{}\n", make(cost)), Some(0)).expect("decoded");
            assert_eq!(r.cost.usd, None, "{tag}: {r:?}");
            assert_eq!(r.cost.unpriced_calls, 1, "{tag}: {r:?}");
            assert_ne!(r.cost.usd, Some(0.0), "{tag}: never a synthesized zero");
        }
        for (tag, cost, want) in [
            ("zero", serde_json::json!(0.0), 0.0),
            ("one", serde_json::json!(1.5), 1.5),
        ] {
            let r = decode_claude("c12b", &format!("{}\n", make(Some(cost))), Some(0))
                .expect("decoded");
            assert_eq!(r.cost.usd, Some(want), "{tag}: {r:?}");
            assert_eq!(r.cost.unpriced_calls, 0, "{tag}: {r:?}");
        }
    }

    /// C13: a missing `usage` block, or any of the four token keys missing / not a u32
    /// integer, sets `usage_missing_calls: 1` and leaves the unknown counts 0.
    #[test]
    fn p4c2_c13_missing_or_partial_usage_marks_usage_missing() {
        let no_usage = r#"{"type":"result","subtype":"success","result":"x","total_cost_usd":0.1}"#;
        let r = decode_claude("c13", &format!("{no_usage}\n"), Some(0)).expect("decoded");
        assert_eq!(r.cost.usage_missing_calls, 1, "{r:?}");
        assert_eq!(
            (
                r.cost.input_tokens,
                r.cost.output_tokens,
                r.cost.cache_creation_tokens,
                r.cost.cache_read_tokens
            ),
            (0, 0, 0, 0)
        );
        assert_eq!(r.cost.unpriced_calls, 0, "usd was reported");
        let partial =
            r#"{"type":"result","subtype":"success","usage":{"input_tokens":7,"output_tokens":3}}"#;
        let r = decode_claude("c13b", &format!("{partial}\n"), Some(0)).expect("decoded");
        assert_eq!(r.cost.usage_missing_calls, 1, "{r:?}");
        assert_eq!((r.cost.input_tokens, r.cost.output_tokens), (7, 3));
        assert_eq!(
            (r.cost.cache_creation_tokens, r.cost.cache_read_tokens),
            (0, 0)
        );
        assert_eq!((r.cost.usd, r.cost.unpriced_calls), (None, 1));
        // R1 L4 (plan B10 `u64 saturating to u32`): a count above u32::MAX saturates, not missing.
        for (tag, input) in [
            ("u32-max+1", serde_json::json!(4_294_967_296_u64)),
            ("u64-max", serde_json::json!(u64::MAX)),
        ] {
            let line = serde_json::json!({
                "type": "result", "subtype": "success", "result": "x",
                "usage": {
                    "input_tokens": input,
                    "output_tokens": 2,
                    "cache_creation_input_tokens": 0,
                    "cache_read_input_tokens": 0
                }
            })
            .to_string();
            let r = decode_claude("c13c", &format!("{line}\n"), Some(0)).expect("decoded");
            assert_eq!(
                r.cost.usage_missing_calls, 0,
                "{tag}: saturated, not missing: {r:?}"
            );
            assert_eq!(r.cost.input_tokens, u32::MAX, "{tag}: {r:?}");
            assert_eq!(r.cost.output_tokens, 2, "{tag}: {r:?}");
        }
        for (tag, input) in [
            ("negative", serde_json::json!(-1)),
            ("float", serde_json::json!(1.5)),
            ("string", serde_json::json!("7")),
        ] {
            let line = serde_json::json!({
                "type": "result", "subtype": "success", "result": "x",
                "usage": {
                    "input_tokens": input,
                    "output_tokens": 2,
                    "cache_creation_input_tokens": 0,
                    "cache_read_input_tokens": 0
                }
            })
            .to_string();
            let r = decode_claude("c13d", &format!("{line}\n"), Some(0)).expect("decoded");
            assert_eq!(r.cost.usage_missing_calls, 1, "{tag}: {r:?}");
            assert_eq!(r.cost.input_tokens, 0, "{tag}: {r:?}");
            assert_eq!(r.cost.output_tokens, 2, "{tag}: {r:?}");
        }
    }

    /// C14 (R1 L3): a non-zero child exit with a success result is never `Completed` and its
    /// `exit_reason` is the closed `exited_<code>` token (not `done`); the real exit code is
    /// kept.
    #[test]
    fn p4c2_c14_nonzero_exit_with_success_result_is_not_completed() {
        let _lock = crate::test_env_lock();
        let _env = clear_foreign_env();
        let script = format!("printf '%s\\n' '{SUCCESS_OK}'\nexit 3\n");
        let f = Fixture::new("p4c2-c14", &script);
        let program = f.dir.join("fake-chela");
        let ceiling = foreign_ceiling(&program, true, false);
        let grant = ceiling.admit(&Request::default()).expect("admit");
        let mut worker = foreign_worker(&f);
        let handle = worker
            .dispatch(&job(14, &spec("look", None)), grant)
            .expect("dispatch");
        let r = wait_result(&mut worker, &handle);
        assert_eq!(r.status, WorkerStatus::Error, "{r:?}");
        assert_eq!(r.exit_code, 3, "{r:?}");
        assert_eq!(r.exit_reason, "exited_3", "{r:?}");
        assert_eq!(r.cost.usd, Some(0.01), "{r:?}");
    }

    /// C15: a stdout log over the cap is refused as undecodable without a partial parse; one
    /// exactly at the cap still decodes.
    #[test]
    fn p4c2_c15_stdout_over_cap_is_undecodable_no_partial_parse() {
        let mut over = format!("{SUCCESS_FULL}\n");
        let pad = STDOUT_MAX + 1 - over.len();
        over.push_str(&"x".repeat(pad));
        let err = decode_claude("c15", &over, Some(0)).expect_err("over cap must refuse");
        assert!(err.contains("exceeds"), "{err}");
        // #201: an unparsable non-empty line after a `result` event is now undecodable, so
        // the cap padding is a noise line BEFORE the result event (the cap-boundary intent
        // is unchanged).
        let pad = STDOUT_MAX - SUCCESS_FULL.len() - 2;
        let exact = format!("{}\n{SUCCESS_FULL}\n", "x".repeat(pad));
        assert_eq!(exact.len(), STDOUT_MAX);
        let r = decode_claude("c15b", &exact, Some(0)).expect("exactly at the cap is allowed");
        assert_eq!(r.status, WorkerStatus::Completed, "{r:?}");
        assert_eq!(r.summary, "hello there");
    }

    /// C16: `ChelaPrint` stays non-foreign (`foreign()` = None, `Enforces::ALL`) and its
    /// worker keeps the kernel default X4 admission (never the foreign admissibility check).
    #[test]
    fn p4c2_c16_chelaprint_stays_non_foreign_and_uses_default_admit() {
        let _lock = crate::test_env_lock();
        let _env = clear_foreign_env();
        let f = Fixture::new("p4c2-c16", "exit 0");
        let chela = ChelaPrint::new(f.dir.join("fake-chela"));
        assert_eq!(chela.foreign(), None, "ChelaPrint is not foreign");
        assert_eq!(chela.enforces(), Enforces::ALL);
        let claude = ClaudeStream::new(f.dir.join("fake-chela"));
        assert_eq!(claude.foreign(), Some(ForeignKind::ClaudePrint));
        assert_eq!(claude.enforces(), Enforces::NONE);
        assert_eq!(claude.name(), "exec-claude");
        assert!(
            !claude.session_id_file(),
            "a foreign kind must not opt into session_id_file (no caller env)"
        );
        let worker = worker_for(&f, None);
        let grant = grant_for(&f);
        assert_eq!(Worker::admit(&worker, &grant), Ok(()));
        // The ChelaPrint worker keeps the plain X4 check even for a grant that would fail
        // the foreign admissibility rule (no `foreign:` segment in its reason, and Ok for
        // Enforces::ALL).
        let no_optin = foreign_ceiling(&f.dir.join("fake-chela"), false, false);
        let fg = no_optin.admit(&Request::default()).expect("admit");
        assert_eq!(Worker::admit(&worker, &fg), Ok(()));
    }

    // ---- P6-e2b: parent nudge delivery (N5–N13) ----

    /// A fixture child that stays alive until the test cancels and reaps it (R1 CI race:
    /// `exit 0` let the dispatch thread drop its scratch dir before the test wrote the
    /// session-id file there).
    const ALIVE_CHILD: &str = "echo $$ > \"$(dirname \"$0\")/pid\"\nexec sleep 30\n";

    fn nudge_ctx(job: &Job, n: u32, stalled_ms: u64) -> NudgeCtx {
        NudgeCtx {
            task_id: job.task_id,
            dispatch_id: job.dispatch_id.clone(),
            n,
            stalled_ms,
        }
    }

    fn session_id_path(worker: &ExecWorker<ChelaPrint>, handle: &ExecHandle) -> PathBuf {
        worker.slots[&handle.0].session_id_file.clone()
    }

    fn slot_cwd(worker: &ExecWorker<ChelaPrint>, handle: &ExecHandle) -> String {
        let cwd = worker.slots[&handle.0]
            .cwd
            .as_ref()
            .expect("resolved at dispatch");
        cwd.as_str().to_owned()
    }

    /// The single `mail_messages` row in `db`.
    fn only_mail_row(db: &Path) -> mailbox::MailRow {
        let db = rusqlite::Connection::open(db).expect("open db");
        let mut stmt = db
            .prepare("SELECT id FROM mail_messages ORDER BY id")
            .expect("prepare");
        let ids: Vec<i64> = stmt
            .query_map([], |r| r.get(0))
            .expect("query")
            .map(Result::unwrap)
            .collect();
        assert_eq!(ids.len(), 1, "exactly one mail row: {ids:?}");
        mailbox::get(&db, ids[0])
            .expect("get mail")
            .expect("row exists")
    }

    fn mail_row_count(db: &Path) -> i64 {
        let db = rusqlite::Connection::open(db).expect("open db");
        db.query_row("SELECT COUNT(*) FROM mail_messages", [], |r| r.get(0))
            .expect("count")
    }

    /// Cancel a test's still-running child and prove it was stopped and reaped.
    fn stop_and_reap<K: ExecKind>(worker: &mut ExecWorker<K>, handle: &ExecHandle, f: &Fixture) {
        // Wait for the child to record its pid before cancelling: cancelling first would
        // race the shell's `echo $$ > .../pid`, leaving assert_reaped nothing to check.
        wait_for_file(&f.dir.join("pid"));
        assert_eq!(worker.cancel(handle), Ok(()));
        let r = wait_result_n(worker, handle, 20);
        assert_eq!(r.status, WorkerStatus::Stopped, "{r:?}");
        assert_reaped(f);
    }

    /// N5 (B5): the child has not written its session-id file yet -> `no-session-yet`.
    #[test]
    fn p6e2b_n5_missing_session_id_file_is_no_session_yet() {
        let _lock = crate::test_env_lock();
        let home = tempfile::tempdir().unwrap();
        let _env = crate::TestEnvVar::set("CHELA_HOME", home.path());
        let f = Fixture::new("p6e2b-n5", ALIVE_CHILD);
        let mut worker = worker_for(&f, None);
        let job = job(5, &spec("look", None));
        let handle = worker.dispatch(&job, grant_for(&f)).expect("dispatch");
        let _parent = SessionStore::open_or_create(
            &home.path().join("sessions.db"),
            "m",
            &slot_cwd(&worker, &handle),
        )
        .expect("store");
        let path = session_id_path(&worker, &handle);
        assert!(!path.exists(), "the child has written nothing");
        assert_eq!(
            worker.nudge(&handle, &nudge_ctx(&job, 1, 1000)),
            NudgeOutcome::Failed("no-session-yet".to_owned())
        );
        stop_and_reap(&mut worker, &handle, &f);
    }

    /// N6 (B6): empty, over 128 bytes, or bytes outside `[A-Za-z0-9_-]` -> `bad-session-id`.
    #[test]
    fn p6e2b_n6_bad_session_id_content_is_bad_session_id() {
        let _lock = crate::test_env_lock();
        let home = tempfile::tempdir().unwrap();
        let _env = crate::TestEnvVar::set("CHELA_HOME", home.path());
        let f = Fixture::new("p6e2b-n6", ALIVE_CHILD);
        let mut worker = worker_for(&f, None);
        let job = job(6, &spec("look", None));
        let handle = worker.dispatch(&job, grant_for(&f)).expect("dispatch");
        let _parent = SessionStore::open_or_create(
            &home.path().join("sessions.db"),
            "m",
            &slot_cwd(&worker, &handle),
        )
        .expect("store");
        let path = session_id_path(&worker, &handle);
        let cases: [Vec<u8>; 6] = [
            Vec::new(),
            b"abc$def".to_vec(),
            b"abc def".to_vec(),
            b"line\n".to_vec(),
            b"abc\xff".to_vec(),
            vec![b'a'; SESSION_ID_MAX + 1],
        ];
        for bytes in cases {
            std::fs::write(&path, &bytes).expect("write session id");
            assert_eq!(
                worker.nudge(&handle, &nudge_ctx(&job, 1, 1000)),
                NudgeOutcome::Failed("bad-session-id".to_owned()),
                "bytes {bytes:?}"
            );
        }
        stop_and_reap(&mut worker, &handle, &f);
    }

    /// N7 (B7): a symlink (live or dangling) or a non-regular file at the session-id path is
    /// refused as `bad-session-id`, never followed.
    #[test]
    fn p6e2b_n7_symlink_or_non_regular_session_id_file_is_bad_session_id() {
        let _lock = crate::test_env_lock();
        let home = tempfile::tempdir().unwrap();
        let _env = crate::TestEnvVar::set("CHELA_HOME", home.path());
        let f = Fixture::new("p6e2b-n7", ALIVE_CHILD);
        let mut worker = worker_for(&f, None);
        let job = job(7, &spec("look", None));
        let handle = worker.dispatch(&job, grant_for(&f)).expect("dispatch");
        let parent = SessionStore::open_or_create(
            &home.path().join("sessions.db"),
            "m",
            &slot_cwd(&worker, &handle),
        )
        .expect("store");
        let path = session_id_path(&worker, &handle);
        let target = f.dir.join("target-id");
        std::fs::write(&target, parent.session_id()).expect("target");
        std::os::unix::fs::symlink(&target, &path).expect("symlink");
        assert_eq!(
            worker.nudge(&handle, &nudge_ctx(&job, 1, 1000)),
            NudgeOutcome::Failed("bad-session-id".to_owned()),
            "live symlink"
        );
        std::fs::remove_file(&target).expect("unlink target");
        assert_eq!(
            worker.nudge(&handle, &nudge_ctx(&job, 1, 1000)),
            NudgeOutcome::Failed("bad-session-id".to_owned()),
            "dangling symlink"
        );
        std::fs::remove_file(&path).expect("unlink");
        std::fs::create_dir(&path).expect("dir at path");
        assert_eq!(
            worker.nudge(&handle, &nudge_ctx(&job, 1, 1000)),
            NudgeOutcome::Failed("bad-session-id".to_owned()),
            "directory at path"
        );
        stop_and_reap(&mut worker, &handle, &f);
    }

    /// N8 (B8): a missing sessions DB, or a non-file at its path, -> `no-store`.
    #[test]
    fn p6e2b_n8_missing_or_non_file_store_is_no_store() {
        let _lock = crate::test_env_lock();
        let home = tempfile::tempdir().unwrap();
        let _env = crate::TestEnvVar::set("CHELA_HOME", home.path());
        let f = Fixture::new("p6e2b-n8", ALIVE_CHILD);
        let mut worker = worker_for(&f, None);
        let job = job(8, &spec("look", None));
        let handle = worker.dispatch(&job, grant_for(&f)).expect("dispatch");
        let path = session_id_path(&worker, &handle);
        std::fs::write(&path, "abc123").expect("session id");
        assert_eq!(
            worker.nudge(&handle, &nudge_ctx(&job, 1, 1000)),
            NudgeOutcome::Failed("no-store".to_owned()),
            "no sessions DB"
        );
        std::fs::create_dir(home.path().join("sessions.db")).expect("dir as store");
        assert_eq!(
            worker.nudge(&handle, &nudge_ctx(&job, 1, 1000)),
            NudgeOutcome::Failed("no-store".to_owned()),
            "sessions.db is a directory"
        );
        stop_and_reap(&mut worker, &handle, &f);
    }

    /// N9 (B9): an id not in the store, or one stored in another cwd, -> `unknown-session`.
    #[test]
    fn p6e2b_n9_unknown_or_other_cwd_session_is_unknown_session() {
        let _lock = crate::test_env_lock();
        let home = tempfile::tempdir().unwrap();
        let _env = crate::TestEnvVar::set("CHELA_HOME", home.path());
        let f = Fixture::new("p6e2b-n9", ALIVE_CHILD);
        let mut worker = worker_for(&f, None);
        let job = job(9, &spec("look", None));
        let handle = worker.dispatch(&job, grant_for(&f)).expect("dispatch");
        let other = SessionStore::open_or_create(
            &home.path().join("sessions.db"),
            "m",
            "/nonexistent-p6e2b-other-cwd",
        )
        .expect("store");
        let path = session_id_path(&worker, &handle);
        std::fs::write(&path, other.session_id()).expect("other session id");
        assert_eq!(
            worker.nudge(&handle, &nudge_ctx(&job, 1, 1000)),
            NudgeOutcome::Failed("unknown-session".to_owned()),
            "session in another cwd"
        );
        std::fs::write(&path, "nosuchsession").expect("unknown session id");
        assert_eq!(
            worker.nudge(&handle, &nudge_ctx(&job, 1, 1000)),
            NudgeOutcome::Failed("unknown-session".to_owned()),
            "id not in the store"
        );
        stop_and_reap(&mut worker, &handle, &f);
    }

    /// N10 (B10): any other mail failure is the closed `mail-error` token.
    #[test]
    fn p6e2b_n10_other_mail_error_is_mail_error() {
        let _lock = crate::test_env_lock();
        let home = tempfile::tempdir().unwrap();
        let _env = crate::TestEnvVar::set("CHELA_HOME", home.path());
        let f = Fixture::new("p6e2b-n10", ALIVE_CHILD);
        let mut worker = worker_for(&f, None);
        let job = job(10, &spec("look", None));
        let handle = worker.dispatch(&job, grant_for(&f)).expect("dispatch");
        let path = session_id_path(&worker, &handle);
        std::fs::write(&path, "abc123").expect("session id");
        std::fs::write(
            home.path().join("sessions.db"),
            "this is not a sqlite database file at all, only garbage bytes padded past one hundred bytes so sqlite refuses it instead of treating it as empty",
        )
        .expect("garbage db");
        assert_eq!(
            worker.nudge(&handle, &nudge_ctx(&job, 1, 1000)),
            NudgeOutcome::Failed("mail-error".to_owned())
        );
        stop_and_reap(&mut worker, &handle, &f);
    }

    /// chela#162 151.3: a cwd that could not be resolved at dispatch is `cwd-unresolved`, never
    /// an empty string that only the mailbox's input check happens to refuse; nothing is mailed.
    #[test]
    fn p6e2b_unresolved_dispatch_cwd_is_cwd_unresolved() {
        let _lock = crate::test_env_lock();
        let home = tempfile::tempdir().unwrap();
        let _env = crate::TestEnvVar::set("CHELA_HOME", home.path());
        let f = Fixture::new("p6e2b-cwd", ALIVE_CHILD);
        let mut worker = worker_for(&f, None);
        let job = job(12, &spec("look", None));
        let handle = worker.dispatch(&job, grant_for(&f)).expect("dispatch");
        let cwd = slot_cwd(&worker, &handle);
        let parent = SessionStore::open_or_create(&home.path().join("sessions.db"), "m", &cwd)
            .expect("store");
        std::fs::write(session_id_path(&worker, &handle), parent.session_id()).expect("id");
        worker.slots.get_mut(&handle.0).expect("slot").cwd = None;
        assert_eq!(
            worker.nudge(&handle, &nudge_ctx(&job, 1, 1000)),
            NudgeOutcome::Failed("cwd-unresolved".to_owned())
        );
        let db = rusqlite::Connection::open(home.path().join("sessions.db")).expect("db");
        let q = "SELECT COUNT(*) FROM mail_messages";
        let n: i64 = db.query_row(q, [], |r| r.get(0)).unwrap_or(0);
        assert_eq!(n, 0);
        stop_and_reap(&mut worker, &handle, &f);
    }

    /// N11 (B11): a delivered nudge writes one mail row addressed to the child's session with
    /// the fixed body, dedupe key `nudge:<dispatch_id>:<n>` and no path or secret.
    #[test]
    fn p6e2b_n11_nudge_mails_the_childs_session_once_with_fixed_text() {
        let _lock = crate::test_env_lock();
        let home = tempfile::tempdir().unwrap();
        let _env = crate::TestEnvVar::set("CHELA_HOME", home.path());
        let f = Fixture::new("p6e2b-n11", ALIVE_CHILD);
        let mut worker = worker_for(&f, None);
        let job = job(11, &spec("look", None));
        let handle = worker.dispatch(&job, grant_for(&f)).expect("dispatch");
        let cwd = slot_cwd(&worker, &handle);
        let parent = SessionStore::open_or_create(&home.path().join("sessions.db"), "m", &cwd)
            .expect("store");
        let path = session_id_path(&worker, &handle);
        std::fs::write(&path, parent.session_id()).expect("session id");
        let ctx = nudge_ctx(&job, 1, 2500);
        assert_eq!(worker.nudge(&handle, &ctx), NudgeOutcome::Delivered);
        let db_path = home.path().join("sessions.db");
        let row = only_mail_row(&db_path);
        assert_eq!(
            row.body,
            "[supervisor nudge 1] no progress seen recently. Continue the task, or finish and report your result."
        );
        assert!(!row.body.contains("SECRET"), "{}", row.body);
        assert!(
            !row.body.contains(f.dir.to_string_lossy().as_ref()),
            "no path in the body: {}",
            row.body
        );
        assert_eq!(row.addressed_session_id, parent.session_id());
        assert_eq!(row.sender, "supervisor");
        assert_eq!(row.cwd, cwd);
        assert!(!row.cross_cwd);
        assert_eq!(
            row.dedupe_key.as_deref(),
            Some(format!("nudge:{}:1", job.dispatch_id).as_str())
        );
        assert_eq!(row.state, mailbox::MailState::Pending);
        stop_and_reap(&mut worker, &handle, &f);
    }

    /// #254 M-5: the nudge mail is stamped with its dispatch id and `n` in the `mail_dispatch`
    /// side table; a repeated nudge adds no second stamp.
    #[test]
    fn nudge_mail_carries_dispatch_ref() {
        let _lock = crate::test_env_lock();
        let home = tempfile::tempdir().unwrap();
        let _env = crate::TestEnvVar::set("CHELA_HOME", home.path());
        let f = Fixture::new("p6e2b-254", ALIVE_CHILD);
        let mut worker = worker_for(&f, None);
        let job = job(254, &spec("look", None));
        let handle = worker.dispatch(&job, grant_for(&f)).expect("dispatch");
        let cwd = slot_cwd(&worker, &handle);
        let parent = SessionStore::open_or_create(&home.path().join("sessions.db"), "m", &cwd)
            .expect("store");
        std::fs::write(session_id_path(&worker, &handle), parent.session_id()).expect("id");
        let ctx = nudge_ctx(&job, 3, 1500);
        assert_eq!(worker.nudge(&handle, &ctx), NudgeOutcome::Delivered);
        assert_eq!(worker.nudge(&handle, &ctx), NudgeOutcome::Delivered);
        let db_path = home.path().join("sessions.db");
        let row = only_mail_row(&db_path);
        let db = rusqlite::Connection::open(&db_path).unwrap();
        let q = "SELECT mail_id, dispatch_id, seq FROM mail_dispatch";
        let stamps: Vec<(i64, String, i64)> = db
            .prepare(q)
            .unwrap()
            .query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))
            .unwrap()
            .map(Result::unwrap)
            .collect();
        assert_eq!(stamps, [(row.id, job.dispatch_id.to_string(), 3)]);
        stop_and_reap(&mut worker, &handle, &f);
    }

    /// N12 (B12): the same `(dispatch_id, n)` sent twice is `Delivered` both times and still
    /// one row (dedupe reuse).
    #[test]
    fn p6e2b_n12_repeated_nudge_same_dispatch_is_delivered_and_one_row() {
        let _lock = crate::test_env_lock();
        let home = tempfile::tempdir().unwrap();
        let _env = crate::TestEnvVar::set("CHELA_HOME", home.path());
        let f = Fixture::new("p6e2b-n12", ALIVE_CHILD);
        let mut worker = worker_for(&f, None);
        let job = job(12, &spec("look", None));
        let handle = worker.dispatch(&job, grant_for(&f)).expect("dispatch");
        let cwd = slot_cwd(&worker, &handle);
        let parent = SessionStore::open_or_create(&home.path().join("sessions.db"), "m", &cwd)
            .expect("store");
        let path = session_id_path(&worker, &handle);
        std::fs::write(&path, parent.session_id()).expect("session id");
        let ctx = nudge_ctx(&job, 1, 1500);
        assert_eq!(worker.nudge(&handle, &ctx), NudgeOutcome::Delivered);
        assert_eq!(worker.nudge(&handle, &ctx), NudgeOutcome::Delivered);
        let db_path = home.path().join("sessions.db");
        assert_eq!(mail_row_count(&db_path), 1, "dedupe keeps one row");
        let row = only_mail_row(&db_path);
        assert_eq!(
            row.dedupe_key.as_deref(),
            Some(format!("nudge:{}:1", job.dispatch_id).as_str())
        );
        stop_and_reap(&mut worker, &handle, &f);
    }

    /// N12b (R1 I1): the same `(dispatch_id, n)` nudged with a different measured stall is
    /// still `Delivered` twice and one row, because the body depends on `n` only (a body
    /// carrying the stall would be a `DedupeConflict`).
    #[test]
    fn p6e2b_n12b_same_dispatch_n_with_different_stalled_ms_is_delivered_and_one_row() {
        let _lock = crate::test_env_lock();
        let home = tempfile::tempdir().unwrap();
        let _env = crate::TestEnvVar::set("CHELA_HOME", home.path());
        let f = Fixture::new("p6e2b-n12b", ALIVE_CHILD);
        let mut worker = worker_for(&f, None);
        let job = job(12, &spec("look", None));
        let handle = worker.dispatch(&job, grant_for(&f)).expect("dispatch");
        let cwd = slot_cwd(&worker, &handle);
        let parent = SessionStore::open_or_create(&home.path().join("sessions.db"), "m", &cwd)
            .expect("store");
        let path = session_id_path(&worker, &handle);
        std::fs::write(&path, parent.session_id()).expect("session id");
        let first = nudge_ctx(&job, 1, 1000);
        let later = nudge_ctx(&job, 1, 1500);
        assert_eq!(worker.nudge(&handle, &first), NudgeOutcome::Delivered);
        assert_eq!(worker.nudge(&handle, &later), NudgeOutcome::Delivered);
        let db_path = home.path().join("sessions.db");
        assert_eq!(
            mail_row_count(&db_path),
            1,
            "a stalled_ms change must not create a second row"
        );
        let row = only_mail_row(&db_path);
        assert_eq!(
            row.body,
            "[supervisor nudge 1] no progress seen recently. Continue the task, or finish and report your result."
        );
        assert_eq!(
            row.dedupe_key.as_deref(),
            Some(format!("nudge:{}:1", job.dispatch_id).as_str())
        );
        stop_and_reap(&mut worker, &handle, &f);
    }

    /// A kind that keeps the default `session_id_file() == false` (no opt-in).
    struct NoOptIn {
        bin: PathBuf,
    }

    impl ExecKind for NoOptIn {
        fn name(&self) -> &'static str {
            "exec-nooptin"
        }

        fn program(&self) -> &Path {
            &self.bin
        }

        fn enforces(&self) -> Enforces {
            Enforces::ALL
        }

        fn invocation(&self, _spec: &ExecSpec, _paths: &ExecPaths, _job: &Job) -> Invocation {
            Invocation::default()
        }

        fn decode(&self, _exit: Option<i32>, _paths: &ExecPaths) -> Result<WorkerResult, String> {
            Err("no result".to_owned())
        }
    }

    /// N13 (B13): a kind without opt-in stays `Unsupported` and an unknown handle is
    /// `Failed("unknown-handle")`; `ChelaPrint` opts in and passes `CHELA_SESSION_ID_FILE`.
    #[test]
    fn p6e2b_n13_kind_without_opt_in_is_unsupported_and_unknown_handle_fails() {
        let _lock = crate::test_env_lock();
        let home = tempfile::tempdir().unwrap();
        let _env = crate::TestEnvVar::set("CHELA_HOME", home.path());
        let f = Fixture::new("p6e2b-n13", ALIVE_CHILD);
        let job_13 = job(13, &spec("look", None));
        let paths = ExecPaths {
            prompt_file: f.dir.join("prompt.md"),
            result_file: f.dir.join("result.json"),
            stdout_file: f.dir.join("stdout.log"),
            stderr_file: f.dir.join("stderr.log"),
            session_id_file: f.dir.join("session-id"),
        };
        let spec_13 = ExecSpec {
            caps: None,
            prompt: "look".to_owned(),
            model: None,
        };
        let chela = ChelaPrint::new(f.dir.join("fake-chela"));
        assert!(chela.session_id_file(), "ChelaPrint opts in");
        let inv = chela.invocation(&spec_13, &paths, &job_13);
        assert!(
            inv.env.iter().any(|(k, v)| {
                k == "CHELA_SESSION_ID_FILE"
                    && v.to_str() == Some(paths.session_id_file.to_string_lossy().as_ref())
            }),
            "opt-in passes the scratch file: {:?}",
            inv.env
        );
        let mut worker = ExecWorker::new(NoOptIn {
            bin: f.dir.join("fake-chela"),
        });
        let handle = worker.dispatch(&job_13, grant_for(&f)).expect("dispatch");
        assert_eq!(
            worker.nudge(&handle, &nudge_ctx(&job_13, 1, 1000)),
            NudgeOutcome::Unsupported
        );
        assert_eq!(
            worker.nudge(&ExecHandle(999), &nudge_ctx(&job_13, 1, 1000)),
            NudgeOutcome::Failed("unknown-handle".to_owned())
        );
        assert_eq!(
            worker.heartbeat(&handle),
            Liveness::Alive { progressed: true }
        );
        stop_and_reap(&mut worker, &handle, &f);
    }

    /// `wait_result` for any kind.
    fn wait_result_n<K: ExecKind>(
        worker: &mut ExecWorker<K>,
        handle: &ExecHandle,
        secs: u64,
    ) -> WorkerResult {
        let deadline = Instant::now() + Duration::from_secs(secs);
        loop {
            match worker.collect(handle) {
                Collected::Result(result) => return result,
                Collected::NotReady => {}
                other => panic!("unexpected collection: {other:?}"),
            }
            assert!(Instant::now() < deadline, "worker did not finish");
            std::thread::sleep(Duration::from_millis(10));
        }
    }
}
