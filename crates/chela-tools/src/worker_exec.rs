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
//! working child from a stalled one.

use std::collections::HashMap;
use std::ffi::OsString;
use std::process::Stdio;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use chela_context::worker_result::WorkerResult;
use chela_context::WorkerStatus;
use chela_kernel::capability::{Enforces, Granted, PreparedSpawn, SpawnRequest};
use chela_kernel::interrupt::CancellationToken;
use chela_kernel::worker::{Collected, Job, Liveness, Worker, WorkerError};
use chela_providers::process_group::TrackedGroup;

use crate::budget::ProactiveBudget;
use crate::exec_kind::{ExecKind, ExecPaths, ExecSpec};
use crate::subagent::{self, Scratch, STALL};
use crate::worker_inproc::{normalize_result, synthetic_result};

/// The largest spec prompt accepted, in bytes.
const PROMPT_MAX: usize = 256 * 1024;

/// One dispatched job's state: the job, its per-call cancel token, its thread, and the
/// output-bytes counter the thread updates for `heartbeat`.
struct Slot {
    job: Job,
    cancel: CancellationToken,
    thread: Option<JoinHandle<WorkerResult>>,
    taken: bool,
    progress: Arc<AtomicU64>,
    /// The output byte count at the previous heartbeat (`None` before the first one).
    last_seen: Option<u64>,
}

/// A handle to one dispatched job: the worker's own opaque id for it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ExecHandle(u64);

/// Runs external CLI children of one [`ExecKind`], one named std thread per dispatch.
pub struct ExecWorker<K: ExecKind> {
    kind: Arc<K>,
    stall: Duration,
    budget: Option<Arc<ProactiveBudget>>,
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

    /// Charge a cost nobody saw (a panic escaped the thread): the same rule as
    /// `InProcessWorker::cost_lost`.
    fn cost_lost(&self) {
        if let Some(budget) = &self.budget {
            budget.add_cost_from(None, None, "a subagent panicked");
        }
    }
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
    Ok(())
}

/// The total observed bytes of the three child-written files (missing files count 0).
fn output_bytes(paths: &ExecPaths) -> u64 {
    [&paths.stdout_file, &paths.stderr_file, &paths.result_file]
        .into_iter()
        .filter_map(|path| std::fs::metadata(path).ok())
        .map(|meta| meta.len())
        .sum()
}

/// The outcome for a child that exited by itself: the decoded result, or an `undecodable_result`
/// error carrying the capped decode message.
fn exited_result<K: ExecKind>(
    kind: &K,
    job: &Job,
    exit: Option<i32>,
    paths: &ExecPaths,
) -> WorkerResult {
    match kind.decode(exit, paths) {
        Ok(result) => result,
        Err(message) => synthetic_result(job, WorkerStatus::Error, "undecodable_result", message),
    }
}

/// One dispatch's thread body: spawn through the rendered [`PreparedSpawn`], report the spawn
/// outcome to `dispatched`, then run the wait loop and return the job's one result.
#[allow(clippy::too_many_arguments)]
fn run_dispatch<K: ExecKind>(
    kind: Arc<K>,
    job: Job,
    paths: ExecPaths,
    scratch: Scratch,
    prepared: PreparedSpawn,
    request: SpawnRequest,
    cancel: CancellationToken,
    progress: Arc<AtomicU64>,
    stall: Duration,
    dispatched: std::sync::mpsc::Sender<Result<(), String>>,
) -> WorkerResult {
    let _scratch = scratch;
    let spawned = prepared.spawn_with(request, |spawner| {
        subagent::spawn_with_retry(spawner, || cancel.is_cancelled())
    });
    let mut child = match spawned {
        Ok(child) => {
            let _ = dispatched.send(Ok(()));
            child
        }
        Err(error) => {
            let _ = dispatched.send(Err(error.to_string()));
            // Discarded: `dispatch` returns the spawn error and never stores this result.
            return synthetic_result(&job, WorkerStatus::Error, "spawn_failed", String::new());
        }
    };
    drop(dispatched);
    let pid = child.id();
    let pgid = pid as i32;
    let mut guard = subagent::PanicKillGuard::new(pid);
    let _group = match TrackedGroup::new(pid) {
        Ok(group) => group,
        Err(refused) => {
            let note = subagent::terminate(&mut child, pgid);
            if matches!(child.try_wait(), Ok(Some(_))) {
                guard.mark_reaped();
            }
            let summary = match note {
                Some(note) => format!("{refused} ({note})"),
                None => refused.to_string(),
            };
            guard.disarm();
            return synthetic_result(&job, WorkerStatus::Stopped, "shutdown", summary);
        }
    };
    let mut last_progress = Instant::now();
    let mut last_bytes = 0u64;
    let result = loop {
        match child.try_wait() {
            Ok(Some(status)) => {
                guard.mark_reaped();
                progress.store(output_bytes(&paths), Ordering::Relaxed);
                break exited_result(&*kind, &job, status.code(), &paths);
            }
            Ok(None) => {}
            Err(error) => {
                let note = subagent::terminate(&mut child, pgid);
                if matches!(child.try_wait(), Ok(Some(_))) {
                    guard.mark_reaped();
                }
                let mut summary = format!("waiting for the child failed: {error}");
                if let Some(note) = note {
                    summary.push_str(&format!(" ({note})"));
                }
                break synthetic_result(&job, WorkerStatus::Error, "wait_failed", summary);
            }
        }
        if cancel.is_cancelled() {
            let note = subagent::terminate(&mut child, pgid);
            if matches!(child.try_wait(), Ok(Some(_))) {
                guard.mark_reaped();
            }
            let summary = match note {
                Some(note) => format!("interrupted ({note})"),
                None => "interrupted".to_owned(),
            };
            break synthetic_result(&job, WorkerStatus::Stopped, "interrupted", summary);
        }
        let bytes = output_bytes(&paths);
        if bytes != last_bytes {
            last_bytes = bytes;
            last_progress = Instant::now();
        }
        progress.store(bytes, Ordering::Relaxed);
        if last_progress.elapsed() >= stall {
            let note = subagent::terminate(&mut child, pgid);
            if matches!(child.try_wait(), Ok(Some(_))) {
                guard.mark_reaped();
            }
            let mut summary = format!("stalled: no progress for {}s", stall.as_secs());
            if let Some(note) = note {
                summary.push_str(&format!(" ({note})"));
            }
            break synthetic_result(&job, WorkerStatus::Error, "timeout", summary);
        }
        std::thread::sleep(subagent::POLL);
    };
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

    fn dispatch(&mut self, job: &Job, grant: Granted) -> Result<ExecHandle, WorkerError> {
        let spec: ExecSpec =
            serde_json::from_str(&job.spec_json).map_err(|e| WorkerError::Spec(e.to_string()))?;
        validate_spec(&spec)?;
        let scratch =
            Scratch::new().map_err(|e| WorkerError::Spawn(format!("scratch dir: {e}")))?;
        let paths = ExecPaths {
            prompt_file: scratch.0.join("prompt.md"),
            result_file: scratch.0.join("result.json"),
            stdout_file: scratch.0.join("stdout.log"),
            stderr_file: scratch.0.join("stderr.log"),
        };
        std::fs::write(&paths.prompt_file, &spec.prompt)
            .map_err(|e| WorkerError::Spawn(format!("cannot write prompt file: {e}")))?;
        let stdout = std::fs::File::create(&paths.stdout_file)
            .map_err(|e| WorkerError::Spawn(format!("cannot create stdout log: {e}")))?;
        let stderr = std::fs::File::create(&paths.stderr_file)
            .map_err(|e| WorkerError::Spawn(format!("cannot create stderr log: {e}")))?;
        let invocation = self.kind.invocation(&spec, &paths, job);
        let args: Vec<OsString> = invocation
            .flags
            .into_iter()
            .flat_map(|(flag, value)| [OsString::from(flag), value])
            .collect();
        let request = SpawnRequest {
            program: self.kind.program().to_path_buf(),
            args,
            env: invocation.env,
            // No granted cwd is exposed by `Granted`; the live InProcess launch leaves
            // `SpawnRequest::cwd` unset too, so the child inherits the supervisor's cwd.
            cwd: None,
            stdin: Some(Stdio::null()),
            stdout: Some(Stdio::from(stdout)),
            stderr: Some(Stdio::from(stderr)),
            #[cfg(unix)]
            process_group: Some(0),
            die_with_parent: true,
        };
        let prepared = grant.render();
        let cancel = CancellationToken::new();
        let per_call = cancel.clone();
        let progress = Arc::new(AtomicU64::new(0));
        let thread_progress = Arc::clone(&progress);
        let kind = Arc::clone(&self.kind);
        let thread_job = job.clone();
        let stall = self.stall;
        let (dispatched, spawned) = std::sync::mpsc::channel::<Result<(), String>>();
        let thread = std::thread::Builder::new()
            .name(format!("chela-exec-{}", job.task_id))
            .spawn(move || {
                run_dispatch(
                    kind,
                    thread_job,
                    paths,
                    scratch,
                    prepared,
                    request,
                    per_call,
                    thread_progress,
                    stall,
                    dispatched,
                )
            })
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
    use crate::exec_kind::ChelaPrint;
    use crate::subagent::tests::{assert_reaped, fixture_ceiling, wait_for_file, Fixture};
    use chela_kernel::capability::{check_enforceable, Request};
    use chela_kernel::worker::DispatchId;
    use std::collections::HashMap;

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
        }
    }

    fn grant_for(f: &Fixture) -> Granted {
        fixture_ceiling(&f.dir, |_| {})
            .admit(&Request::default())
            .expect("grant")
    }

    fn wait_result(worker: &mut ExecWorker<ChelaPrint>, handle: &ExecHandle) -> WorkerResult {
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
        std::fs::write(
            &unapproved,
            "#!/bin/sh\ntouch \"$(dirname \"$0\")/marker\"\nexit 0\n",
        )
        .expect("script");
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&unapproved, std::fs::Permissions::from_mode(0o755))
                .expect("chmod");
        }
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
        assert_eq!(result.exit_reason, "undecodable_result", "{result:?}");
        assert!(
            result.summary.contains("exceeds 262144 bytes"),
            "{result:?}"
        );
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
}
