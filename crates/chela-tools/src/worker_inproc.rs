//! In-process [`Worker`] implementor (chela#43 P3-d2, orchestrator mode).
//!
//! One [`InProcessWorker`] runs one granted child per dispatch on a named std thread through
//! [`SubagentContext::run_granted`] and maps its typed [`InprocOutcome`] to one
//! [`Collected::Result`] whose `exit_reason` is a stable token (`^[a-z0-9_.:-]{1,64}$`) —
//! non-token child-controlled free text never reaches `exit_reason` and rides in `summary`
//! instead. A child can still supply a token-shaped reason verbatim (Decision 5).
//! The worker forwards the [`Granted`] it is handed and never admits (one grant, one carve).
//! [`Drop`] cancels every slot and joins every thread so no child outlives the worker.

use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::thread::JoinHandle;

use chela_context::worker_result::{CostSummary, WorkerResult, WORKER_RESULT_SCHEMA};
use chela_context::WorkerStatus;
use chela_kernel::capability::{Enforces, Granted};
use chela_kernel::interrupt::CancellationToken;
use chela_kernel::worker::{Collected, Job, Liveness, Worker, WorkerError};
use serde::Deserialize;

use crate::subagent::{AgentInput, InprocOutcome, SubagentContext};

/// `spec_json` of one dispatch: `{"caps": {...}?, "agent": {...}}`.
///
/// `caps` is accepted and ignored by the worker: the supervisor already admitted it and the
/// worker trusts only the [`Granted`] it is handed. `deny_unknown_fields` keeps a spec shape
/// the ledger is not allowed to carry (for example a `kind` field) out of the worker.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct WorkerSpec {
    /// Accepted and ignored: the supervisor admitted it and the worker trusts only the grant.
    #[serde(default)]
    #[allow(dead_code)]
    caps: Option<serde_json::Value>,
    agent: AgentInput,
}

/// Check the supervised spec without resolving agent definitions or starting a child.
pub fn validate_spec_json(json: &str) -> Result<(), String> {
    let WorkerSpec { caps, agent } = serde_json::from_str(json).map_err(|e| e.to_string())?;
    let spec: serde_json::Value = serde_json::from_str(json).map_err(|e| e.to_string())?;
    if !spec["agent"].is_object() {
        return Err("agent must be a JSON object".into());
    }
    crate::subagent::validate_input(&agent).map_err(|e| e.to_string())?;
    if agent.run_in_background {
        return Err("run_in_background is not supported by the supervisor".into());
    }
    chela_kernel::capability::Request::from_json(&caps.unwrap_or_default())
        .map(|_| ())
        .map_err(|e| e.to_string())
}

/// One dispatched job's state: the job, its per-call cancel token, and the thread once run.
struct Slot {
    job: Job,
    cancel: CancellationToken,
    thread: Option<JoinHandle<InprocOutcome>>,
    taken: bool,
    /// Advance count the child's event-log scanner publishes for `heartbeat`.
    progress: Arc<AtomicU64>,
    /// The advance count at the previous heartbeat (`None` before the first one).
    last_seen: Option<u64>,
}

/// A handle to one dispatched job: the worker's own opaque id for it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct InprocHandle(u64);

/// Runs granted in-process children, one std thread per dispatch.
pub struct InProcessWorker {
    ctx: Arc<SubagentContext>,
    next: u64,
    slots: HashMap<u64, Slot>,
}

impl InProcessWorker {
    #[must_use]
    pub fn new(ctx: Arc<SubagentContext>) -> Self {
        Self {
            ctx,
            next: 0,
            slots: HashMap::new(),
        }
    }

    /// Charge a cost nobody saw (a panic escaped the runner's own catch): the same
    /// [`SubagentContext::run_granted`] `cost_lost` rule, through the public budget field.
    fn cost_lost(&self) {
        if let Some(budget) = &self.ctx.budget {
            budget.add_cost_from(None, None, "a subagent panicked");
        }
    }
}

/// A result carrying no child process: `cost` unknown (`usd: None`) and `exit_code` -1.
pub(crate) fn synthetic_result(
    job: &Job,
    status: WorkerStatus,
    reason: &str,
    summary: String,
) -> WorkerResult {
    WorkerResult {
        schema: WORKER_RESULT_SCHEMA,
        task_id: job.task_id.to_string(),
        session_id: None,
        status,
        exit_reason: reason.to_owned(),
        exit_code: -1,
        summary,
        artifacts: Vec::new(),
        decisions: Vec::new(),
        irreversible_requests: Vec::new(),
        pending: Vec::new(),
        git: None,
        chain_depth: 0,
        context_pct_at_exit: 0,
        cost: CostSummary {
            usd: None,
            ..CostSummary::ZERO
        },
        duration_secs: 0.0,
        truncated: false,
        persisted: false,
    }
}

/// A stable token: non-empty, at most 64 bytes, all in `[a-z0-9_.:-]`.
fn is_token(reason: &str) -> bool {
    !reason.is_empty()
        && reason.len() <= 64
        && reason.bytes().all(|b| {
            b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'_' | b'.' | b':' | b'-')
        })
}

/// The stable token for a pre-launch refusal (`InprocOutcome::Refused`): no child ran, so
/// the class is never `child_error`. The free text is kept in `summary`.
fn refusal_token(reason: &str) -> &'static str {
    if reason == "interrupted" {
        "interrupted"
    } else if reason.starts_with("invalid agent input:") {
        "invalid_input"
    } else if reason.contains("run_in_background") {
        "background_refused"
    } else {
        "refused"
    }
}

/// The token for a non-token child-controlled reason: the stable class, never the text.
/// `exit_code` separates a signal death (`-1`) from a non-zero exit on the no-readable-reason
/// path, where `run_granted` gives the same message for both.
fn token_for(reason: &str, status: &WorkerStatus, exit_code: i32) -> &'static str {
    if *status == WorkerStatus::Completed {
        return "reason_invalid";
    }
    if reason.starts_with("no readable exit reason in result.json") {
        return if exit_code == -1 {
            "signal"
        } else {
            "exit_code"
        };
    }
    let exited_code = reason
        .strip_prefix("exited ")
        .is_some_and(|n| !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit()));
    if reason.starts_with("killed by signal ") {
        "signal"
    } else if exited_code {
        "exit_code"
    } else if reason.contains("result.json") {
        "result_unreadable"
    } else if reason.starts_with("waiting for the subagent failed") {
        "wait_failed"
    } else {
        "child_error"
    }
}

/// Normalize `exit_reason` to a stable token and move the replaced free text into `summary`
/// (prepended so it survives the cap; then cap the result; `capped()` is idempotent).
pub(crate) fn normalize_result(mut result: WorkerResult) -> WorkerResult {
    if !is_token(&result.exit_reason) {
        let free = std::mem::take(&mut result.exit_reason);
        result.exit_reason = token_for(&free, &result.status, result.exit_code).to_owned();
        if result.summary.is_empty() {
            result.summary = free;
        } else {
            let mut summary = free;
            summary.push(' ');
            summary.push_str(&result.summary);
            result.summary = summary;
        }
    }
    result.capped()
}

impl Worker for InProcessWorker {
    type Handle = InprocHandle;

    fn kind(&self) -> &'static str {
        "inproc"
    }

    fn enforces(&self) -> Enforces {
        Enforces::ALL
    }

    fn dispatch(&mut self, job: &Job, grant: Granted) -> Result<InprocHandle, WorkerError> {
        let WorkerSpec { caps: _, agent } = serde_json::from_str::<WorkerSpec>(&job.spec_json)
            .map_err(|e| WorkerError::Spec(e.to_string()))?;
        // A fresh per-call token: `run_granted` still honours the context's own session-wide
        // token next to it (launch refusal and wait), so cancelling that stops this child too.
        let cancel = CancellationToken::new();
        let call_id = job.call_id();
        let irreversible_grant = job.irreversible_grant.clone();
        let ctx = Arc::clone(&self.ctx);
        let per_call = cancel.clone();
        let progress = Arc::new(AtomicU64::new(0));
        let thread_progress = Arc::clone(&progress);
        let thread = std::thread::Builder::new()
            .name(format!("chela-worker-{}", job.task_id))
            .spawn(move || {
                ctx.run_granted(
                    &call_id,
                    agent,
                    grant,
                    per_call,
                    Some(&thread_progress),
                    irreversible_grant.as_ref(),
                )
            })
            .map_err(|e| WorkerError::Spawn(e.to_string()))?;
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
        Ok(InprocHandle(id))
    }

    fn heartbeat(&mut self, h: &InprocHandle) -> Liveness {
        match self.slots.get_mut(&h.0) {
            Some(slot)
                if !slot.taken && !slot.thread.as_ref().is_some_and(JoinHandle::is_finished) =>
            {
                let advances = slot.progress.load(Ordering::Relaxed);
                let progressed = match slot.last_seen {
                    None => true,
                    Some(last) => advances > last,
                };
                slot.last_seen = Some(advances);
                Liveness::Alive { progressed }
            }
            _ => Liveness::Exited,
        }
    }

    fn cancel(&mut self, h: &InprocHandle) -> Result<(), WorkerError> {
        if let Some(slot) = self.slots.get(&h.0) {
            slot.cancel.cancel();
        }
        Ok(())
    }

    fn collect(&mut self, h: &InprocHandle) -> Collected {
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
            Ok(InprocOutcome::Ran(mut result)) => {
                // One identity for every outcome of this job: the ledger task id (synthetic
                // results already use it), not the prompt/cwd hash the child's writer used.
                result.task_id = job.task_id.to_string();
                result
            }
            Ok(InprocOutcome::Proposed(id)) => synthetic_result(
                &job,
                WorkerStatus::Blocked,
                &format!("awaiting_approval:{id}"),
                String::new(),
            ),
            Ok(InprocOutcome::Refused(reason)) => {
                synthetic_result(&job, WorkerStatus::Failed, refusal_token(&reason), reason)
            }
            Err(_) => {
                self.cost_lost();
                synthetic_result(&job, WorkerStatus::Error, "panic", String::new())
            }
        };
        Collected::Result(normalize_result(result))
    }
}

impl Drop for InProcessWorker {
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
    use crate::budget::{Limits, ProactiveBudget};
    use crate::subagent::tests::{
        assert_reaped, fixture_ceiling, logging, proposal_probe, seam_panic_on_worker_thread,
        wait_for_file, write_call, writes, Fixture, CALL,
    };
    use chela_context::ledger::{
        canonical_cwd, get, Ledger, LedgerClock, LedgerError, NewTask, TaskStatus,
    };
    use chela_context::paid_budget::{micros_to_usd, BudgetLedger, TaskGuard};
    use chela_context::store::ensure_schema;
    use chela_kernel::capability::Request;
    use chela_kernel::supervisor::{Supervisor, SupervisorConfig, TickOutcome};
    use chela_kernel::worker::{CadenceClock, DispatchId};
    use rusqlite::Connection;
    use std::collections::HashMap;
    use std::sync::atomic::{AtomicI64, Ordering};
    use std::time::{Duration, Instant};

    fn spec_for(call: &str) -> String {
        format!(r#"{{"agent": {call}}}"#)
    }

    fn job_for(task_id: i64, spec: &str) -> Job {
        Job {
            task_id,
            attempt: 1,
            dispatch_id: DispatchId::mint(),
            spec_json: spec.to_owned(),
            irreversible_grant: None,
        }
    }

    fn start(ctx: Arc<SubagentContext>, job: &Job) -> (InProcessWorker, InprocHandle) {
        let grant = ctx.ceiling.admit(&Request::default()).expect("grant");
        let mut worker = InProcessWorker::new(ctx);
        let handle = worker.dispatch(job, grant).expect("dispatch");
        (worker, handle)
    }

    fn wait_result(worker: &mut InProcessWorker, handle: &InprocHandle) -> WorkerResult {
        let deadline = Instant::now() + Duration::from_secs(15);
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

    /// T1: a child that exits 0 -> `Completed`, full text in `artifacts`, summary capped at
    /// 500 chars (the full text is longer than that).
    #[test]
    fn t1_exited_child_yields_completed_full_text_artifact_and_capped_summary() {
        let f = Fixture::new(
            "p3d2-t1",
            &format!(
                "{}\nFULL=$(head -c 700 /dev/zero | tr '\\0' f)\n\
                 printf 'full-%s' \"$FULL\" > \"$CHELA_SUBAGENT_FULL_TEXT\"",
                writes("summary")
            ),
        );
        let full = format!("full-{}", "f".repeat(700));
        let (mut worker, handle) = start(Arc::new(f.ctx()), &job_for(1, &spec_for(CALL)));
        let r = wait_result(&mut worker, &handle);
        assert_eq!(r.status, WorkerStatus::Completed, "{r:?}");
        assert_eq!(r.task_id, "1", "the ledger task id, not a prompt hash");
        assert_eq!(r.exit_reason, "done", "{r:?}");
        assert_eq!(r.exit_code, 0, "{r:?}");
        assert_eq!(
            r.artifacts,
            vec![full.clone()],
            "full text rides in artifacts"
        );
        assert_eq!(r.summary.chars().count(), 500, "summary is capped: {r:?}");
        assert_eq!(r.summary, full.chars().take(500).collect::<String>());
        assert!(r.truncated, "{r:?}");
        assert_eq!(r.cost.usd, Some(0.5), "the exited child's cost report");
    }

    #[test]
    fn p5c2b2a_inproc_transports_only_a_normally_exited_childs_report() {
        for suffix in ["", "\nkill -KILL $$"] {
            let f = Fixture::new(
                "p5c2b2a-report",
                &format!(
                    r#"
                while [ $# -gt 0 ]; do [ "$1" = --result ] && R="$2"; shift; done
                cat > "$R" <<'JSON'
                {{"summary":"ok","irreversible_requests":[{{"tool":"bash","action":"git_push","command":"git push origin topic","approvable":true}}]}}
JSON
                {suffix}"#
                ),
            );
            let (mut worker, handle) = start(Arc::new(f.ctx()), &job_for(1, &spec_for(CALL)));
            let result = serde_json::to_value(wait_result(&mut worker, &handle)).unwrap();
            let requests = result["irreversible_requests"].as_array().unwrap();
            assert_eq!(requests.len(), usize::from(suffix.is_empty()));
            if let Some(report) = requests.first() {
                assert_eq!(report["command"], "git push origin topic");
            }
        }
    }

    #[test]
    fn p5c2b2b_inproc_child_gets_exact_grant() {
        use chela_kernel::worker::IrreversibleGrant;
        let f = Fixture::new("irreversible-env", &format!("{}\nprintf '%s\\n%s' \"$CHELA_PARENT_CALL_ID\" \"$CHELA_IRREVERSIBLE_GRANT\" > \"$(dirname \"$0\")/grant\"", writes("ok")));
        let mut job = job_for(1, &spec_for(CALL));
        let grant = IrreversibleGrant {
            v: 1,
            call_id: job.call_id(),
            tool: "bash".into(),
            action: "git_push".into(),
            sha256: "1".repeat(64),
        };
        job.irreversible_grant = Some(grant.clone());
        let (mut worker, handle) = start(Arc::new(f.ctx()), &job);
        assert_eq!(
            wait_result(&mut worker, &handle).status,
            WorkerStatus::Completed
        );
        assert_eq!(
            std::fs::read_to_string(f.dir.join("grant")).unwrap(),
            format!("{}\n{}", job.call_id(), grant.render())
        );
    }

    #[test]
    fn p5c2b2a_inproc_rejects_oversized_result_as_a_whole() {
        // Valid JSON plus trailing whitespace: parsing alone would accept it.
        let f = Fixture::new(
            "p5c2b2a-oversized",
            &format!(
                "{}\nprintf '%{}s' '' >> \"$R\"",
                writes("oversized"),
                crate::exec_kind::RESULT_MAX
            ),
        );
        let (mut worker, handle) = start(Arc::new(f.ctx()), &job_for(1, &spec_for(CALL)));
        let result = wait_result(&mut worker, &handle);
        assert_eq!(result.status, WorkerStatus::Error);
        assert_eq!(result.exit_reason, "result_unreadable");
        assert!(result.irreversible_requests.is_empty());
    }

    /// T2: a running child is `Alive{progressed: true}` and `collect` is `NotReady`.
    #[test]
    fn t2_running_child_reports_alive_and_not_ready() {
        let f = Fixture::new(
            "p3d2-t2",
            "echo $$ > \"$(dirname \"$0\")/pid\"\nexec sleep 30",
        );
        let (mut worker, handle) = start(Arc::new(f.ctx()), &job_for(2, &spec_for(CALL)));
        assert_eq!(
            worker.heartbeat(&handle),
            Liveness::Alive { progressed: true }
        );
        assert_eq!(worker.collect(&handle), Collected::NotReady);
        wait_for_file(&f.dir.join("pid"));
        assert_eq!(worker.cancel(&handle), Ok(()));
        let r = wait_result(&mut worker, &handle);
        assert_eq!(r.status, WorkerStatus::Stopped, "{r:?}");
        assert_reaped(&f);
    }

    /// T3: the one terminal result is taken once; a second `collect` is `AlreadyTaken`.
    #[test]
    fn t3_second_collect_is_already_taken() {
        let f = Fixture::new("p3d2-t3", &writes("ok"));
        let (mut worker, handle) = start(Arc::new(f.ctx()), &job_for(3, &spec_for(CALL)));
        let first = wait_result(&mut worker, &handle);
        assert_eq!(first.status, WorkerStatus::Completed, "{first:?}");
        assert_eq!(worker.collect(&handle), Collected::AlreadyTaken);
    }

    /// T4: cancelling mid-run stops the child with `Stopped "interrupted"` and unknown cost.
    #[test]
    fn t4_cancel_mid_run_is_stopped_interrupted_with_unknown_cost() {
        let f = Fixture::new(
            "p3d2-t4",
            "echo $$ > \"$(dirname \"$0\")/pid\"\nexec sleep 30",
        );
        let (mut worker, handle) = start(Arc::new(f.ctx()), &job_for(4, &spec_for(CALL)));
        wait_for_file(&f.dir.join("pid"));
        assert_eq!(worker.cancel(&handle), Ok(()));
        let r = wait_result(&mut worker, &handle);
        assert_eq!(r.status, WorkerStatus::Stopped, "{r:?}");
        assert_eq!(r.exit_reason, "interrupted", "{r:?}");
        assert_eq!(r.cost.usd, None, "{r:?}");
        assert_reaped(&f);
    }

    /// T5: a pre-launch cancel is `Refused("interrupted")` -> `Failed "interrupted"`, no child.
    #[test]
    fn t5_pre_launch_cancel_is_failed_interrupted() {
        let f = Fixture::new("p3d2-t5", "exit 99");
        let mut ctx = f.ctx();
        let token = CancellationToken::new();
        token.cancel();
        ctx.cancel = Some(token);
        let (mut worker, handle) = start(Arc::new(ctx), &job_for(5, &spec_for(CALL)));
        let r = wait_result(&mut worker, &handle);
        assert_eq!(r.status, WorkerStatus::Failed, "{r:?}");
        assert_eq!(r.exit_reason, "interrupted", "{r:?}");
        assert_eq!(r.cost.usd, None, "{r:?}");
        assert!(!f.dir.join("argv").exists(), "no child spawned");
    }

    /// T6: a heartbeat-only child is killed at the context's stall limit -> `Error "timeout"`.
    #[test]
    fn t6_stalled_child_maps_to_timeout() {
        let f = Fixture::new(
            "p3d2-t6",
            &logging(
                "echo $$ > \"$(dirname \"$0\")/pid\"\n\
                 while :; do echo '{\"type\":\"heartbeat\"}' >> \"$L\"; sleep 0.2; done",
            ),
        );
        let mut ctx = f.ctx();
        ctx.stall = Duration::from_secs(1);
        let (mut worker, handle) = start(Arc::new(ctx), &job_for(6, &spec_for(CALL)));
        let r = wait_result(&mut worker, &handle);
        assert_eq!(r.status, WorkerStatus::Error, "{r:?}");
        assert_eq!(r.exit_reason, "timeout", "{r:?}");
        assert_eq!(r.exit_code, -1, "{r:?}");
        assert_eq!(r.cost.usd, None, "{r:?}");
        assert_reaped(&f);
    }

    /// T7: a caller cap (`timeout_secs`) reached -> `Error "timeout"`.
    #[test]
    fn t7_caller_cap_maps_to_timeout() {
        let f = Fixture::new(
            "p3d2-t7",
            "echo $$ > \"$(dirname \"$0\")/pid\"\nexec sleep 30",
        );
        let mut ctx = f.ctx();
        ctx.caller_timeout_floor = Duration::from_secs(1);
        let call = CALL.replace(
            "\"prompt\":\"look\"",
            "\"prompt\":\"look\",\"timeout_secs\":1",
        );
        let (mut worker, handle) = start(Arc::new(ctx), &job_for(7, &spec_for(&call)));
        let r = wait_result(&mut worker, &handle);
        assert_eq!(r.status, WorkerStatus::Error, "{r:?}");
        assert_eq!(r.exit_reason, "timeout", "{r:?}");
        assert_eq!(r.exit_code, -1, "{r:?}");
        assert_eq!(r.cost.usd, None, "{r:?}");
        assert_reaped(&f);
    }

    /// T8: a panic on the worker thread surfaces as `Error "panic"` with an unknown cost and
    /// closes a capped budget as cost unknown.
    #[test]
    fn t8_worker_thread_panic_is_error_panic_and_closes_a_capped_budget() {
        let f = Fixture::new(
            "p3d2-t8",
            "echo $$ > \"$(dirname \"$0\")/pid\"\nexec sleep 30",
        );
        let _seam = crate::SEAM_LOCK
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let mut ctx = f.ctx();
        let budget = Arc::new(ProactiveBudget::new(Limits {
            max_usd: Some(1.0),
            ..Limits::default()
        }));
        ctx.budget = Some(Arc::clone(&budget));
        let _hook = seam_panic_on_worker_thread(
            "subagent-spawned",
            f.dir.join("pid"),
            Some("chela-worker-8"),
        );
        let (mut worker, handle) = start(Arc::new(ctx), &job_for(8, &spec_for(CALL)));
        let r = wait_result(&mut worker, &handle);
        assert_eq!(r.status, WorkerStatus::Error, "{r:?}");
        assert_eq!(r.exit_reason, "panic", "{r:?}");
        assert_eq!(r.exit_code, -1, "{r:?}");
        assert_eq!(r.cost.usd, None, "{r:?}");
        assert_eq!(
            budget.cost_closed().as_deref(),
            Some("cost unknown (a subagent panicked) with a max_usd cap set")
        );
        assert_reaped(&f);
    }

    /// T9: a non-zero exit without a reason -> `"exit_code"`, the number stays in `exit_code`
    /// and the replaced free text moves to `summary`.
    #[test]
    fn t9_nonzero_exit_maps_to_exit_code_token() {
        let f = Fixture::new("p3d2-t9", &logging(": > \"$L\"\nexit 3"));
        let (mut worker, handle) = start(Arc::new(f.ctx()), &job_for(9, &spec_for(CALL)));
        let r = wait_result(&mut worker, &handle);
        assert_eq!(r.status, WorkerStatus::Error, "{r:?}");
        assert_eq!(r.exit_reason, "exit_code", "{r:?}");
        assert_eq!(r.exit_code, 3, "{r:?}");
        assert!(r.summary.contains("exited 3"), "{r:?}");
        assert_eq!(r.cost.usd, None, "{r:?}");
    }

    /// chela#461: a child that fails with its own result keeps that result's summary (the
    /// cause); with no result the cause is its fatal event; a blank summary is not a cause.
    #[test]
    fn t9b_failed_child_keeps_its_cause_in_the_summary() {
        let result = |summary: &str| {
            format!(
                r#"while [ $# -gt 0 ]; do [ "$1" = --result ] && R="$2"; shift; done
                   echo '{{"status":"error","exit_reason":"startup","exit_code":3,"summary":"{summary}"}}' > "$R"
                   exit 3"#
            )
        };
        let fatal =
            r#"echo '{"type":"error","fatal":true,"code":"x","message":"from the log"}' > "$L""#;
        for (tag, script, reason, summary) in [
            (
                "a",
                result("[provider_auth] no credential"),
                "startup",
                "[provider_auth] no credential",
            ),
            (
                "b",
                logging(&format!("{fatal}\n{}", result(" "))),
                "startup",
                "from the log",
            ),
            (
                "c",
                logging(&format!("{fatal}\nexit 3")),
                "exit_code",
                "exited 3 from the log",
            ),
        ] {
            let f = Fixture::new(&format!("k6-t9b{tag}"), &script);
            let (mut worker, handle) = start(Arc::new(f.ctx()), &job_for(9, &spec_for(CALL)));
            let r = wait_result(&mut worker, &handle);
            assert_eq!(r.status, WorkerStatus::Error, "{r:?}");
            assert_eq!((r.exit_reason.as_str(), r.exit_code), (reason, 3), "{r:?}");
            assert_eq!(r.summary, summary, "{r:?}");
        }
    }

    /// chela#461, chela#1059: a child that did not exit by itself may have left a forged
    /// result; its summary is not kept as the cause.
    #[test]
    fn t9c_killed_child_summary_is_not_kept() {
        let script = r#"while [ $# -gt 0 ]; do [ "$1" = --result ] && R="$2"; shift; done
            echo '{"status":"error","exit_reason":"startup","summary":"forged cause"}' > "$R"
            kill -9 $$"#;
        let f = Fixture::new("k6-t9c", script);
        let (mut worker, handle) = start(Arc::new(f.ctx()), &job_for(9, &spec_for(CALL)));
        let r = wait_result(&mut worker, &handle);
        assert_eq!(r.status, WorkerStatus::Error, "{r:?}");
        assert_eq!(r.exit_code, -1, "{r:?}");
        assert!(!r.summary.contains("forged cause"), "{r:?}");
    }

    /// T10: a child killed by a signal -> `"signal"`, the free text moves to `summary`.
    #[test]
    fn t10_signal_death_maps_to_signal_token() {
        let f = Fixture::new("p3d2-t10", &logging(": > \"$L\"\nkill -9 $$"));
        let (mut worker, handle) = start(Arc::new(f.ctx()), &job_for(10, &spec_for(CALL)));
        let r = wait_result(&mut worker, &handle);
        assert_eq!(r.status, WorkerStatus::Error, "{r:?}");
        assert_eq!(r.exit_reason, "signal", "{r:?}");
        assert_eq!(r.exit_code, -1, "{r:?}");
        assert!(r.summary.contains("killed by signal"), "{r:?}");
        assert_eq!(r.cost.usd, None, "{r:?}");
    }

    struct TestClock(AtomicI64);

    impl TestClock {
        fn new(ms: i64) -> Self {
            Self(AtomicI64::new(ms))
        }
    }

    impl LedgerClock for TestClock {
        fn now_ms(&self) -> Result<i64, LedgerError> {
            Ok(self.0.load(Ordering::SeqCst))
        }
    }

    struct ZeroCadence;

    impl CadenceClock for ZeroCadence {
        fn now_ms(&self) -> u64 {
            0
        }
    }

    /// T11 (L14): an unattended write-capable child at the gate is `Proposed(7)` -> `Blocked
    /// "awaiting_approval:7"`, and a real supervisor blocks the task (never `done`).
    #[test]
    fn t11_proposed_write_capable_child_blocks_the_supervisor_task() {
        let f = Fixture::new("p3d2-t11", &writes("must not run"));
        let mut ctx = Arc::new(f.ctx());
        let probe = proposal_probe(&mut ctx, true);
        let tmp = tempfile::tempdir().expect("tempdir");
        let work = tmp.path().join("work");
        std::fs::create_dir_all(&work).expect("work dir");
        let cwd = canonical_cwd(&work)
            .expect("canonical cwd")
            .as_str()
            .to_owned();
        let mut db = Connection::open(tmp.path().join("ledger.db")).expect("open");
        ensure_schema(&db).expect("schema");
        let clock = TestClock::new(1_000_000);
        let spec = format!(r#"{{"caps":{{}},"agent":{}}}"#, write_call(false));
        let task_id = Ledger::new(&mut db, &clock)
            .submit(
                &NewTask {
                    cwd: cwd.clone(),
                    queue: "q".to_owned(),
                    dedupe_key: None,
                    batch_id: None,
                    spec_json: spec,
                    max_attempts: 3,
                },
                "submitter",
            )
            .expect("submit")
            .id;
        let cfg = SupervisorConfig {
            cwd,
            queue: "q".to_owned(),
            owner: "sup-1".to_owned(),
            lease_ttl_ms: 120_000,
            heartbeat_every_ms: 30_000,
        };
        let worker = InProcessWorker::new(Arc::clone(&ctx));
        let cadence = ZeroCadence;
        let ledger = Ledger::new(&mut db, &clock);
        let mut sup =
            Supervisor::new(ledger, &ctx.ceiling, worker, cfg, &cadence).expect("supervisor");
        let mut ticks = 0;
        let outcome = loop {
            ticks += 1;
            let out = sup.tick().expect("tick");
            match out {
                TickOutcome::Dispatched(_) | TickOutcome::Waiting | TickOutcome::Renewed => {
                    assert!(ticks < 400, "supervisor did not settle");
                    std::thread::sleep(Duration::from_millis(5));
                }
                other => break other,
            }
        };
        drop(sup);
        assert_eq!(outcome, TickOutcome::Blocked(task_id), "{outcome:?}");
        let row = get(&db, task_id).expect("get").expect("row");
        assert_eq!(row.status, TaskStatus::Blocked, "{row:?}");
        assert_eq!(row.reason.as_deref(), Some("awaiting_approval:7"));
        assert_eq!(probe.rows.lock().unwrap().len(), 1, "one proposal recorded");
        assert!(!f.dir.join("argv").exists(), "no child spawned");
    }

    #[test]
    fn p5c2b2a_inproc_supervisor_preserves_blocked_and_validates_full_report() {
        let duplicate = serde_json::json!({"tool":"bash", "action":"git_push", "command":"git push local first", "approvable":true});
        let mut reports = vec![duplicate; 9];
        let command = format!(
            "git push https://user:{}R1-canary@example.invalid topic",
            "Q".repeat(512)
        );
        reports.push(serde_json::json!({"tool":"bash", "action":"git_push", "command":command, "approvable":true}));
        for n in 0..8 {
            reports.push(serde_json::json!({"tool":"bash", "action":"git_push", "command":format!("git push local topic-{n}")}));
        }
        let single = &reports[..1];
        for (child_status, exit_code, sent, expected) in [
            (
                "stopped",
                chela_transport::ExitCode::Clean,
                single,
                WorkerStatus::Stopped,
            ),
            (
                "completed",
                chela_transport::ExitCode::Clean,
                single,
                WorkerStatus::Completed,
            ),
            (
                "blocked",
                chela_transport::ExitCode::Clean,
                reports.as_slice(),
                WorkerStatus::Blocked,
            ),
            (
                "blocked",
                chela_transport::ExitCode::Blocked,
                reports.as_slice(),
                WorkerStatus::Blocked,
            ),
            (
                "error",
                chela_transport::ExitCode::Blocked,
                reports.as_slice(),
                WorkerStatus::Error,
            ),
            (
                "blocked",
                chela_transport::ExitCode::Internal,
                reports.as_slice(),
                WorkerStatus::Error,
            ),
            (
                "blocked",
                chela_transport::ExitCode::Blocked,
                &[],
                WorkerStatus::Error,
            ),
        ] {
            let wire = serde_json::json!({"status":child_status, "exit_reason":"no_progress", "summary":"test child",
                "irreversible_requests": sent});
            let fixture = Fixture::new(
                "p5c2b2a-inproc-blocked",
                &format!(
                    r#"
                while [ $# -gt 0 ]; do [ "$1" = --result ] && R="$2"; shift; done
                cat > "$R" <<'JSON'
{wire}
JSON
                exit {}"#,
                    exit_code.code()
                ),
            );
            let ctx = Arc::new(fixture.ctx());
            let work = tempfile::tempdir().unwrap();
            let cwd = canonical_cwd(work.path()).unwrap().as_str().to_owned();
            let mut db = Connection::open_in_memory().unwrap();
            ensure_schema(&db).unwrap();
            let clock = TestClock::new(1_000_000);
            let mut ledger = Ledger::new(&mut db, &clock);
            let task_id = ledger
                .submit(
                    &NewTask {
                        cwd: cwd.clone(),
                        queue: "q".into(),
                        dedupe_key: None,
                        batch_id: None,
                        spec_json: spec_for(CALL),
                        max_attempts: 3,
                    },
                    "tester",
                )
                .unwrap()
                .id;
            let cfg = SupervisorConfig {
                cwd,
                queue: "q".into(),
                owner: "test".into(),
                lease_ttl_ms: 120_000,
                heartbeat_every_ms: 30_000,
            };
            let worker = InProcessWorker::new(Arc::clone(&ctx));
            let mut sup = Supervisor::new(ledger, &ctx.ceiling, worker, cfg, &ZeroCadence).unwrap();
            assert_eq!(sup.tick().unwrap(), TickOutcome::Dispatched(task_id));
            let deadline = Instant::now() + Duration::from_secs(15);
            let outcome = loop {
                let out = sup.tick().unwrap();
                if !matches!(out, TickOutcome::Waiting | TickOutcome::Renewed) {
                    break out;
                }
                assert!(Instant::now() < deadline, "supervisor did not settle");
                std::thread::sleep(Duration::from_millis(10));
            };
            drop(sup);
            let row = get(&db, task_id).unwrap().unwrap();
            let saved: WorkerResult =
                serde_json::from_str(row.result_json.as_deref().unwrap()).unwrap();
            let blocks = matches!(
                expected,
                WorkerStatus::Blocked | WorkerStatus::Completed | WorkerStatus::Stopped
            );
            assert_eq!(
                outcome,
                if blocks {
                    TickOutcome::Blocked(task_id)
                } else {
                    TickOutcome::Completed(task_id)
                },
                "child status: {child_status}"
            );
            assert_eq!(saved.status, expected);
            if blocks {
                assert_eq!(row.status, TaskStatus::Blocked);
                assert!(row
                    .reason
                    .unwrap()
                    .starts_with("awaiting_approval:gate:irreversible:"));
            } else {
                assert_eq!(row.status, TaskStatus::Failed);
            }
            if expected == WorkerStatus::Blocked {
                assert_eq!(saved.exit_code, exit_code.code());
                assert_eq!(saved.irreversible_requests.len(), 8);
                assert!(saved.truncated);
                let redacted = &saved.irreversible_requests[1];
                assert!(!redacted.approvable);
                assert!(
                    !redacted.command.contains('Q'),
                    "no partial credential: {redacted:?}"
                );
                assert_eq!(
                    saved.irreversible_requests[7].command,
                    "git push local topic-5"
                );
            } else if expected != WorkerStatus::Error {
                use chela_context::ledger::{events_of_kind, EventKind};
                assert_eq!(saved.exit_code, 0);
                assert_eq!(
                    serde_json::to_value(saved.irreversible_requests).unwrap(),
                    serde_json::json!(single
                        .iter()
                        .map(|report| {
                            let mut report = report.clone();
                            report["unapprovable_reason"] = serde_json::Value::Null;
                            report
                        })
                        .collect::<Vec<_>>())
                );
                let irreversible = events_of_kind(&db, task_id, EventKind::GateDecision)
                    .unwrap()
                    .iter()
                    .any(|event| {
                        serde_json::from_str::<serde_json::Value>(&event.payload_json).unwrap()
                            ["point"]
                            == "irreversible"
                    });
                assert_eq!(irreversible, blocks);
            }
        }
    }

    /// T12: a bad spec or an unknown top-level field is `WorkerError::Spec` and spawns
    /// nothing; `caps` is accepted and ignored.
    #[test]
    fn t12_bad_spec_and_unknown_field_are_spec_errors() {
        let f = Fixture::new("p3d2-t12", &writes("ok"));
        let ctx = Arc::new(f.ctx());
        let mut worker = InProcessWorker::new(Arc::clone(&ctx));
        let grant = ctx.ceiling.admit(&Request::default()).expect("grant");
        let err = worker
            .dispatch(&job_for(12, "{not json"), grant)
            .expect_err("bad json refused");
        assert!(matches!(err, WorkerError::Spec(_)), "{err:?}");

        let unknown = format!(r#"{{"caps":{{}},"agent":{CALL},"kind":"fork"}}"#);
        let grant = ctx.ceiling.admit(&Request::default()).expect("grant");
        let err = worker
            .dispatch(&job_for(12, &unknown), grant)
            .expect_err("unknown field refused");
        assert!(
            matches!(&err, WorkerError::Spec(msg) if msg.contains("kind")),
            "{err:?}"
        );
        assert!(
            !f.dir.join("argv").exists(),
            "nothing spawned for a spec error"
        );

        let valid = format!(r#"{{"caps":{{"tools":["read_file"]}},"agent":{CALL}}}"#);
        let grant = ctx.ceiling.admit(&Request::default()).expect("grant");
        let handle = worker
            .dispatch(&job_for(12, &valid), grant)
            .expect("caps accepted and ignored");
        let r = wait_result(&mut worker, &handle);
        assert_eq!(r.status, WorkerStatus::Completed, "{r:?}");
    }

    /// T13: dropping the worker cancels a running child, joins its thread and reaps it.
    #[test]
    fn t13_drop_cancels_and_joins_a_running_child() {
        let f = Fixture::new(
            "p3d2-t13",
            "echo $$ > \"$(dirname \"$0\")/pid\"\nexec sleep 30",
        );
        let (mut worker, handle) = start(Arc::new(f.ctx()), &job_for(13, &spec_for(CALL)));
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

    /// T13 variant: cancelling the context's session-wide token also stops a worker child.
    #[test]
    fn t13b_session_wide_cancel_stops_the_worker_child() {
        let f = Fixture::new(
            "p3d2-t13b",
            "echo $$ > \"$(dirname \"$0\")/pid\"\nexec sleep 30",
        );
        let session = CancellationToken::new();
        let mut ctx = f.ctx();
        ctx.cancel = Some(session.clone());
        let (mut worker, handle) = start(Arc::new(ctx), &job_for(131, &spec_for(CALL)));
        wait_for_file(&f.dir.join("pid"));
        session.cancel();
        let r = wait_result(&mut worker, &handle);
        assert_eq!(r.status, WorkerStatus::Stopped, "{r:?}");
        assert_eq!(r.exit_reason, "interrupted", "{r:?}");
        assert_eq!(r.cost.usd, None, "{r:?}");
        assert_reaped(&f);
    }

    /// T14: the child's env carries the render's task-budget carve (not the parent's pinned
    /// value) and the four paid-budget policy keys.
    #[test]
    fn t14_worker_child_env_carries_carve_and_paid_budget_keys() {
        let f = Fixture::new(
            "p3d2-t14",
            &format!("env > \"$(dirname \"$0\")/env\"\n{}", writes("ok")),
        );
        let _lock = crate::test_env_lock();
        let _task = crate::TestEnvVar::set("CHELA_TASK_BUDGET_USD", "999");
        let _mode = crate::TestEnvVar::set("CHELA_PAID_BUDGET_MODE", "warn");
        let _period = crate::TestEnvVar::set("CHELA_PAID_BUDGET_PERIOD", "month");
        let _usd = crate::TestEnvVar::set("CHELA_PAID_BUDGET_USD_PER_PERIOD", "10");
        let _warn = crate::TestEnvVar::set("CHELA_PAID_BUDGET_WARN_PERCENT", "[60, 90]");
        let tmp = tempfile::tempdir().expect("tempdir");
        let ledger = BudgetLedger::new(tmp.path().join("budget.db"), 1_000_000);
        let guard = Arc::new(TaskGuard::new(ledger, None, Some(1_000)));
        let mut ctx = f.ctx();
        ctx.ceiling = fixture_ceiling(&f.dir, |_| {})
            .with_budget(Arc::clone(&guard), 0.25)
            .0;
        let before = guard.remaining().expect("cap");
        let grant = ctx.ceiling.admit(&Request::default()).expect("grant");
        let carve = before - guard.remaining().expect("cap");
        assert_eq!(carve, 250, "floor(1000 * 0.25)");
        let mut worker = InProcessWorker::new(Arc::new(ctx));
        let handle = worker
            .dispatch(&job_for(14, &spec_for(CALL)), grant)
            .expect("dispatch");
        let r = wait_result(&mut worker, &handle);
        assert_eq!(r.status, WorkerStatus::Completed, "{r:?}");
        assert_eq!(guard.remaining(), Some(before - carve), "one carve charged");
        let dump = std::fs::read_to_string(f.dir.join("env")).expect("env dump");
        let env: HashMap<&str, &str> = dump
            .lines()
            .filter_map(|line| line.split_once('='))
            .collect();
        let carve_text = micros_to_usd(carve);
        assert_eq!(
            env.get("CHELA_TASK_BUDGET_USD").copied(),
            Some(carve_text.as_str()),
            "the child sees the carve, not the pinned parent value"
        );
        for (key, want) in [
            ("CHELA_PAID_BUDGET_MODE", "warn"),
            ("CHELA_PAID_BUDGET_PERIOD", "month"),
            ("CHELA_PAID_BUDGET_USD_PER_PERIOD", "10"),
            ("CHELA_PAID_BUDGET_WARN_PERCENT", "[60, 90]"),
        ] {
            assert_eq!(env.get(key).copied(), Some(want), "{key}");
        }
    }

    /// I2: a spec with `run_in_background: true` is `Failed "background_refused"` (the stable
    /// token), nothing is spawned, and the refusal text rides in `summary`.
    #[test]
    fn t15_background_spec_is_failed_background_refused() {
        let f = Fixture::new("p3d2-bg", &writes("must not run"));
        let call = CALL.replace(
            "\"prompt\":\"look\"",
            "\"prompt\":\"look\",\"run_in_background\":true",
        );
        let (mut worker, handle) = start(Arc::new(f.ctx()), &job_for(15, &spec_for(&call)));
        let r = wait_result(&mut worker, &handle);
        assert_eq!(r.status, WorkerStatus::Failed, "{r:?}");
        assert_eq!(r.task_id, "15", "the ledger task id");
        assert_eq!(r.exit_reason, "background_refused", "{r:?}");
        assert_eq!(r.cost.usd, None, "{r:?}");
        assert!(r.summary.contains("run_in_background"), "{r:?}");
        assert!(!f.dir.join("argv").exists(), "no child spawned");
    }

    /// M3: an invalid-input refusal is `Failed "invalid_input"` and a generic pre-launch
    /// refusal is `Failed "refused"`; neither becomes `child_error`.
    #[test]
    fn t16_refusals_carry_their_class_token() {
        let f = Fixture::new("p3d2-badinput", &writes("must not run"));
        let call = CALL.replace(
            "\"prompt\":\"look\"",
            "\"prompt\":\"look\",\"timeout_secs\":0",
        );
        let (mut worker, handle) = start(Arc::new(f.ctx()), &job_for(16, &spec_for(&call)));
        let r = wait_result(&mut worker, &handle);
        assert_eq!(r.status, WorkerStatus::Failed, "{r:?}");
        assert_eq!(r.exit_reason, "invalid_input", "{r:?}");
        assert!(r.summary.contains("invalid agent input:"), "{r:?}");
        assert!(!f.dir.join("argv").exists(), "no child spawned");
        assert_eq!(refusal_token("interrupted"), "interrupted");
        assert_eq!(
            refusal_token("budget refusal: paid budget exhausted"),
            "refused"
        );
        assert_eq!(
            refusal_token("invalid agent input: items must hold 1 to 8 entries"),
            "invalid_input"
        );
        assert_eq!(
            refusal_token("run_granted does not take run_in_background; use dispatch"),
            "background_refused"
        );
    }

    /// M1 + L2: the free text from a non-token reason is prepended to an almost-full summary
    /// and the re-cap keeps the summary at 500 chars; a Completed child's non-token reason is
    /// the neutral `reason_invalid`, not `child_error`.
    #[test]
    fn t17_free_text_prepended_to_full_summary_is_capped_and_completed_reason_is_invalid() {
        let summary = "s".repeat(498);
        let f = Fixture::new(
            "p3d2-m1",
            &format!(
                "while [ $# -gt 0 ]; do [ \"$1\" = --result ] && R=\"$2\"; shift; done\n\
                 echo '{{\"status\":\"completed\",\"summary\":\"{summary}\",\
                 \"exit_reason\":\"All done!\",\"cost\":{{\"usd\":0.5}}}}' > \"$R\""
            ),
        );
        let (mut worker, handle) = start(Arc::new(f.ctx()), &job_for(17, &spec_for(CALL)));
        let r = wait_result(&mut worker, &handle);
        assert_eq!(r.status, WorkerStatus::Completed, "{r:?}");
        assert_eq!(r.exit_reason, "reason_invalid", "{r:?}");
        assert_eq!(r.summary.chars().count(), 500, "{r:?}");
        assert!(r.summary.starts_with("All done! "), "{r:?}");

        // A non-zero exit whose free text is pushed into an already-capped summary stays
        // <= 500 chars (pins `capped()` in `normalize_result`).
        let job = job_for(170, &spec_for(CALL));
        let direct = synthetic_result(&job, WorkerStatus::Error, "exited 3", "z".repeat(498));
        let normalized = normalize_result(direct);
        assert_eq!(normalized.exit_reason, "exit_code");
        assert_eq!(normalized.summary.chars().count(), 500, "{normalized:?}");
        assert!(
            normalized.summary.starts_with("exited 3 "),
            "{normalized:?}"
        );
    }

    /// M2: a panicking slot thread (the worker's own join-error arm, outside
    /// `run_granted`'s catch) is `Error "panic"`, unknown cost, and closes a capped budget
    /// as cost unknown.
    #[test]
    fn t18_worker_join_panic_arm_charges_cost_lost_and_reports_panic() {
        let f = Fixture::new("p3d2-m2", &writes("unused"));
        let mut ctx = f.ctx();
        let budget = Arc::new(ProactiveBudget::new(Limits {
            max_usd: Some(1.0),
            ..Limits::default()
        }));
        ctx.budget = Some(Arc::clone(&budget));
        let mut worker = InProcessWorker::new(Arc::new(ctx));
        let job = job_for(18, &spec_for(CALL));
        let thread = std::thread::spawn(|| -> InprocOutcome { panic!("worker slot panic") });
        worker.slots.insert(
            18,
            Slot {
                job,
                cancel: CancellationToken::new(),
                thread: Some(thread),
                taken: false,
                progress: Arc::new(AtomicU64::new(0)),
                last_seen: None,
            },
        );
        let r = wait_result(&mut worker, &InprocHandle(18));
        assert_eq!(r.status, WorkerStatus::Error, "{r:?}");
        assert_eq!(r.task_id, "18", "the ledger task id");
        assert_eq!(r.exit_reason, "panic", "{r:?}");
        assert_eq!(r.exit_code, -1, "{r:?}");
        assert_eq!(r.cost.usd, None, "{r:?}");
        assert_eq!(
            budget.cost_closed().as_deref(),
            Some("cost unknown (a subagent panicked) with a max_usd cap set")
        );
        assert!(!f.dir.join("argv").exists(), "no child spawned");
    }

    /// Review 2 M3: a Proposed synthetic result carries the same ledger task id as Ran.
    #[test]
    fn t20_proposed_result_carries_the_ledger_task_id() {
        let f = Fixture::new("p3d2-proposed-id", &writes("must not run"));
        let mut ctx = Arc::new(f.ctx());
        let _probe = proposal_probe(&mut ctx, true);
        let spec = format!(r#"{{"caps":{{}},"agent":{}}}"#, write_call(false));
        let (mut worker, handle) = start(Arc::clone(&ctx), &job_for(20, &spec));
        let r = wait_result(&mut worker, &handle);
        assert_eq!(r.status, WorkerStatus::Blocked, "{r:?}");
        assert_eq!(r.task_id, "20", "the ledger task id");
        assert_eq!(r.exit_reason, "awaiting_approval:7", "{r:?}");
        assert!(!f.dir.join("argv").exists(), "no child spawned");
    }

    /// Review 2 L1: a signal-killed child with no events log and no result reason still maps
    /// to `"signal"` (not `"result_unreadable"` from the shared message); a non-zero exit on
    /// the same path maps to `"exit_code"`.
    #[test]
    fn t21_signal_without_events_log_maps_to_signal() {
        let f = Fixture::new("p3d2-signal-nolog", "kill -9 $$");
        let (mut worker, handle) = start(Arc::new(f.ctx()), &job_for(21, &spec_for(CALL)));
        let r = wait_result(&mut worker, &handle);
        assert_eq!(r.status, WorkerStatus::Error, "{r:?}");
        assert_eq!(r.exit_reason, "signal", "{r:?}");
        assert_eq!(r.exit_code, -1, "{r:?}");
        assert!(
            r.summary.contains("no readable exit reason in result.json"),
            "{r:?}"
        );
        assert!(!r.cost.usd.is_some(), "{r:?}");
        assert_eq!(
            token_for(
                "no readable exit reason in result.json and events log missing",
                &WorkerStatus::Error,
                3
            ),
            "exit_code"
        );
    }

    /// Poll `heartbeat` until it reports progress (the counter advanced since last seen).
    fn wait_for_progress(worker: &mut InProcessWorker, handle: &InprocHandle) {
        let deadline = Instant::now() + Duration::from_secs(10);
        while worker.heartbeat(handle) != (Liveness::Alive { progressed: true }) {
            assert!(Instant::now() < deadline, "no progress observed");
            std::thread::sleep(Duration::from_millis(25));
        }
    }

    /// P6-e2a T1: a child that writes event-log `tool_call` lines makes `heartbeat` report
    /// `progressed: true` after each new line (the first heartbeat is always true).
    #[test]
    fn p6e2a_t1_tool_event_makes_heartbeat_report_progress() {
        let f = Fixture::new(
            "p6e2a-t1",
            &logging(
                "echo $$ > \"$(dirname \"$0\")/pid\"\n\
                 printf '{\"agent\":\"%s\",\"type\":\"tool_call\",\"name\":\"Read\"}\\n' \"$CHELA_AGENT_ID\" >> \"$L\"\n\
                 while [ ! -f \"$(dirname \"$0\")/go\" ]; do sleep 0.02; done\n\
                 printf '{\"agent\":\"%s\",\"type\":\"tool_result\"}\\n' \"$CHELA_AGENT_ID\" >> \"$L\"\n\
                 while :; do sleep 0.05; done",
            ),
        );
        let (mut worker, handle) = start(Arc::new(f.ctx()), &job_for(1, &spec_for(CALL)));
        // First heartbeat after dispatch: progressed is true before any line is scanned.
        assert_eq!(
            worker.heartbeat(&handle),
            Liveness::Alive { progressed: true }
        );
        // The scanner observes the first tool_call line -> next heartbeat progresses.
        wait_for_progress(&mut worker, &handle);
        // The second line (tool_result) is only written once `go` exists.
        std::fs::write(f.dir.join("go"), "1").expect("go");
        wait_for_progress(&mut worker, &handle);
        assert_eq!(worker.cancel(&handle), Ok(()));
        let r = wait_result(&mut worker, &handle);
        assert_eq!(r.status, WorkerStatus::Stopped, "{r:?}");
        assert_reaped(&f);
    }

    /// P6-e2a T2: a child that only sleeps (no event-log lines) reports `progressed: false`
    /// after the first heartbeat.
    #[test]
    fn p6e2a_t2_sleeping_child_is_not_progressing_after_first_heartbeat() {
        let f = Fixture::new(
            "p6e2a-t2",
            &logging("echo $$ > \"$(dirname \"$0\")/pid\"\nsleep 30"),
        );
        let (mut worker, handle) = start(Arc::new(f.ctx()), &job_for(2, &spec_for(CALL)));
        assert_eq!(
            worker.heartbeat(&handle),
            Liveness::Alive { progressed: true }
        );
        wait_for_file(&f.dir.join("pid"));
        std::thread::sleep(Duration::from_millis(300));
        assert_eq!(
            worker.heartbeat(&handle),
            Liveness::Alive { progressed: false }
        );
        assert_eq!(worker.cancel(&handle), Ok(()));
        let r = wait_result(&mut worker, &handle);
        assert_eq!(r.status, WorkerStatus::Stopped, "{r:?}");
        assert_reaped(&f);
    }

    /// P6-e2a T3: heartbeat-only event lines (`{"type":"heartbeat"}`) never count as
    /// progress, even after the scanner has read several of them.
    #[test]
    fn p6e2a_t3_heartbeat_only_events_do_not_count_as_progress() {
        let f = Fixture::new(
            "p6e2a-t3",
            &logging(
                "echo $$ > \"$(dirname \"$0\")/pid\"\n\
                 while :; do printf '{\"agent\":\"%s\",\"type\":\"heartbeat\"}\\n' \"$CHELA_AGENT_ID\" >> \"$L\"; sleep 0.05; done",
            ),
        );
        let (mut worker, handle) = start(Arc::new(f.ctx()), &job_for(3, &spec_for(CALL)));
        assert_eq!(
            worker.heartbeat(&handle),
            Liveness::Alive { progressed: true }
        );
        wait_for_file(&f.dir.join("pid"));
        let logs = f.dir.join("logs");
        let deadline = Instant::now() + Duration::from_secs(5);
        let mut lines = 0usize;
        while lines < 3 {
            lines = std::fs::read_dir(&logs).ok().map_or(0, |dir| {
                dir.filter_map(Result::ok)
                    .map(|e| {
                        std::fs::read_to_string(e.path())
                            .unwrap_or_default()
                            .lines()
                            .count()
                    })
                    .sum()
            });
            assert!(Instant::now() < deadline, "heartbeat lines not written");
            std::thread::sleep(Duration::from_millis(25));
        }
        // Give the scanner at least two scan periods (SCAN_EVERY polls each) to read them.
        std::thread::sleep(Duration::from_millis(600));
        for _ in 0..4 {
            assert_eq!(
                worker.heartbeat(&handle),
                Liveness::Alive { progressed: false }
            );
            std::thread::sleep(Duration::from_millis(50));
        }
        assert_eq!(worker.cancel(&handle), Ok(()));
        let r = wait_result(&mut worker, &handle);
        assert_eq!(r.status, WorkerStatus::Stopped, "{r:?}");
        assert_reaped(&f);
    }

    /// L4: the 64-byte token boundary and the character classes of `is_token`.
    #[test]
    fn t19_token_boundary_and_classification() {
        assert!(is_token(&"a".repeat(64)));
        assert!(!is_token(&"a".repeat(65)));
        assert!(is_token("abc_0.9:-"));
        assert!(!is_token("Abc"));
        assert!(!is_token("abc "));
        assert!(!is_token(""));
        assert_eq!(
            token_for("All done!", &WorkerStatus::Completed, 0),
            "reason_invalid"
        );
        assert_eq!(token_for("exited 3", &WorkerStatus::Error, 3), "exit_code");
        assert_eq!(
            token_for("killed by signal 9", &WorkerStatus::Error, -1),
            "signal"
        );
        assert_eq!(
            token_for("cannot read result.json at /x", &WorkerStatus::Error, 0),
            "result_unreadable"
        );
        assert_eq!(
            token_for(
                "waiting for the subagent failed: oops",
                &WorkerStatus::Error,
                -1
            ),
            "wait_failed"
        );
        assert_eq!(
            token_for("something else", &WorkerStatus::Error, -1),
            "child_error"
        );
    }

    /// P6-e2b N13 (B13): `InProcessWorker` inherits the default `nudge` = `Unsupported`.
    #[test]
    fn p6e2b_n13_inproc_nudge_stays_unsupported() {
        let f = Fixture::new(
            "p6e2b-n13-inproc",
            &logging("echo $$ > \"$(dirname \"$0\")/pid\"\nsleep 30"),
        );
        let (mut worker, handle) = start(Arc::new(f.ctx()), &job_for(13, &spec_for(CALL)));
        let ctx = chela_kernel::worker::NudgeCtx {
            task_id: 13,
            dispatch_id: DispatchId::mint(),
            n: 1,
            stalled_ms: 1000,
        };
        assert_eq!(
            worker.nudge(&handle, &ctx),
            chela_kernel::worker::NudgeOutcome::Unsupported
        );
        wait_for_file(&f.dir.join("pid"));
        assert_eq!(worker.cancel(&handle), Ok(()));
        let r = wait_result(&mut worker, &handle);
        assert_eq!(r.status, WorkerStatus::Stopped, "{r:?}");
        assert_reaped(&f);
    }
}
