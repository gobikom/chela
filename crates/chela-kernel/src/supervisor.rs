//! Supervisor: lease, admit, dispatch and heartbeat one worker at a time (chela#43 P3-c2,
//! invariant L).
//!
//! One [`Supervisor`] owns a [`Ledger`] handle, borrows a [`Ceiling`] and a [`CadenceClock`],
//! owns one [`Worker`], and tracks at most one active dispatch ([`Active`]) keyed by its
//! [`DispatchId`]. [`Supervisor::tick`] advances the state machine by one step:
//!
//! 1. While nothing is active it sweeps expired leases of its own `(cwd, queue)`
//!    (`reclaim_expired`, first tick and every idle tick; P6 owns timer-driven sweeps), then
//!    leases the next task (`lease_next`), parses the spec, admits it through the ceiling,
//!    moves the attempt `leased` -> `running`, writes the typed `dispatch_started` fact
//!    (contract X2) and dispatches it to the worker. A refusal (bad spec, ceiling violation,
//!    dispatch error) completes the task `failed` from the lease (`Refused`).
//! 2. While a dispatch is active it probes the worker every tick. `Alive` renews the lease
//!    (`ledger.heartbeat`) only when the cadence clock says a heartbeat is due. `Exited`
//!    collects the worker's answer — once — and commits it: `complete` for a result,
//!    `block` for a worker that exited with no result (`Collected::Lost`, whose
//!    worker-supplied reason is never a gate block, `Collected::AlreadyTaken`) or returned
//!    [`WorkerStatus::Blocked`].
//! 3. A pending terminal write (`PendingWrite`) is retried as the same ledger call with the
//!    same lease until it commits; `collect` is never called again for it.
//!
//! Gate points (P5-b): the composed gates are asked through `gate_point` and each verdict
//! is evaluated once per point per active dispatch (a retried tick reuses the cached
//! verdict) and recorded once by a holder-guarded append as a `gate_decision` event
//! (`gate:<point>:<dispatch_id>`): a stale owner appends nothing and reports `Lost`.
//! - Dispatch: after the holder-checked `start` and before `dispatch_started` and
//!   `worker.dispatch`; `Deny` refuses the attempt, `NeedHuman` blocks it
//!   (`awaiting_approval:gate:dispatch:<dispatch_id>`).
//! - Accept: before a `Done` completion is written; `Deny` turns it into `failed`
//!   (`gate_denied:<reason>`) keeping `result_json`, `NeedHuman` blocks it
//!   (`awaiting_approval:gate:accept:<dispatch_id>`). Other results are not gated.
//!
//! Budget observations (P4-e, carved grants only, best effort): a `budget_observation`
//! `charge` row is queued after `worker.dispatch` succeeds; the `end` row is built from the
//! collected answer but queued only after the terminal write commits, so a lost terminal
//! write records no end row. `tick` appends at most one queued row, after the lease, worker
//! and terminal work and only when that work returned `Ok`. `Locked`/`IoFailure` keep the
//! row for a later tick; any other error drops it, and a full queue (64) drops the oldest,
//! each drop writing one fixed warning. A non-finite reported cost is recorded as unknown.
//!
//! Invariant L:
//! - L.1 `ledger.heartbeat` is called only after `worker.heartbeat` returned
//!   [`Liveness::Alive`] in the same tick.
//! - L.2 at most one committed terminal transition per lease and only with that lease's own
//!   (token, attempt) — the ledger's compare-and-set decides.
//! - L.3 `StaleLease` or `AlreadyTerminal` cancels the worker and discards its result; a
//!   completion is never retried under another lease.
//! - L.4 cancellation happens on the first ownership check that detects the loss. A
//!   `SupervisorError::Ledger` other than an ownership loss keeps `Active` and is returned to
//!   the caller every tick until the step succeeds.
//!
//! A [`Job`] carries no lease token ([`Lease`] stays in the supervisor). The supervisor
//! completes/block/refuses from `leased` or `running` with the lease it was given.

use crate::capability::{CarveView, Ceiling, Granted, Request};
use crate::gate::{sanitize_reason, Composed, GateCtx, GateDecision, GatePoint, Verdict};
use crate::worker::{
    CadenceClock, Collected, DispatchId, IrreversibleGrant, Job, Liveness, NudgeCtx, NudgeOutcome,
    Worker, WorkerError, WorkerResult,
};
use chela_context::ledger::{
    Appended, EventKind, EventRow, Lease, Ledger, LedgerError, Outcome, TaskStatus,
};
use chela_context::worker_result::IrreversibleRequest;
use chela_context::WorkerStatus;
use std::collections::{HashSet, VecDeque};
use std::io::Write;

/// The ledger's `result_json` cap (256 KiB, `chela-context`'s `MAX_RESULT_BYTES`).
const RESULT_JSON_MAX: usize = 256 * 1024;

/// Supervisor configuration: the ledger `(cwd, queue, owner)` key, the lease TTL and the
/// cadence at which a live worker's lease is renewed (all in milliseconds).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SupervisorConfig {
    pub cwd: String,
    pub queue: String,
    pub owner: String,
    pub lease_ttl_ms: i64,
    pub heartbeat_every_ms: i64,
}

impl SupervisorConfig {
    /// L12: `lease_ttl_ms` must be at least `3 × heartbeat_every_ms`, and every value
    /// positive.
    fn validate(&self) -> Result<(), SupervisorError> {
        let bad = |why: &str| Err(SupervisorError::Config(why.to_owned()));
        if self.cwd.is_empty() {
            return bad("cwd must not be empty");
        }
        if self.queue.is_empty() {
            return bad("queue must not be empty");
        }
        if self.owner.is_empty() {
            return bad("owner must not be empty");
        }
        if self.heartbeat_every_ms <= 0 {
            return bad("heartbeat_every_ms must be positive");
        }
        if self.lease_ttl_ms <= 0 {
            return bad("lease_ttl_ms must be positive");
        }
        match self.heartbeat_every_ms.checked_mul(3) {
            Some(min) if self.lease_ttl_ms >= min => Ok(()),
            _ => bad("lease_ttl_ms must be at least 3 * heartbeat_every_ms"),
        }
    }
}

/// A stall-nudge policy (P6-e): when a running worker reports `Alive { progressed: false }`
/// continuously for `after_ms`, nudge it, at most `max` times per dispatch. Built through
/// [`NudgePolicy::new`] so zero values cannot be constructed; without a policy installed
/// via [`Supervisor::with_nudge`] no nudge call or `nudge` event ever happens.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NudgePolicy {
    after_ms: u64,
    max: u32,
}

impl NudgePolicy {
    /// Build a policy; `after_ms` and `max` must both be positive.
    ///
    /// # Errors
    /// [`SupervisorError::Config`] when `after_ms == 0` or `max == 0`.
    pub fn new(after_ms: u64, max: u32) -> Result<Self, SupervisorError> {
        if after_ms == 0 {
            return Err(SupervisorError::Config(
                "nudge after_ms must be positive".to_owned(),
            ));
        }
        if max == 0 {
            return Err(SupervisorError::Config(
                "nudge max must be positive".to_owned(),
            ));
        }
        Ok(Self { after_ms, max })
    }
}

/// The closed outcome of one stall-nudge attempt (P6-e2a): no worker-supplied text.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NudgeKind {
    /// The worker reported the nudge delivered.
    Delivered,
    /// The worker cannot accept nudges (the in-process worker today).
    Unsupported,
    /// Delivery failed; the worker's free text is never carried.
    Failed,
}

impl NudgeKind {
    /// The stable token recorded in the ledger and printed in the operator log.
    #[must_use]
    pub fn token(self) -> &'static str {
        match self {
            Self::Delivered => "delivered",
            Self::Unsupported => "unsupported",
            Self::Failed => "failed",
        }
    }
}

/// What one [`Supervisor::tick`] did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TickOutcome {
    /// Nothing was active and no task of `(cwd, queue)` was leasable.
    Idle,
    /// A worker was dispatched for this task id (it is now the active dispatch).
    Dispatched(i64),
    /// The lease was renewed: the worker was `Alive` and a ledger heartbeat was due.
    Renewed,
    /// A stall nudge was attempted for this task id (P6-e) and no renewal happened this
    /// tick. If a renewal was also due in the same tick the outcome is
    /// [`TickOutcome::Renewed`] instead (the renewal is the safety-critical write).
    /// `n` is the one-based nudge number and `outcome` is its closed token kind.
    Nudged {
        /// The nudged task id.
        task_id: i64,
        /// The one-based nudge number for this dispatch.
        n: u32,
        /// The closed outcome token kind (no worker text).
        outcome: NudgeKind,
    },
    /// The active dispatch's terminal completion was committed (`ledger.complete` succeeded,
    /// whatever the outcome: `Done` or `Failed`).
    Completed(i64),
    /// A worker interrupted by the stopping supervisor returned its attempt to the queue.
    Requeued(i64),
    /// The active dispatch was blocked (`ledger.block` succeeded with the worker's reason,
    /// e.g. `awaiting_approval:<id>`).
    Blocked(i64),
    /// Ownership of the active dispatch was lost (the lease is another holder's or the task
    /// is terminal) or the worker exited with no result and the task was blocked instead:
    /// the result was discarded.
    Lost(i64),
    /// The leased task was refused before any worker ran (bad spec, ceiling violation, or a
    /// dispatch error): its `failed` transition was committed and the attempt is not
    /// refunded.
    Refused(i64),
    /// The active dispatch needed no ledger write this tick: the worker was alive and the
    /// heartbeat cadence has not elapsed, or its answer was not ready yet (`NotReady`).
    Waiting,
}

/// A supervisor failure.
#[derive(Debug)]
pub enum SupervisorError {
    /// The configuration failed validation ([`SupervisorConfig`]).
    Config(String),
    /// A ledger call failed for a reason other than an ownership loss; the active dispatch
    /// (if any) is kept and the next tick retries the same step.
    Ledger(LedgerError),
    /// Cancelling a worker after an ownership loss failed. The active dispatch was dropped
    /// and its result discarded before this error is returned.
    Worker(WorkerError),
}

impl std::fmt::Display for SupervisorError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Config(why) => write!(f, "supervisor config: {why}"),
            Self::Ledger(e) => write!(f, "supervisor ledger: {e}"),
            Self::Worker(e) => write!(f, "supervisor worker: {e}"),
        }
    }
}

impl std::error::Error for SupervisorError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Config(_) => None,
            Self::Ledger(e) => Some(e),
            Self::Worker(e) => Some(e),
        }
    }
}

/// The one terminal ledger write an exited worker's answer maps to, kept on the active
/// dispatch until it commits (rows L13', L21, L22). A retry repeats exactly this write; it
/// never collects again.
#[derive(Debug, Clone)]
enum PendingWrite {
    /// `Ledger::complete(lease, outcome)`; reports [`TickOutcome::Refused`] when `refused`
    /// (the dispatch never ran: bad spec, ceiling violation, dispatch error).
    Complete {
        outcome: Outcome,
        refused: bool,
    },
    /// `Ledger::block(lease, reason)`; reports [`TickOutcome::Lost`] when `lost` (the worker
    /// exited with no result), else [`TickOutcome::Blocked`].
    Block {
        reason: String,
        lost: bool,
    },
    RequeueStopped,
    Reported {
        result: Box<WorkerResult>,
        invalid: bool,
    },
    ResolvedAccept(Outcome),
    BlockWithResult {
        reason: String,
        result_json: String,
    },
}

/// The in-progress state of the active dispatch.
#[derive(Debug)]
enum Stage<H> {
    /// Leased and admitted: `start`, the `dispatch_started` event and `worker.dispatch` are
    /// still to happen. Every tick tries this step; a transient ledger error leaves the
    /// stage in place, and the next tick re-confirms lease ownership through the
    /// holder-checked `ledger.start` before retrying the same step (no lease is orphaned).
    Starting {
        /// The admitted grant, consumed by `worker.dispatch` (and dropped with it on a
        /// refusal, returning the budget carve). Boxed to keep `Active` small.
        grant: Option<Box<Granted>>,
    },
    /// The worker accepted the dispatch.
    Running {
        handle: H,
        /// Cadence clock reading of the last dispatch or successful ledger renewal.
        last_heartbeat_ms: u64,
        /// Cadence clock reading of the last observed progress (`dispatch` or
        /// `Alive { progressed: true }`) or the last nudge attempt; the stall window runs
        /// from here.
        last_progress_ms: u64,
        /// How many nudges have been recorded for this dispatch (`nudge:<dispatch_id>:<n>`).
        nudges_sent: u32,
    },
}

/// One cached gate verdict and, when it came from a human verdict event, the id of that
/// event. The id is carried into the `gate_decision` row's `consumed_human_event` field,
/// also when the append is retried on a later tick.
#[derive(Debug, Clone)]
struct GateCache {
    verdict: Verdict,
    consumed_human_event: Option<i64>,
}

/// The supervisor's active dispatch. Keyed by `job.dispatch_id` (never by
/// `(task_id, attempt)`: a re-lease after an unblock reuses the attempt with a new dispatch
/// id, row L23).
#[derive(Debug)]
struct Active<H> {
    job: Job,
    lease: Lease,
    stage: Stage<H>,
    pending: Option<PendingWrite>,
    // An end observation becomes eligible for appending only after the terminal commit.
    end_observation: Option<BudgetObservation>,
    carve: Option<CarveView>,
    /// The Dispatch verdict, evaluated once per active dispatch (P5-b).
    gate_dispatch: Option<GateCache>,
    /// The Accept verdict, evaluated once per active dispatch (P5-b).
    gate_accept: Option<GateCache>,
    gate_irreversible: Option<GateCache>,
    /// A failed stop cancel is printed once per active task, not every tick.
    stop_cancel_reported: bool,
}

#[derive(Debug)]
struct BudgetObservation {
    task_id: i64,
    dispatch_id: DispatchId,
    key: String,
    payload: String,
}

/// One supervisor: owns the ledger handle and the worker, borrows the ceiling and the
/// cadence clock.
pub struct Supervisor<'a, W: Worker> {
    ledger: Ledger<'a>,
    ceiling: &'a Ceiling,
    worker: W,
    worker_label: Option<String>,
    cfg: SupervisorConfig,
    cadence: &'a dyn CadenceClock,
    gate: Composed,
    nudge: Option<NudgePolicy>,
    /// The most recent committed nudge attempt `(task_id, n, outcome)`, drained by
    /// [`Self::take_last_nudge`] (P6-e2a: a same-tick renewal returns `Renewed`).
    last_nudge: Option<(i64, u32, NudgeKind)>,
    /// Task ids the idle sweep must not reclaim: leases held by live sibling slots of the
    /// same driver (chela#338). Empty (the default) is the plain sweep.
    reclaim_exclude: Vec<i64>,
    active: Option<Active<W::Handle>>,
    stopping: bool,
    // Observation retries may outlive the active dispatch and its terminal write.
    pending_obs: VecDeque<BudgetObservation>,
    #[cfg(test)]
    observation_stderr: Option<Box<dyn Write>>,
}

const MAX_PENDING_OBSERVATIONS: usize = 64;

/// Whether a ledger error is an ownership loss (the lease is stale or the task is already
/// terminal) rather than a transient failure to retry.
fn ownership_loss(e: &LedgerError) -> bool {
    matches!(e, LedgerError::StaleLease | LedgerError::AlreadyTerminal)
}

/// Whether `from` is the dispatch the active slot is keyed by. `Active` is keyed by
/// `dispatch_id`: after a block and an unblock the same `(task_id, attempt)` is leased again
/// under a new dispatch id, so an answer from any other dispatch — including an earlier
/// dispatch of the same task and attempt — is not this dispatch.
fn is_active_dispatch<H>(active: &Active<H>, from: &Job) -> bool {
    active.job.task_id == from.task_id
        && active.job.attempt == from.attempt
        && active.job.dispatch_id == from.dispatch_id
}

/// A non-empty reason, or `fallback` when the worker gave none.
fn non_empty(reason: &str, fallback: &str) -> String {
    if reason.is_empty() {
        fallback.to_owned()
    } else {
        reason.to_owned()
    }
}

/// The short token naming `point` in a `gate_decision` payload and idempotency key.
fn point_token(point: GatePoint) -> &'static str {
    match point {
        GatePoint::Dispatch => "dispatch",
        GatePoint::Accept => "accept",
        GatePoint::Irreversible => "irreversible",
    }
}

/// The prefix of a supervisor gate block reason.
const GATE_BLOCK_PREFIX: &str = "awaiting_approval:gate:";

/// The event id of the last `failed`/`cancelled` → `queued` transition in `history`, if
/// any. A `retry` starts a new cycle there: audit events stay, but authority from an
/// earlier cycle does not carry over.
fn cycle_start_id(history: &[EventRow]) -> Option<i64> {
    history
        .iter()
        .rposition(|e| {
            e.kind.is_none()
                && e.to_status == TaskStatus::Queued
                && matches!(
                    e.from_status,
                    Some(TaskStatus::Failed | TaskStatus::Cancelled)
                )
        })
        .map(|i| history[i].id)
}

/// `awaiting_approval:gate:<point>:<dispatch_id>` -> `(point, dispatch_id)`.
fn parse_gate_block_reason(reason: &str) -> Option<(&str, &str)> {
    let rest = reason.strip_prefix(GATE_BLOCK_PREFIX)?;
    let (point, dispatch_id) = rest.split_once(':')?;
    (!dispatch_id.is_empty()).then_some((point, dispatch_id))
}

/// Only the supervisor mints `awaiting_approval:gate:` blocks: a worker's own reason can
/// never pose as one, so no human verdict can be aimed at it (P5-c1 follow-up #186).
fn neutralize_gate_prefix(reason: String) -> String {
    if reason.trim_start().starts_with(GATE_BLOCK_PREFIX) {
        format!("worker_blocked:{}", sanitize_reason(&reason))
    } else {
        reason
    }
}

/// The ledger's `result_json` for a worker result: the serialized [`WorkerResult`] (its
/// summary is already capped at 500 chars), or a trimmed copy without the unbounded
/// `artifacts` when that would exceed the ledger's 256 KiB cap.
fn result_json(result: &WorkerResult) -> String {
    let full = serde_json::to_string(result).unwrap_or_else(|_| "null".to_owned());
    if full.len() <= RESULT_JSON_MAX {
        return full;
    }
    let mut trimmed = result.clone();
    trimmed.artifacts.clear();
    trimmed.truncated = true;
    let trimmed = serde_json::to_string(&trimmed).unwrap_or_else(|_| "null".to_owned());
    if trimmed.len() <= RESULT_JSON_MAX {
        trimmed
    } else {
        "null".to_owned()
    }
}

fn validate_irreversible_requests(result: &mut WorkerResult) -> bool {
    let redactor = chela_context::redactor::SecretRedactor::new(&Default::default());
    let mut invalid = false;
    let mut kept: Vec<IrreversibleRequest> = Vec::new();
    for mut request in std::mem::take(&mut result.irreversible_requests) {
        if !chela_policy::is_command_tool(&request.tool)
            || !crate::gate::IRREVERSIBLE_ACTIONS.contains(&request.action.as_str())
        {
            invalid = true;
            continue;
        }
        // Never store arbitrary child-supplied reason text.
        request.unapprovable_reason = match request.unapprovable_reason.as_deref() {
            Some(
                reason @ ("command_too_long"
                | "non_ascii"
                | "command_redacted_or_normalized"
                | "whitespace"
                | "unsupported_tool"
                | "unproven_action"
                | "policy_denied"),
            ) if !request.approvable => Some(reason.into()),
            _ => (!request.approvable).then(|| "child_did_not_mark_approvable".into()),
        };
        crate::gate::sanitize_irreversible_request(&mut request, &redactor);
        if request.approvable
            && chela_policy::irreversible_action(
                &request.tool,
                &serde_json::json!({ "command": request.command }),
            ) != Some(request.action.as_str())
        {
            request.approvable = false;
            request.unapprovable_reason = Some("action_mismatch".into());
        }
        if !request.record(&mut kept) {
            result.truncated = true;
        }
    }
    result.irreversible_requests = kept;
    invalid
}

/// Map a worker result to its pending terminal write (parent plan R0 section 12):
/// `Completed` -> `Done`; `Stopped`/`ContextExhausted`/`Migrated` -> `Failed` with that
/// fixed reason; `Failed`/`Error` -> `Failed` with the exit reason (or the status token);
/// `Blocked` -> `block` with its reason (`awaiting_approval:<id>`).
fn pending_from_result(result: WorkerResult) -> PendingWrite {
    let json = result_json(&result);
    let failed = |reason: String| PendingWrite::Complete {
        outcome: Outcome::Failed {
            reason,
            result_json: Some(json.clone()),
        },
        refused: false,
    };
    let exit_reason = |fallback: &str| non_empty(&result.exit_reason, fallback);
    match result.status {
        WorkerStatus::Completed => PendingWrite::Complete {
            outcome: Outcome::Done { result_json: json },
            refused: false,
        },
        WorkerStatus::Stopped => failed("stopped".to_owned()),
        WorkerStatus::Failed => failed(exit_reason("failed")),
        WorkerStatus::Error => failed(exit_reason("error")),
        WorkerStatus::ContextExhausted => failed("context_exhausted".to_owned()),
        WorkerStatus::Migrated => failed("migrated".to_owned()),
        WorkerStatus::Blocked => {
            let reason = exit_reason("awaiting_approval");
            let reason = neutralize_gate_prefix(reason);
            PendingWrite::Block {
                reason,
                lost: false,
            }
        }
    }
}

impl<'a, W: Worker> Supervisor<'a, W> {
    /// Build a supervisor over `ledger`, `ceiling`, `worker`, `cfg` and `cadence`.
    ///
    /// # Errors
    /// [`SupervisorError::Config`] when `cfg` fails validation: `lease_ttl_ms` must be at
    /// least `3 × heartbeat_every_ms` (L12), both positive, and cwd, queue and owner
    /// non-empty.
    pub fn new(
        ledger: Ledger<'a>,
        ceiling: &'a Ceiling,
        worker: W,
        cfg: SupervisorConfig,
        cadence: &'a dyn CadenceClock,
    ) -> Result<Self, SupervisorError> {
        cfg.validate()?;
        Ok(Self {
            ledger,
            ceiling,
            worker,
            worker_label: None,
            cfg,
            cadence,
            gate: Composed::new(Vec::new()),
            nudge: None,
            last_nudge: None,
            reclaim_exclude: Vec::new(),
            active: None,
            stopping: false,
            pending_obs: VecDeque::new(),
            #[cfg(test)]
            observation_stderr: None,
        })
    }

    /// Label the selected worker in the dispatch audit event (not proof of spawn).
    #[must_use]
    pub fn with_worker_label(mut self, label: String) -> Self {
        self.worker_label = Some(label);
        self
    }

    /// Install the `gate` consulted at the Dispatch and Accept points.
    ///
    /// Without one the default policy applies: Allow at both points. Each point is
    /// evaluated once per active dispatch and recorded as one `gate_decision` ledger
    /// event keyed `gate:<point>:<dispatch_id>`.
    ///
    /// A human Allow is one-shot and records its event id as `consumed_human_event`.
    /// A Deny on the latest gate block remains a veto. Accept review saves the completed
    /// result and resolves that exact dispatch's result without rerunning the worker.
    #[must_use]
    pub fn with_gate(mut self, gate: Composed) -> Self {
        self.gate = gate;
        self
    }

    /// Install the stall-nudge policy (P6-e). Without one (the default) the supervisor
    /// never calls [`Worker::nudge`] and never writes a `nudge` ledger event; behaviour is
    /// identical to a policy-less supervisor.
    #[must_use]
    pub fn with_nudge(mut self, policy: NudgePolicy) -> Self {
        self.nudge = Some(policy);
        self
    }

    /// Return and clear the most recent committed nudge attempt `(task_id, n, outcome)`.
    ///
    /// A tick that both nudges and renews the lease returns [`TickOutcome::Renewed`], so the
    /// caller drains this after every tick to log each recorded nudge exactly once (P6-e2a).
    pub fn take_last_nudge(&mut self) -> Option<(i64, u32, NudgeKind)> {
        self.last_nudge.take()
    }

    /// The task id of the active dispatch, if any (a pool reads it to protect the lease from
    /// its siblings' sweeps).
    #[must_use]
    pub fn active_task_id(&self) -> Option<i64> {
        self.active.as_ref().map(|a| a.job.task_id)
    }

    /// Set the task ids this supervisor's idle sweep leaves alone (chela#338): the leases live
    /// sibling slots of the same driver hold. Replaces the previous set.
    pub fn set_reclaim_exclude(&mut self, owned: Vec<i64>) {
        self.reclaim_exclude = owned;
    }

    /// Advance the supervisor one step (see the module documentation for the order).
    ///
    /// # Errors
    /// [`SupervisorError::Ledger`] for a ledger failure other than an ownership loss
    /// (`Busy`, I/O, ...); the active dispatch is kept and the next tick retries the same
    /// step. [`SupervisorError::Worker`] when cancelling a worker after an ownership loss
    /// failed; the active dispatch was dropped and its result discarded.
    pub fn tick(&mut self) -> Result<TickOutcome, SupervisorError> {
        self.tick_with_stop(false)
    }

    /// Drain an active dispatch during shutdown, without taking a new lease.
    pub fn tick_with_stop(&mut self, stopping: bool) -> Result<TickOutcome, SupervisorError> {
        self.stopping = stopping;
        let outcome = if self.active.is_none() {
            if stopping {
                return Ok(TickOutcome::Idle);
            }
            // Sweep our own (cwd, queue) before leasing: the first tick and every idle tick.
            self.ledger
                .reclaim_expired_excluding(
                    &self.cfg.cwd,
                    &self.cfg.queue,
                    &self.cfg.owner,
                    &self.reclaim_exclude,
                )
                .map_err(SupervisorError::Ledger)?;
            self.lease_and_dispatch()?
        } else {
            self.step_active()?
        };
        // At most one best-effort append, after the lease/worker/terminal work.
        self.flush_one_budget_observation();
        Ok(outcome)
    }

    /// Sweep, lease, parse, admit, and hand over to [`Self::step_active`].
    fn lease_and_dispatch(&mut self) -> Result<TickOutcome, SupervisorError> {
        let Some(leased) = self
            .ledger
            .lease_next(
                &self.cfg.cwd,
                &self.cfg.queue,
                &self.cfg.owner,
                self.cfg.lease_ttl_ms,
            )
            .map_err(SupervisorError::Ledger)?
        else {
            return Ok(TickOutcome::Idle);
        };
        // One dispatch id per successful lease; the token stays in the lease, never in the
        // job.
        let job = Job {
            task_id: leased.lease.task_id,
            attempt: i64::from(leased.lease.attempt),
            dispatch_id: DispatchId::mint(),
            spec_json: leased.spec_json,
            irreversible_grant: None,
        };
        self.active = Some(Active {
            job,
            lease: leased.lease,
            stage: Stage::Starting { grant: None },
            pending: None,
            end_observation: None,
            carve: None,
            gate_dispatch: None,
            gate_accept: None,
            gate_irreversible: None,
            stop_cancel_reported: false,
        });
        self.step_active()
    }

    /// Parse the active job's spec and ask the ceiling. On success the grant is stored in
    /// the starting stage; on refusal the `failed` reason is returned.
    fn admit_active(&mut self) -> Result<(), String> {
        let spec: serde_json::Value =
            serde_json::from_str(&self.active.as_ref().expect("active").job.spec_json)
                .map_err(|e| format!("bad_spec: {e}"))?;
        if !spec.is_object() {
            return Err("bad_spec: spec_json is not a JSON object".to_owned());
        }
        let caps = spec.get("caps").cloned().unwrap_or(serde_json::Value::Null);
        let req = Request::from_json(&caps).map_err(|v| format!("capability_ceiling: {v}"))?;
        let granted = self
            .ceiling
            .admit(&req)
            .map_err(|v| format!("capability_ceiling: {v}"))?;
        // X4 (chela#43 P4-a): a dimension the grant needs and the worker cannot enforce is
        // refused before `ledger.start`, `dispatch_started` and `worker.dispatch`. Dropping
        // the freshly admitted `granted` refunds its task-budget carve (Carve's Drop).
        // P4-c2: the worker's own admission hook decides (default = the X4 check above);
        // a gate-only foreign worker admits a grant only when `foreign_admissible()`.
        self.worker.admit(&granted)?;
        let active = self.active.as_mut().expect("active");
        if let Stage::Starting { grant, .. } = &mut active.stage {
            *grant = Some(Box::new(granted));
        }
        Ok(())
    }

    /// Record a refusal of the active job as a pending `failed` completion (no worker ran,
    /// the attempt is not refunded) and commit it.
    fn refuse_active(&mut self, reason: String) -> Result<TickOutcome, SupervisorError> {
        self.refuse_active_with_result(reason, None)
    }

    fn refuse_active_with_result(
        &mut self,
        reason: String,
        result_json: Option<String>,
    ) -> Result<TickOutcome, SupervisorError> {
        let active = self.active.as_mut().expect("active");
        active.pending = Some(PendingWrite::Complete {
            outcome: Outcome::Failed {
                reason,
                result_json,
            },
            refused: true,
        });
        self.commit_pending()
    }

    /// Advance the active dispatch one step: commit a pending write, or continue from the
    /// current stage.
    fn step_active(&mut self) -> Result<TickOutcome, SupervisorError> {
        let Some(active) = self.active.as_ref() else {
            return Ok(TickOutcome::Idle);
        };
        if active.pending.is_some() {
            return self.commit_pending();
        }
        if let Stage::Starting { .. } = active.stage {
            return if self.stopping {
                Ok(TickOutcome::Waiting)
            } else {
                self.dispatch_active()
            };
        }
        self.poll_running()
    }

    /// `start`, `dispatch_started` and `worker.dispatch` for the active lease, resuming at
    /// the first step that has not committed yet.
    fn dispatch_active(&mut self) -> Result<TickOutcome, SupervisorError> {
        let lease = self.active.as_ref().expect("active").lease.clone();
        let task_id = lease.task_id;
        if matches!(
            self.active.as_ref().expect("active").stage,
            Stage::Starting { grant: None }
        ) {
            match self.resume_retained_accept(&lease) {
                Ok(Some(outcome)) => return Ok(outcome),
                Ok(None) => {}
                Err(SupervisorError::Ledger(e)) if ownership_loss(&e) => {
                    return self.drop_undispatched(task_id)
                }
                Err(e) => return Err(e),
            }
            if let Err(reason) = self.admit_active() {
                return self.refuse_active(reason);
            }
        }
        // Lease ownership check before the `dispatch_started` fact and the dispatch.
        // `append_event` is not holder-guarded (it may append onto a row another owner
        // holds, or a terminal one), so the holder-checked `start` runs on every attempt:
        // `Ok` (the row was `leased`, ours) or `InvalidTransition { from: Running }` (a
        // previous tick's `start` committed; `classify` reaches that variant only when
        // token, attempt and expiry still match) means the lease is held; `StaleLease` /
        // `AlreadyTerminal` means it was lost before this step, so the dispatch is dropped
        // with no event and no worker call.
        match self.ledger.start(&lease) {
            Ok(())
            | Err(LedgerError::InvalidTransition {
                from: TaskStatus::Running,
                ..
            }) => {}
            Err(e) if ownership_loss(&e) => return self.drop_undispatched(task_id),
            Err(e) => return Err(SupervisorError::Ledger(e)),
        }
        // P5-b Dispatch point: after the holder-checked `start` succeeds and before the
        // `dispatch_started` fact and `worker.dispatch`. A ledger error keeps the
        // Starting stage; the next tick retries with the cached verdict. The append is
        // holder-guarded, so a lease lost between `start` and here drops the dispatch
        // with no event and no worker call.
        match self.gate_point(GatePoint::Dispatch) {
            Ok(verdict) => match verdict.decision {
                GateDecision::Allow => {}
                GateDecision::Deny(reason) => {
                    let authenticated_human = self
                        .active
                        .as_ref()
                        .expect("active")
                        .gate_dispatch
                        .as_ref()
                        .is_some_and(|cache| cache.consumed_human_event.is_some());
                    let saved = if authenticated_human {
                        self.ledger
                            .task(task_id)
                            .map_err(SupervisorError::Ledger)?
                            .filter(|row| {
                                row.reason
                                    .as_deref()
                                    .and_then(parse_gate_block_reason)
                                    .is_some_and(|(point, _)| point == "irreversible")
                            })
                            .and_then(|row| row.result_json)
                    } else {
                        None
                    };
                    return self.refuse_active_with_result(format!("gate_denied:{reason}"), saved);
                }
                GateDecision::NeedHuman(_) => {
                    let dispatch_id = self
                        .active
                        .as_ref()
                        .expect("active")
                        .job
                        .dispatch_id
                        .as_str()
                        .to_owned();
                    let active = self.active.as_mut().expect("active");
                    active.pending = Some(PendingWrite::Block {
                        reason: format!("awaiting_approval:gate:dispatch:{dispatch_id}"),
                        lost: false,
                    });
                    return self.commit_pending();
                }
            },
            Err(SupervisorError::Ledger(e)) if ownership_loss(&e) => {
                return self.drop_undispatched(task_id);
            }
            Err(e) => return Err(e),
        }
        // The job on Active caches the grant across a transient dispatch_started failure.
        if self
            .active
            .as_ref()
            .expect("active")
            .job
            .irreversible_grant
            .is_none()
        {
            match self.irreversible_grant(task_id) {
                Ok(Some((grant, event_id, approved))) => {
                    let active = self.active.as_mut().expect("active");
                    let dispatch = active.job.dispatch_id.as_str();
                    let payload = serde_json::json!({
                        "point": "irreversible_grant", "decision": "allow",
                        "consumed_human_event": event_id, "task_id": task_id,
                        "approves_dispatch_id": approved,
                    });
                    match self.ledger.append_event_held(
                        &lease,
                        EventKind::GateDecision,
                        &payload.to_string(),
                        Some(dispatch),
                        &format!("gate:irreversible_grant:{dispatch}"),
                        &self.cfg.owner,
                    ) {
                        Ok(Appended::Appended { .. }) => {
                            active.job.irreversible_grant = Some(grant)
                        }
                        Ok(Appended::Duplicate { .. }) => {}
                        Err(e) if ownership_loss(&e) => return self.drop_undispatched(task_id),
                        Err(e) => return Err(SupervisorError::Ledger(e)),
                    }
                }
                Ok(None) => {}
                Err(e) => return Err(e),
            }
        }
        let (dispatch_id, attempt) = {
            let active = self.active.as_ref().expect("active");
            (active.job.dispatch_id.clone(), active.job.attempt)
        };
        let payload = serde_json::json!({
            "task_id": task_id,
            "attempt": attempt,
            "dispatch_id": dispatch_id.as_str(),
            "worker": self.worker_label.as_deref().unwrap_or_else(|| self.worker.kind()),
        })
        .to_string();
        let key = format!("dispatch_started:{}", dispatch_id.as_str());
        // Any failure (a transient store error, ...) is returned and retried on the next
        // tick, after the ownership check above has run again.
        self.ledger
            .append_event(
                task_id,
                EventKind::DispatchStarted,
                &payload,
                Some(dispatch_id.as_str()),
                &key,
                &self.cfg.owner,
            )
            .map_err(SupervisorError::Ledger)?;
        let (job, grant) = {
            let active = self.active.as_mut().expect("active");
            let Stage::Starting { grant, .. } = &mut active.stage else {
                unreachable!("dispatch_active runs only in the starting stage");
            };
            active.carve = grant.as_deref().and_then(Granted::carve_view);
            let grant = grant.take().expect("admitted grant");
            (active.job.clone(), *grant)
        };
        match self.worker.dispatch(&job, grant) {
            Ok(handle) => {
                let now = self.cadence.now_ms();
                let active = self.active.as_mut().expect("active");
                active.stage = Stage::Running {
                    handle,
                    last_heartbeat_ms: now,
                    last_progress_ms: now,
                    nudges_sent: 0,
                };
                if let Some(obs) = Self::budget_observation(active, "charge", None, false) {
                    self.queue_budget_observation(obs);
                }
                Ok(TickOutcome::Dispatched(task_id))
            }
            Err(e) => self.refuse_active(format!("dispatch: {e}")),
        }
    }

    fn budget_observation(
        active: &Active<W::Handle>,
        phase: &'static str,
        cost: Option<&chela_context::worker_result::CostSummary>,
        lost: bool,
    ) -> Option<BudgetObservation> {
        let carve = active.carve?;
        let dispatch_id = active.job.dispatch_id.clone();
        let actual = cost
            .and_then(|c| c.usd)
            .and_then(chela_context::paid_budget::reported_actual_micros);
        let partial = cost.is_some_and(|c| c.unpriced_calls > 0 || c.usage_missing_calls > 0);
        let mut payload = serde_json::json!({
            "dispatch_id": dispatch_id.as_str(),
            "phase": phase,
            "generation": carve.generation,
            "carved_micros": carve.micros,
            "reported_actual_micros": actual,
            "unknown": actual.is_none(),
            "partial": partial,
            "overrun_micros": actual.map(|n| n.saturating_sub(carve.micros).max(0)),
        });
        if lost {
            payload["reason"] = serde_json::json!("lost");
        }
        Some(BudgetObservation {
            task_id: active.job.task_id,
            key: format!("budget:{phase}:{dispatch_id}"),
            dispatch_id,
            payload: payload.to_string(),
        })
    }

    fn queue_budget_observation(&mut self, obs: BudgetObservation) {
        if self.pending_obs.len() == MAX_PENDING_OBSERVATIONS {
            self.pending_obs.pop_front();
            self.warn_budget_observation();
        }
        self.pending_obs.push_back(obs);
    }

    fn warn_budget_observation(&mut self) {
        const WARNING: &str = "chela: [supervisor] budget observation not recorded";
        #[cfg(test)]
        if let Some(sink) = self.observation_stderr.as_mut() {
            let _ = writeln!(sink, "{WARNING}");
            return;
        }
        let _ = writeln!(
            chela_transport::scrub::FinalMaskWriter::new(std::io::stderr()),
            "{WARNING}"
        );
    }

    fn warn_stop_cancel(&mut self, error: &WorkerError) {
        let line = format!("[chela] supervisor: worker stop request failed: {error}");
        #[cfg(test)]
        if let Some(sink) = self.observation_stderr.as_mut() {
            let _ = writeln!(sink, "{line}");
            return;
        }
        chela_transport::feprintln!("{line}");
    }

    fn flush_one_budget_observation(&mut self) {
        use chela_context::ledger::LedgerErrorKind;
        use chela_context::store::StoreErrorKind;
        let Some(obs) = self.pending_obs.front() else {
            return;
        };
        match self.ledger.append_event(
            obs.task_id,
            EventKind::BudgetObservation,
            &obs.payload,
            Some(obs.dispatch_id.as_str()),
            &obs.key,
            &self.cfg.owner,
        ) {
            // Appended and Duplicate both represent a durable row.
            Ok(_) => {
                self.pending_obs.pop_front();
            }
            Err(e)
                if matches!(
                    e.kind(),
                    LedgerErrorKind::Store(StoreErrorKind::Locked | StoreErrorKind::IoFailure)
                ) => {}
            Err(_) => {
                self.pending_obs.pop_front();
                self.warn_budget_observation();
            }
        }
    }

    /// Probe the running worker (`Alive`: renew the lease if the cadence says due;
    /// `Exited`: collect once and commit the answer).
    fn poll_running(&mut self) -> Result<TickOutcome, SupervisorError> {
        let stopping = self.stopping;
        let mut cancel_error = None;
        let liveness = {
            let active = self.active.as_mut().expect("active");
            let Stage::Running { handle, .. } = &active.stage else {
                unreachable!("poll_running runs only in the running stage");
            };
            let liveness = self.worker.heartbeat(handle);
            if stopping && matches!(liveness, Liveness::Alive { .. }) {
                // Exec workers use a per-call token, not the run token.
                if let Err(error) = self.worker.cancel(handle) {
                    if !active.stop_cancel_reported {
                        active.stop_cancel_reported = true;
                        cancel_error = Some(error);
                    }
                }
            }
            liveness
        };
        if let Some(error) = cancel_error {
            self.warn_stop_cancel(&error);
        }
        match liveness {
            Liveness::Exited => self.collect_active(),
            Liveness::Alive { progressed } => {
                let now = self.cadence.now_ms();
                let task_id = self.active.as_ref().expect("active").job.task_id;
                // (a) progress bookkeeping: a progressed probe resets the stall window.
                if progressed {
                    let active = self.active.as_mut().expect("active");
                    if let Stage::Running {
                        last_progress_ms, ..
                    } = &mut active.stage
                    {
                        *last_progress_ms = now;
                    }
                }
                // (b) nudge if due: the worker made no progress for `after_ms` and has
                // fewer than `max` nudges recorded for this dispatch.
                let mut nudged: Option<(u32, NudgeKind)> = None;
                let due = self.nudge.and_then(|policy| {
                    let active = self.active.as_ref().expect("active");
                    let Stage::Running {
                        last_progress_ms,
                        nudges_sent,
                        ..
                    } = &active.stage
                    else {
                        unreachable!("poll_running runs only in the running stage");
                    };
                    let stalled_ms = now.saturating_sub(*last_progress_ms);
                    (!progressed && stalled_ms >= policy.after_ms && *nudges_sent < policy.max)
                        .then_some((*nudges_sent + 1, stalled_ms))
                });
                if let Some((n, stalled_ms)) = due {
                    // Ownership guard before touching the worker: a holder-checked lease
                    // renewal both proves this supervisor still owns the live attempt and
                    // keeps the lease alive. A stale supervisor must neither nudge another
                    // owner's worker nor append a `nudge` event to that attempt.
                    let lease = self.active.as_ref().expect("active").lease.clone();
                    match self.ledger.heartbeat(&lease, self.cfg.lease_ttl_ms) {
                        Ok(_) => {}
                        Err(e) if ownership_loss(&e) => return self.lose_active(),
                        Err(e) => return Err(SupervisorError::Ledger(e)),
                    }
                    let outcome = {
                        let active = self.active.as_ref().expect("active");
                        let Stage::Running { handle, .. } = &active.stage else {
                            unreachable!("poll_running runs only in the running stage");
                        };
                        let ctx = NudgeCtx {
                            task_id,
                            dispatch_id: active.job.dispatch_id.clone(),
                            n,
                            stalled_ms,
                        };
                        self.worker.nudge(handle, &ctx)
                    };
                    let (kind, outcome_token) = match outcome {
                        NudgeOutcome::Delivered => (NudgeKind::Delivered, "delivered"),
                        NudgeOutcome::Unsupported => (NudgeKind::Unsupported, "unsupported"),
                        // Worker free text is never persisted: the ledger records only the
                        // closed `failed` token, with no `reason` field.
                        NudgeOutcome::Failed(_) => (NudgeKind::Failed, "failed"),
                    };
                    let (attempt, dispatch_id) = {
                        let active = self.active.as_ref().expect("active");
                        (active.job.attempt, active.job.dispatch_id.clone())
                    };
                    let payload = serde_json::json!({
                        "task_id": task_id,
                        "attempt": attempt,
                        "dispatch_id": dispatch_id.as_str(),
                        "n": n,
                        "stalled_ms": stalled_ms,
                        "outcome": outcome_token,
                    })
                    .to_string();
                    let key = format!("nudge:{}:{}", dispatch_id, n);
                    // A transient append failure leaves `nudges_sent` and the stall window
                    // unchanged so the next tick retries the same `n`; the key makes the
                    // event idempotent, though the worker may be nudged twice for the same
                    // `n` (best effort, acceptable).
                    match self.ledger.append_event(
                        task_id,
                        EventKind::Nudge,
                        &payload,
                        Some(dispatch_id.as_str()),
                        &key,
                        &self.cfg.owner,
                    ) {
                        Ok(_) => {
                            let active = self.active.as_mut().expect("active");
                            if let Stage::Running {
                                last_progress_ms,
                                nudges_sent,
                                ..
                            } = &mut active.stage
                            {
                                // A nudge attempt resets the stall window whatever the
                                // outcome so nudges are spaced by `after_ms`.
                                *last_progress_ms = now;
                                *nudges_sent = n;
                            }
                            nudged = Some((n, kind));
                            self.last_nudge = Some((task_id, n, kind));
                        }
                        Err(e) if ownership_loss(&e) => return self.lose_active(),
                        Err(e) => return Err(SupervisorError::Ledger(e)),
                    }
                }
                // (c) the existing heartbeat-renewal logic unchanged.
                let last = match &self.active.as_ref().expect("active").stage {
                    Stage::Running {
                        last_heartbeat_ms, ..
                    } => *last_heartbeat_ms,
                    _ => unreachable!("poll_running runs only in the running stage"),
                };
                let every = self.cfg.heartbeat_every_ms.max(0) as u64;
                if now.saturating_sub(last) < every {
                    return Ok(match nudged {
                        Some((n, outcome)) => TickOutcome::Nudged {
                            task_id,
                            n,
                            outcome,
                        },
                        None => TickOutcome::Waiting,
                    });
                }
                let lease = self.active.as_ref().expect("active").lease.clone();
                match self.ledger.heartbeat(&lease, self.cfg.lease_ttl_ms) {
                    Ok(_expires_ms) => {
                        let active = self.active.as_mut().expect("active");
                        if let Stage::Running {
                            last_heartbeat_ms, ..
                        } = &mut active.stage
                        {
                            *last_heartbeat_ms = now;
                        }
                        Ok(TickOutcome::Renewed)
                    }
                    Err(e) if ownership_loss(&e) => self.lose_active(),
                    Err(e) => Err(SupervisorError::Ledger(e)),
                }
            }
        }
    }

    /// The worker exited: collect its answer once and apply it to the active dispatch.
    fn collect_active(&mut self) -> Result<TickOutcome, SupervisorError> {
        let collected = {
            let active = self.active.as_ref().expect("active");
            let Stage::Running { handle, .. } = &active.stage else {
                unreachable!("collect_active runs only in the running stage");
            };
            self.worker.collect(handle)
        };
        let Some(active) = self.active.as_ref() else {
            return Ok(TickOutcome::Idle);
        };
        let from = active.job.clone();
        match self.accept(&from, collected)? {
            Some(outcome) => Ok(outcome),
            None => Ok(TickOutcome::Waiting),
        }
    }

    /// Apply one collected answer that was reported for the dispatch `from` names.
    ///
    /// Only the active dispatch's own answer is applied ([`is_active_dispatch`]): a result
    /// from any other dispatch is dropped and logged, never written. A `NotReady` answer
    /// writes nothing; `Result` is mapped by [`pending_from_result`]; `Lost` blocks the task
    /// with the worker's reason; `AlreadyTaken` means the supervisor collected twice (a
    /// supervisor bug under X3) and is treated as lost with reason `already taken`.
    fn accept(
        &mut self,
        from: &Job,
        collected: Collected,
    ) -> Result<Option<TickOutcome>, SupervisorError> {
        let Some(active) = self.active.as_ref() else {
            chela_transport::feprintln!(
                "[chela] supervisor: dropped a result from dispatch {}: no active dispatch",
                from.dispatch_id
            );
            return Ok(None);
        };
        if !is_active_dispatch(active, from) {
            chela_transport::feprintln!(
                "[chela] supervisor: dropped a result from dispatch {}: active dispatch is {}",
                from.dispatch_id,
                active.job.dispatch_id
            );
            return Ok(None);
        }
        let already_taken = matches!(&collected, Collected::AlreadyTaken);
        let (pending, end_observation) = match collected {
            Collected::NotReady => return Ok(Some(TickOutcome::Waiting)),
            Collected::Result(mut result) => {
                let observation =
                    Self::budget_observation(active, "end", Some(&result.cost), false);
                let invalid = validate_irreversible_requests(&mut result);
                // R1-8: a worker that ended its own turn may ask: with `done` (Completed), with
                // plain text (Stopped, chela#652) or held (Blocked). Other statuses keep the
                // validated reports in the result without entering the irreversible gate.
                // `interrupted` is the worker protocol token for token cancellation;
                // `Stopped` alone also covers ordinary turns that end without `done`.
                let pending = if self.stopping
                    && result.status == WorkerStatus::Stopped
                    && result.exit_reason == "interrupted"
                    && !invalid
                    && result.irreversible_requests.is_empty()
                {
                    PendingWrite::RequeueStopped
                } else if matches!(
                    result.status,
                    WorkerStatus::Completed | WorkerStatus::Stopped | WorkerStatus::Blocked
                ) && (invalid || !result.irreversible_requests.is_empty())
                {
                    PendingWrite::Reported {
                        result: Box::new(result),
                        invalid,
                    }
                } else {
                    pending_from_result(result)
                };
                (pending, observation)
            }
            Collected::Lost { reason } => (
                PendingWrite::Block {
                    reason: neutralize_gate_prefix(non_empty(&reason, "no_result")),
                    lost: true,
                },
                Self::budget_observation(active, "end", None, true),
            ),
            Collected::AlreadyTaken => (
                PendingWrite::Block {
                    reason: "already taken".to_owned(),
                    lost: true,
                },
                Self::budget_observation(active, "end", None, true),
            ),
        };
        let active = self.active.as_mut().expect("active");
        active.pending = Some(pending);
        active.end_observation = end_observation;
        let outcome = self.commit_pending();
        if already_taken {
            let _ = writeln!(
                chela_transport::scrub::FinalMaskWriter::new(std::io::stderr()),
                "[chela] supervisor: dispatch {} answered AlreadyTaken; treating it as lost",
                from.dispatch_id
            );
        }
        outcome.map(Some)
    }

    /// Commit the active dispatch's pending terminal write with its own lease. A transient
    /// ledger error keeps the pending write (and `Active`) and is returned; an ownership
    /// loss discards the result, cancels the worker if one was dispatched, drops `Active`
    /// and reports `Lost`.
    fn commit_pending(&mut self) -> Result<TickOutcome, SupervisorError> {
        let Some(pending) = self.active.as_mut().and_then(|a| a.pending.take()) else {
            return Ok(TickOutcome::Waiting);
        };
        let pending = if let PendingWrite::Reported { result, invalid } = &pending {
            match self.report_irreversible(result, *invalid) {
                Ok(mapped) => mapped,
                Err(SupervisorError::Ledger(e)) if ownership_loss(&e) => return self.lose_active(),
                Err(e) => {
                    self.active.as_mut().expect("active").pending = Some(pending);
                    return Err(e);
                }
            }
        } else {
            pending
        };
        // P5-b Accept point: only a `Done` completion is gated, before anything is
        // written. A transient failure to record the decision keeps the pending write
        // and retries next tick with the cached verdict; a lost lease (the holder-guarded
        // append refuses with `StaleLease`, or `AlreadyTerminal`) discards the pending
        // write, cancels the worker and reports `Lost` with no `gate_decision` row.
        let gated = matches!(
            &pending,
            PendingWrite::Complete {
                outcome: Outcome::Done { .. },
                refused: false,
            }
        );
        let pending = if gated {
            match self.gate_point(GatePoint::Accept) {
                Ok(verdict) => self.apply_accept_verdict(pending, verdict),
                Err(SupervisorError::Ledger(e)) if ownership_loss(&e) => {
                    return self.lose_active();
                }
                Err(e) => {
                    self.active.as_mut().expect("active").pending = Some(pending);
                    return Err(e);
                }
            }
        } else {
            pending
        };
        let lease = self.active.as_ref().expect("active").lease.clone();
        let task_id = lease.task_id;
        let written = match &pending {
            PendingWrite::Complete { outcome, .. } | PendingWrite::ResolvedAccept(outcome) => {
                self.ledger.complete(&lease, outcome.clone())
            }
            PendingWrite::RequeueStopped => self.ledger.requeue_stopped(&lease),
            PendingWrite::Block { reason, .. } => self.ledger.block(&lease, reason),
            PendingWrite::BlockWithResult {
                reason,
                result_json,
            } => self.ledger.block_with_result(&lease, reason, result_json),
            PendingWrite::Reported { .. } => unreachable!("report already resolved"),
        };
        match written {
            Ok(()) => {
                let active = self.active.take().expect("active");
                if let Some(obs) = active.end_observation {
                    self.queue_budget_observation(obs);
                }
                Ok(match pending {
                    PendingWrite::Complete { refused: true, .. } => TickOutcome::Refused(task_id),
                    PendingWrite::ResolvedAccept(Outcome::Failed { .. }) => {
                        TickOutcome::Refused(task_id)
                    }
                    PendingWrite::Complete { refused: false, .. }
                    | PendingWrite::ResolvedAccept(_) => TickOutcome::Completed(task_id),
                    PendingWrite::RequeueStopped => TickOutcome::Requeued(task_id),
                    PendingWrite::Block { lost: true, .. } => TickOutcome::Lost(task_id),
                    PendingWrite::Block { lost: false, .. }
                    | PendingWrite::BlockWithResult { .. } => TickOutcome::Blocked(task_id),
                    PendingWrite::Reported { .. } => unreachable!("report already resolved"),
                })
            }
            Err(e) if ownership_loss(&e) => self.lose_active(),
            Err(e) => {
                let active = self.active.as_mut().expect("active");
                active.pending = Some(pending);
                Err(SupervisorError::Ledger(e))
            }
        }
    }

    /// The lease of the active dispatch is lost before any worker was dispatched: drop it
    /// and report `Lost` (the grant is released with it).
    fn drop_undispatched(&mut self, task_id: i64) -> Result<TickOutcome, SupervisorError> {
        self.active = None;
        Ok(TickOutcome::Lost(task_id))
    }

    /// A completion is saved atomically with its Accept block. Re-leasing
    /// that block resolves the saved result, never dispatches or asks the gates again.
    fn resume_retained_accept(
        &mut self,
        lease: &Lease,
    ) -> Result<Option<TickOutcome>, SupervisorError> {
        let task_id = lease.task_id;
        let Some(row) = self.ledger.task(task_id).map_err(SupervisorError::Ledger)? else {
            return Ok(None);
        };
        let Some(("accept", original)) = row.reason.as_deref().and_then(parse_gate_block_reason)
        else {
            return Ok(None);
        };
        let rows = self
            .ledger
            .events_for(task_id, EventKind::GateDecision)
            .map_err(SupervisorError::Ledger)?;
        let retained = rows.iter().any(|row| {
            serde_json::from_str::<serde_json::Value>(&row.payload_json).is_ok_and(|p| {
                p["point"] == "accept"
                    && p["dispatch_id"] == original
                    && p["decision"] == "need_human"
                    && p["human"] != true
                    && p["retained_result"] == true
            })
        });
        if !retained {
            return Ok(None);
        }
        let Some(result_json) = row.result_json else {
            return self
                .refuse_active("retained_accept_result_missing".into())
                .map(Some);
        };
        let Some((verdict, human_id)) =
            self.lookup_human_verdict(task_id, GatePoint::Accept, Some(original))?
        else {
            self.active.as_mut().expect("active").pending = Some(PendingWrite::BlockWithResult {
                reason: format!("awaiting_approval:gate:accept:{original}"),
                result_json,
            });
            return self.commit_pending().map(Some);
        };
        // #240: resolving a saved result gives the attempt back (`start_resolution`). `Active`
        // takes the new lease before any later fallible step, so a retry and `commit_pending`
        // still hold the row.
        let lease = match self.ledger.start_resolution(lease) {
            Ok(held) => {
                self.active.as_mut().expect("active").lease = held.clone();
                held
            }
            Err(LedgerError::InvalidTransition {
                from: TaskStatus::Running,
                ..
            }) => lease.clone(),
            Err(e) => return Err(SupervisorError::Ledger(e)),
        };
        let (decision, reason) = match &verdict.decision {
            GateDecision::Allow => ("allow", ""),
            GateDecision::Deny(reason) => ("deny", reason.as_str()),
            GateDecision::NeedHuman(_) => unreachable!("human verdict"),
        };
        // A retry under another lease can finish this same result after the decision
        // append committed. The stable key does not grant authority for any other result.
        let payload = serde_json::json!({
            "point": "accept", "decision": decision, "reason": reason, "by": verdict.by,
            "task_id": task_id, "dispatch_id": original, "retained_accept_dispatch_id": original,
            "consumed_human_event": human_id,
        });
        self.ledger
            .append_event_held(
                &lease,
                EventKind::GateDecision,
                &payload.to_string(),
                Some(original),
                &format!("gate:accept_result:{original}"),
                &self.cfg.owner,
            )
            .map_err(SupervisorError::Ledger)?;
        let outcome = if decision == "allow" {
            Outcome::Done { result_json }
        } else {
            Outcome::Failed {
                reason: format!("gate_denied:{reason}"),
                result_json: Some(result_json),
            }
        };
        self.active.as_mut().expect("active").pending = Some(PendingWrite::ResolvedAccept(outcome));
        self.commit_pending().map(Some)
    }

    /// The newest unconsumed human verdict for `(task_id, point)`, if any.
    ///
    /// A human verdict is a `gate_decision` row whose payload has `human: true`; it is
    /// consumed by any supervisor `gate_decision` row whose payload names its id in
    /// `consumed_human_event`. Malformed rows are ignored; a malformed decision on an
    /// otherwise matching human event fails closed as a Deny.
    ///
    /// Allows must name the latest block overall (the latest Irreversible block for that
    /// point) and be backed by a supervisor ask. Denies at the latest gate block still
    /// veto across points. An Allow already recorded for a retained Accept result may
    /// finish only that same result.
    /// An irreversible Allow becomes a grant for a later process, not a report-time verdict.
    fn human_verdict(
        &self,
        task_id: i64,
        point: GatePoint,
    ) -> Result<Option<(Verdict, i64)>, SupervisorError> {
        self.lookup_human_verdict(task_id, point, None)
    }

    fn lookup_human_verdict(
        &self,
        task_id: i64,
        point: GatePoint,
        retained_accept: Option<&str>,
    ) -> Result<Option<(Verdict, i64)>, SupervisorError> {
        let rows = self
            .ledger
            .events_for(task_id, EventKind::GateDecision)
            .map_err(SupervisorError::Ledger)?;
        let parsed: Vec<(i64, Option<serde_json::Value>)> = rows
            .iter()
            .map(|row| {
                let payload = serde_json::from_str::<serde_json::Value>(&row.payload_json)
                    .ok()
                    .filter(serde_json::Value::is_object);
                (row.id, payload)
            })
            .collect();
        // Fast path (#186): a human verdict needs a `gate_decision` row with `human: true`;
        // without one the answer is `Ok(None)` whatever the history holds, so the full event
        // history is not read at all.
        let has_human = parsed.iter().any(|(_, payload)| {
            payload
                .as_ref()
                .and_then(|p| p.get("human").and_then(serde_json::Value::as_bool))
                == Some(true)
        });
        if !has_human {
            return Ok(None);
        }
        let history = self
            .ledger
            .events(task_id)
            .map_err(SupervisorError::Ledger)?;
        // Retry preserves audit events, not the authority of requests from an earlier cycle.
        let cycle_start = cycle_start_id(&history);
        let cycle: Vec<&EventRow> = history
            .iter()
            .filter(|e| cycle_start.is_none_or(|start| e.id > start))
            .collect();
        let token = point_token(point);
        let mut blocks = cycle
            .iter()
            .rev()
            .filter(|e| e.kind.is_none() && e.to_status == TaskStatus::Blocked)
            .filter_map(|e| e.detail.as_deref().and_then(parse_gate_block_reason));
        let latest = blocks.next();
        let own = if point == GatePoint::Irreversible {
            latest.into_iter().chain(blocks).find(|(p, _)| *p == token)
        } else {
            latest.filter(|(p, _)| *p == token)
        };
        // A block must have been asked for by a supervisor, not a human event.
        let asked = |(point, dispatch): (&str, &str)| {
            parsed.iter().any(|(_, payload)| {
                payload.as_ref().is_some_and(|p| {
                    p["human"] != true
                        && p["decision"] == "need_human"
                        && p["point"] == point
                        && p["dispatch_id"] == dispatch
                })
            })
        };
        let deny_dispatch = latest.filter(|&block| asked(block)).map(|(_, d)| d);
        let allow_dispatch = own
            .filter(|&block| asked(block))
            .map(|(_, d)| d)
            .filter(|d| retained_accept.is_none_or(|original| original == *d));
        let consumed: HashSet<i64> = parsed
            .iter()
            .filter_map(|(_, payload)| {
                let p = payload.as_ref()?;
                if retained_accept
                    .is_some_and(|original| p["retained_accept_dispatch_id"] == original)
                    && p["human"] != true
                    && p["point"] == "accept"
                    && p["decision"] == "allow"
                {
                    return None;
                }
                p["consumed_human_event"].as_i64()
            })
            .collect();
        let mut allow: Option<(Verdict, i64)> = None;
        for (id, payload) in parsed.iter().rev() {
            let Some(payload) = payload else { continue };
            if payload.get("human").and_then(serde_json::Value::as_bool) != Some(true) {
                continue;
            }
            let dispatch = payload["approves_dispatch_id"].as_str();
            if dispatch.is_none() || (dispatch != allow_dispatch && dispatch != deny_dispatch) {
                continue;
            }
            let reason = sanitize_reason(
                payload
                    .get("reason")
                    .and_then(serde_json::Value::as_str)
                    .unwrap_or(""),
            );
            let by = payload
                .get("by")
                .and_then(serde_json::Value::as_str)
                .map(sanitize_reason)
                .filter(|by| !by.trim().is_empty())
                .unwrap_or_else(|| "human".to_owned());
            let decision = match payload.get("decision").and_then(serde_json::Value::as_str) {
                Some("allow") => GateDecision::Allow,
                Some("deny") => GateDecision::Deny(sanitize_reason(&format!("human:{reason}"))),
                _ => GateDecision::Deny(sanitize_reason("human:malformed")),
            };
            if matches!(decision, GateDecision::Allow) {
                // Only an Allow is one-shot; a Deny applies on every lease.
                if dispatch != allow_dispatch || consumed.contains(id) {
                    continue;
                }
                if payload.get("point").and_then(serde_json::Value::as_str) == Some(token)
                    && allow.is_none()
                {
                    allow = Some((Verdict { decision, by }, *id));
                }
                continue;
            }
            if dispatch == deny_dispatch {
                return Ok(Some((Verdict { decision, by }, *id)));
            }
        }
        Ok(allow)
    }

    fn irreversible_grant(
        &self,
        task_id: i64,
    ) -> Result<Option<(IrreversibleGrant, i64, String)>, SupervisorError> {
        let Some((
            Verdict {
                decision: GateDecision::Allow,
                ..
            },
            event_id,
        )) = self.human_verdict(task_id, GatePoint::Irreversible)?
        else {
            return Ok(None);
        };
        let rows = self
            .ledger
            .events_for(task_id, EventKind::GateDecision)
            .map_err(SupervisorError::Ledger)?;
        let payloads: Vec<serde_json::Value> = rows
            .iter()
            .filter_map(|row| serde_json::from_str(&row.payload_json).ok())
            .collect();
        let Some(human) = rows
            .iter()
            .find(|row| row.id == event_id)
            .and_then(|row| serde_json::from_str::<serde_json::Value>(&row.payload_json).ok())
        else {
            return Ok(None);
        };
        let Some(request) = payloads.iter().rev().find(|p| {
            p["point"] == "irreversible"
                && p["decision"] == "need_human"
                && p["human"] != true
                && p["dispatch_id"] == human["approves_dispatch_id"]
        }) else {
            return Ok(None);
        };
        let call_id = self.active.as_ref().expect("active").job.call_id();
        use sha2::{Digest, Sha256};
        let grant = (|| {
            let digest = request["command_sha256"].as_str()?;
            let command = request["command"].as_str()?;
            let tool = request["tool"].as_str()?;
            let action = request["action"].as_str()?;
            let approved = human["approves_dispatch_id"].as_str()?.to_owned();
            (request["approvable"] == true
                && tool == "bash"
                && request["action"] == human["action"]
                && request["tool"] == human["tool"]
                && request["command_sha256"] == human["command_sha256"]
                && digest == format!("{:x}", Sha256::digest(command.as_bytes())))
            .then(|| {
                (
                    IrreversibleGrant {
                        v: 1,
                        call_id,
                        tool: tool.into(),
                        action: action.into(),
                        sha256: digest.into(),
                    },
                    event_id,
                    approved,
                )
            })
        })();
        Ok(grant)
    }

    fn report_irreversible(
        &mut self,
        result: &WorkerResult,
        invalid: bool,
    ) -> Result<PendingWrite, SupervisorError> {
        let active = self.active.as_ref().expect("active");
        let dispatch = active.job.dispatch_id.as_str().to_owned();
        let task_id = active.job.task_id;
        let limit = if result.irreversible_requests.is_empty() {
            false
        } else {
            let held: Vec<i64> = self
                .ledger
                .events_for(task_id, EventKind::GateDecision)
                .map_err(SupervisorError::Ledger)?
                .into_iter()
                .filter(|row| {
                    serde_json::from_str::<serde_json::Value>(&row.payload_json).is_ok_and(|p| {
                        p["point"] == "irreversible"
                            && p["decision"] == "need_human"
                            // Exclude the current dispatch if its event committed on an earlier tick.
                            && p["dispatch_id"] != dispatch
                    })
                })
                .map(|row| row.id)
                .collect();
            if held.len() < 3 {
                false
            } else {
                // Retry preserves audit events, not the authority of requests from an earlier cycle.
                let history = self
                    .ledger
                    .events(task_id)
                    .map_err(SupervisorError::Ledger)?;
                let cycle_start = cycle_start_id(&history);
                held.iter()
                    .filter(|id| cycle_start.is_none_or(|start| **id > start))
                    .count()
                    >= 3
            }
        };
        let request = result.irreversible_requests.first();
        let verdict = self.record_gate(GatePoint::Irreversible, request, invalid, limit)?;
        if request.is_none() {
            return Ok(pending_from_result(result.clone()));
        }
        let result_json = result_json(result);
        let reason = if limit {
            "irreversible_block_limit".into()
        } else if let GateDecision::Deny(reason) = verdict.decision {
            format!("gate_denied:irreversible:{reason}")
        } else {
            return Ok(PendingWrite::BlockWithResult {
                reason: format!("awaiting_approval:gate:irreversible:{dispatch}"),
                result_json,
            });
        };
        Ok(PendingWrite::Complete {
            outcome: Outcome::Failed {
                reason,
                result_json: Some(result_json),
            },
            refused: false,
        })
    }

    /// Evaluate the gate at `point` for the active dispatch (or reuse its cached verdict)
    /// and record one `gate_decision` ledger event keyed `gate:<point>:<dispatch_id>`.
    ///
    /// At the Dispatch and Accept points a human verdict event for this task and point is
    /// consumed once (its id recorded as `consumed_human_event`) in place of asking the
    /// gates. The verdict is cached before the append, so a transient append failure is
    /// retried next tick without asking the gates again or losing the consumed event id.
    /// The append is holder-guarded (`Ledger::append_event_held`): a stale owner writes
    /// no row and the caller gets `SupervisorError::Ledger(StaleLease)` (or
    /// `AlreadyTerminal`) — the Dispatch caller drops the undispatched attempt
    /// (`drop_undispatched`), the Accept caller cancels the worker and reports `Lost`
    /// (`lose_active`). `Appended::Duplicate` is an idempotent retry; any other error is
    /// returned as [`SupervisorError::Ledger`].
    fn gate_point(&mut self, point: GatePoint) -> Result<Verdict, SupervisorError> {
        self.record_gate(point, None, false, false)
    }

    fn record_gate(
        &mut self,
        point: GatePoint,
        request: Option<&IrreversibleRequest>,
        invalid: bool,
        limit: bool,
    ) -> Result<Verdict, SupervisorError> {
        use sha2::{Digest, Sha256};
        let (task_id, dispatch_id, action) = {
            let active = self.active.as_ref().expect("active");
            (
                active.job.task_id,
                active.job.dispatch_id.as_str().to_owned(),
                point_token(point),
            )
        };
        let cached = {
            let active = self.active.as_ref().expect("active");
            match point {
                GatePoint::Dispatch => active.gate_dispatch.clone(),
                GatePoint::Accept => active.gate_accept.clone(),
                GatePoint::Irreversible => active.gate_irreversible.clone(),
            }
        };
        let (verdict, consumed_human_event) = match cached {
            Some(cache) => (cache.verdict, cache.consumed_human_event),
            None => {
                let human = match point {
                    GatePoint::Accept => {
                        self.lookup_human_verdict(task_id, point, Some(&dispatch_id))?
                    }
                    GatePoint::Dispatch => self.human_verdict(task_id, point)?,
                    GatePoint::Irreversible => None,
                };
                let (verdict, consumed) = match human {
                    Some((verdict, event_id)) => (verdict, Some(event_id)),
                    None => {
                        let ctx = GateCtx {
                            point,
                            task_id: Some(task_id),
                            dispatch_id: Some(dispatch_id.as_str()),
                            action: request.map_or(action, |r| r.action.as_str()),
                            chain: &[],
                        };
                        (
                            if point == GatePoint::Irreversible && request.is_none() {
                                Verdict {
                                    decision: GateDecision::Allow,
                                    by: "supervisor".into(),
                                }
                            } else {
                                self.gate.decide(&ctx)
                            },
                            None,
                        )
                    }
                };
                let active = self.active.as_mut().expect("active");
                let cache = GateCache {
                    verdict: verdict.clone(),
                    consumed_human_event: consumed,
                };
                match point {
                    GatePoint::Dispatch => active.gate_dispatch = Some(cache),
                    GatePoint::Accept => active.gate_accept = Some(cache),
                    GatePoint::Irreversible => active.gate_irreversible = Some(cache),
                }
                (verdict, consumed)
            }
        };
        let (decision, reason) = match &verdict.decision {
            GateDecision::Allow => ("allow", ""),
            GateDecision::NeedHuman(reason) => ("need_human", reason.as_str()),
            GateDecision::Deny(reason) => ("deny", reason.as_str()),
        };
        let mut payload = serde_json::json!({
            "point": action,
            "decision": decision,
            "reason": reason,
            "by": verdict.by.clone(),
            "dispatch_id": dispatch_id.as_str(),
            "task_id": task_id,
            "chain": [],
        });
        if point == GatePoint::Accept && decision == "need_human" {
            payload["retained_result"] = serde_json::Value::Bool(true);
        }
        if let Some(event_id) = consumed_human_event {
            payload["consumed_human_event"] = serde_json::Value::from(event_id);
        }
        if let Some(request) = request {
            payload["tool"] = serde_json::json!(request.tool);
            payload["action"] = serde_json::json!(request.action);
            payload["command"] = serde_json::json!(request.command);
            payload["approvable"] = serde_json::json!(request.approvable);
            payload["unapprovable_reason"] = serde_json::json!(request.unapprovable_reason);
            if request.approvable {
                payload["command_sha256"] =
                    serde_json::json!(format!("{:x}", Sha256::digest(request.command.as_bytes())));
            }
            payload["gate_decision"] = serde_json::json!(decision);
            if limit {
                payload["decision"] = serde_json::json!("deny");
                payload["reason"] = serde_json::json!("irreversible_block_limit");
            } else if decision != "deny" {
                payload["decision"] = serde_json::json!("need_human");
            }
        }
        if invalid {
            payload["invalid_irreversible_request"] = serde_json::json!(true);
            if request.is_none() {
                payload["decision"] = serde_json::json!("ignored");
            }
        }
        let payload = payload.to_string();
        let key = format!("gate:{action}:{dispatch_id}");
        let lease = self.active.as_ref().expect("active").lease.clone();
        self.ledger
            .append_event_held(
                &lease,
                EventKind::GateDecision,
                &payload,
                Some(dispatch_id.as_str()),
                &key,
                &self.cfg.owner,
            )
            .map_err(SupervisorError::Ledger)?;
        Ok(verdict)
    }

    /// Map the Accept verdict onto a pending `Done` completion: `Allow` leaves it as is,
    /// `Deny(r)` turns it into `Failed { reason: "gate_denied:<r>" }` keeping the original
    /// `result_json`, and `NeedHuman` blocks the task until a human approves.
    fn apply_accept_verdict(&self, pending: PendingWrite, verdict: Verdict) -> PendingWrite {
        let json = match &pending {
            PendingWrite::Complete {
                outcome: Outcome::Done { result_json },
                ..
            } => result_json.clone(),
            _ => return pending,
        };
        match verdict.decision {
            GateDecision::Allow => pending,
            GateDecision::Deny(reason) => PendingWrite::Complete {
                outcome: Outcome::Failed {
                    reason: format!("gate_denied:{reason}"),
                    result_json: Some(json),
                },
                refused: false,
            },
            GateDecision::NeedHuman(_) => {
                let job = &self.active.as_ref().expect("active").job;
                let reason = format!("awaiting_approval:gate:accept:{}", job.dispatch_id);
                PendingWrite::BlockWithResult {
                    reason,
                    result_json: json,
                }
            }
        }
    }

    /// Ownership loss (invariant L.3/L.4): drop the active dispatch, discarding any result,
    /// and cancel its worker on this first check that detected the loss. A cancel failure
    /// is returned after the dispatch was dropped.
    fn lose_active(&mut self) -> Result<TickOutcome, SupervisorError> {
        let Some(active) = self.active.take() else {
            return Ok(TickOutcome::Waiting);
        };
        let task_id = active.lease.task_id;
        if let Stage::Running { handle, .. } = active.stage {
            if let Err(e) = self.worker.cancel(&handle) {
                return Err(SupervisorError::Worker(e));
            }
        }
        Ok(TickOutcome::Lost(task_id))
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::capability::{Capabilities, Enforces, PolicyLevel};
    use crate::gate::{Gate, GateCtx, GateDecision, GateError, GatePoint};
    use crate::worker::{FakeCadence, FakeCall, FakeDispatch, FakeWorker};
    use chela_context::ledger::{
        self, canonical_cwd, LedgerClock, LedgerErrorKind, NewTask, TaskStatus,
    };
    use chela_context::store::{ensure_schema, StoreErrorKind};
    use chela_context::worker_result::{CostSummary, WORKER_RESULT_SCHEMA};
    use chela_context::WorkerStatus;
    use rusqlite::Connection;
    use std::collections::BTreeSet;
    use std::path::{Path, PathBuf};
    use std::sync::atomic::{AtomicI64, AtomicUsize, Ordering};
    use std::sync::{Arc, Mutex};
    use tempfile::TempDir;

    const HB: i64 = 30_000;
    const TTL: i64 = 120_000;
    const ALIVE: Liveness = Liveness::Alive { progressed: true };

    /// The kernel's own ledger clock for these tests (the ledger's `FakeClock` is private).
    struct TestClock(AtomicI64);

    impl TestClock {
        fn new(ms: i64) -> Self {
            Self(AtomicI64::new(ms))
        }
        fn advance(&self, ms: i64) {
            self.0.fetch_add(ms, Ordering::SeqCst);
        }
    }

    impl LedgerClock for TestClock {
        fn now_ms(&self) -> Result<i64, LedgerError> {
            Ok(self.0.load(Ordering::SeqCst))
        }
    }

    fn db_file(dir: &TempDir, name: &str) -> PathBuf {
        dir.path().join(format!("{name}.db"))
    }

    fn open(path: &Path) -> Connection {
        let db = Connection::open(path).expect("open db");
        ensure_schema(&db).expect("schema");
        db
    }

    fn cwd_for(dir: &TempDir) -> String {
        let sub = dir.path().join("work");
        std::fs::create_dir_all(&sub).expect("work dir");
        canonical_cwd(&sub)
            .expect("canonical cwd")
            .as_str()
            .to_owned()
    }

    fn caps() -> Capabilities {
        Capabilities {
            tools: BTreeSet::from(["bash".to_owned(), "read_file".to_owned()]),
            policy: PolicyLevel::AllowAll,
            policy_explicit: true,
            profile: None,
            trusted_paths: Vec::new(),
            task_state_root: None,
            ping_reply_root: None,
            sandbox: None,
            gh_flags: Vec::new(),
            tmux_flags: Vec::new(),
            approval_tools: BTreeSet::new(),
            attended: false,
            subscription_auth: false,
            session_id: None,
        }
    }

    fn ceiling() -> Ceiling {
        Ceiling::new(caps(), |s| s.to_owned())
    }

    /// A ceiling whose budget is wired but `Uncapped` (no task cap): `needs().budget` is false,
    /// so the fixed order reaches `tools`/`paths` in the refusal tests.
    fn uncapped_guard() -> Arc<chela_context::paid_budget::TaskGuard> {
        use chela_context::paid_budget::{BudgetLedger, TaskGuard};
        let ledger = BudgetLedger::new(
            PathBuf::from("/nonexistent/chela-kernel-budget.db"),
            1_000_000,
        );
        Arc::new(TaskGuard::new(ledger, None, None))
    }

    fn uncapped_ceiling() -> Ceiling {
        ceiling().with_budget(uncapped_guard(), 0.5).0
    }

    fn cfg_with(cwd: &str, queue: &str, owner: &str, ttl: i64, hb: i64) -> SupervisorConfig {
        SupervisorConfig {
            cwd: cwd.to_owned(),
            queue: queue.to_owned(),
            owner: owner.to_owned(),
            lease_ttl_ms: ttl,
            heartbeat_every_ms: hb,
        }
    }

    fn cfg(cwd: &str, queue: &str) -> SupervisorConfig {
        cfg_with(cwd, queue, "sup-1", TTL, HB)
    }

    fn submit(
        db: &mut Connection,
        clock: &TestClock,
        cwd: &str,
        queue: &str,
        spec_json: &str,
        max_attempts: u32,
    ) -> i64 {
        Ledger::new(db, clock)
            .submit(
                &NewTask {
                    cwd: cwd.to_owned(),
                    queue: queue.to_owned(),
                    dedupe_key: None,
                    batch_id: None,
                    spec_json: spec_json.to_owned(),
                    max_attempts,
                },
                "submitter",
            )
            .expect("submit")
            .id
    }

    fn result(status: WorkerStatus, exit_reason: &str, summary: &str) -> WorkerResult {
        WorkerResult {
            schema: WORKER_RESULT_SCHEMA,
            task_id: "task".into(),
            session_id: None,
            status,
            exit_reason: exit_reason.into(),
            exit_code: 0,
            summary: summary.into(),
            artifacts: Vec::new(),
            decisions: Vec::new(),
            irreversible_requests: Vec::new(),
            pending: Vec::new(),
            git: None,
            chain_depth: 0,
            context_pct_at_exit: 0,
            cost: CostSummary::ZERO,
            duration_secs: 0.0,
            truncated: false,
            persisted: false,
        }
    }

    /// Insert a queued row whose `spec_json` is not valid JSON: `Ledger::submit` refuses
    /// such a spec, so a tampered/legacy row is planted directly (the lease path reads the
    /// stored spec, and the supervisor must refuse it as `bad_spec`).
    fn submit_bad_spec(db: &mut Connection, clock: &TestClock, cwd: &str, spec_json: &str) -> i64 {
        let now = clock.now_ms().unwrap();
        db.execute(
            "INSERT INTO ledger_tasks (cwd, queue, spec_json, status, attempt, max_attempts, \
             created_ms, updated_ms) VALUES (?1, 'q', ?2, 'queued', 0, 3, ?3, ?3)",
            rusqlite::params![cwd, spec_json, now],
        )
        .expect("plant bad spec row");
        db.last_insert_rowid()
    }

    fn task_row(db: &Connection, id: i64) -> ledger::TaskRow {
        ledger::get(db, id).expect("get").expect("row exists")
    }

    /// Transition events only (typed facts like `dispatch_started` are excluded).
    fn transitions(events: &[ledger::EventRow]) -> Vec<&'static str> {
        events
            .iter()
            .filter(|e| e.kind.is_none())
            .map(|e| e.to_status.as_str())
            .collect()
    }

    fn terminal_events(events: &[ledger::EventRow]) -> usize {
        events
            .iter()
            .filter(|e| e.kind.is_none() && e.to_status.is_terminal())
            .count()
    }

    fn dispatch_started(events: &[ledger::EventRow]) -> Vec<&ledger::EventRow> {
        events
            .iter()
            .filter(|e| e.kind.as_deref() == Some("dispatch_started"))
            .collect()
    }

    fn count_calls(worker: &FakeWorker, pick: impl Fn(&FakeCall) -> bool) -> usize {
        worker.calls().iter().filter(|c| pick(c)).count()
    }

    fn collects(worker: &FakeWorker) -> usize {
        count_calls(worker, |c| matches!(c, FakeCall::Collect { .. }))
    }

    fn dispatches(worker: &FakeWorker) -> usize {
        count_calls(worker, |c| matches!(c, FakeCall::Dispatch { .. }))
    }

    fn cancels(worker: &FakeWorker) -> usize {
        count_calls(worker, |c| matches!(c, FakeCall::Cancel { .. }))
    }

    fn heartbeats(worker: &FakeWorker) -> usize {
        count_calls(worker, |c| matches!(c, FakeCall::Heartbeat { .. }))
    }

    /// The dispatch ids (in dispatch order) of the dispatches the worker saw for `task_id`,
    /// read from the recorded `Job::call_id` (`ledger-<task_id>-<dispatch_id>`).
    fn dispatch_ids(worker: &FakeWorker, task_id: i64) -> Vec<String> {
        let prefix = format!("{}{task_id}-", crate::LEDGER_CALL_ID_PREFIX);
        worker
            .calls()
            .iter()
            .filter_map(|c| match c {
                FakeCall::Dispatch { call_id } => call_id.strip_prefix(&prefix).map(str::to_owned),
                _ => None,
            })
            .collect()
    }

    fn is_locked(e: &LedgerError) -> bool {
        e.kind() == LedgerErrorKind::Store(StoreErrorKind::Locked)
    }

    fn total(db: &Connection, table: &str) -> i64 {
        db.query_row(&format!("SELECT COUNT(*) FROM {table}"), [], |r| r.get(0))
            .expect("count")
    }

    /// Take the DB's write lock from a second connection, for one call of `f`.
    fn holding_write_lock<T>(path: &Path, f: impl FnOnce() -> T) -> T {
        let locker = Connection::open(path).expect("locker");
        locker.execute_batch("BEGIN IMMEDIATE").expect("lock");
        let out = f();
        locker.execute_batch("ROLLBACK").expect("unlock");
        out
    }

    // ---- P5-b gate test helpers ----

    #[derive(Clone)]
    enum Answer {
        Allow,
        Deny(&'static str),
        NeedHuman(&'static str),
        Panic,
    }

    #[derive(Debug, PartialEq, Eq)]
    struct SeenCtx {
        point: GatePoint,
        task_id: Option<i64>,
        dispatch_id: Option<String>,
        action: String,
        chain_len: usize,
    }

    struct StubGate {
        id: &'static str,
        dispatch: Answer,
        accept: Answer,
        irreversible: Option<Answer>,
        calls: Arc<AtomicUsize>,
        seen: Option<Arc<Mutex<Vec<SeenCtx>>>>,
    }

    impl StubGate {
        fn all(id: &'static str, answer: Answer) -> Self {
            Self {
                id,
                dispatch: answer.clone(),
                accept: answer,
                irreversible: None,
                calls: Arc::new(AtomicUsize::new(0)),
                seen: None,
            }
        }

        fn per_point(id: &'static str, dispatch: Answer, accept: Answer) -> Self {
            Self {
                id,
                dispatch,
                accept,
                irreversible: None,
                calls: Arc::new(AtomicUsize::new(0)),
                seen: None,
            }
        }

        fn counted(self) -> (Self, Arc<AtomicUsize>) {
            let calls = Arc::clone(&self.calls);
            (self, calls)
        }

        fn recording(mut self) -> (Self, Arc<Mutex<Vec<SeenCtx>>>) {
            let seen = Arc::new(Mutex::new(Vec::new()));
            self.seen = Some(Arc::clone(&seen));
            (self, seen)
        }
    }

    impl Gate for StubGate {
        fn id(&self) -> &str {
            self.id
        }

        fn decide(&self, ctx: &GateCtx<'_>) -> Result<GateDecision, GateError> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            if let Some(seen) = &self.seen {
                seen.lock().unwrap().push(SeenCtx {
                    point: ctx.point,
                    task_id: ctx.task_id,
                    dispatch_id: ctx.dispatch_id.map(str::to_owned),
                    action: ctx.action.to_owned(),
                    chain_len: ctx.chain.len(),
                });
            }
            let answer = match ctx.point {
                GatePoint::Accept => &self.accept,
                GatePoint::Dispatch => &self.dispatch,
                GatePoint::Irreversible => self.irreversible.as_ref().unwrap_or(&self.dispatch),
            };
            match answer {
                Answer::Allow => Ok(GateDecision::Allow),
                Answer::Deny(r) => Ok(GateDecision::Deny((*r).to_owned())),
                Answer::NeedHuman(r) => Ok(GateDecision::NeedHuman((*r).to_owned())),
                Answer::Panic => panic!("stub gate panic"),
            }
        }
    }

    fn composed(gates: Vec<StubGate>) -> Composed {
        Composed::new(
            gates
                .into_iter()
                .map(|g| Box::new(g) as Box<dyn Gate>)
                .collect(),
        )
    }

    /// `(idempotency_key, actor, payload_json)` of the `gate_decision` rows for `task_id`.
    fn gate_rows(db: &Connection, task_id: i64) -> Vec<(String, String, String)> {
        let mut stmt = db
            .prepare(
                "SELECT idempotency_key, actor, payload_json FROM ledger_events \
                 WHERE task_id=?1 AND kind='gate_decision' ORDER BY id",
            )
            .expect("prepare gate rows");
        stmt.query_map(rusqlite::params![task_id], |r| {
            Ok((r.get(0)?, r.get(1)?, r.get(2)?))
        })
        .expect("query gate rows")
        .map(|r| r.expect("gate row"))
        .collect()
    }

    fn gate_payloads(db: &Connection, task_id: i64) -> Vec<serde_json::Value> {
        gate_rows(db, task_id)
            .into_iter()
            .map(|(_, _, payload)| serde_json::from_str(&payload).expect("gate payload json"))
            .collect()
    }

    /// Make `Ledger::append_event` fail for a `gate_decision` insert (transient store
    /// error; the event is rolled back with its transaction).
    fn fail_gate_decision(db: &Connection) {
        db.execute_batch(
            "CREATE TRIGGER test_fail_gate_decision BEFORE INSERT ON ledger_events \
             WHEN NEW.kind = 'gate_decision' \
             BEGIN SELECT RAISE(ABORT, 'injected gate_decision failure'); END;",
        )
        .expect("install gate_decision trigger");
    }

    // ---- L1 ----

    #[test]
    fn l1_empty_queue_is_idle_with_no_event() {
        let dir = tempfile::tempdir().unwrap();
        let path = db_file(&dir, "l1");
        let mut db = open(&path);
        let clock = TestClock::new(1_000);
        let cwd = cwd_for(&dir);
        let ceiling = ceiling();
        let cadence = FakeCadence::new(0);
        let mut sup = Supervisor::new(
            Ledger::new(&mut db, &clock),
            &ceiling,
            FakeWorker::new("fake"),
            cfg(&cwd, "q"),
            &cadence,
        )
        .unwrap();
        assert_eq!(sup.tick().unwrap(), TickOutcome::Idle);
        let db2 = open(&path);
        assert_eq!(
            (total(&db2, "ledger_tasks"), total(&db2, "ledger_events")),
            (0, 0)
        );
    }

    // ---- L2 ----

    #[test]
    fn l2_happy_path_leases_runs_renews_twice_and_completes() {
        let dir = tempfile::tempdir().unwrap();
        let path = db_file(&dir, "l2");
        let mut db = open(&path);
        let clock = TestClock::new(1_000);
        let cwd = cwd_for(&dir);
        let id = submit(&mut db, &clock, &cwd, "q", r#"{"prompt":"p"}"#, 3);
        let ceiling = ceiling();
        let cadence = FakeCadence::new(0);
        let worker = FakeWorker::new("fake").script(FakeDispatch::result(
            &[ALIVE, ALIVE, ALIVE],
            result(WorkerStatus::Completed, "done", "ok"),
        ));
        let mut sup = Supervisor::new(
            Ledger::new(&mut db, &clock),
            &ceiling,
            worker,
            cfg(&cwd, "q"),
            &cadence,
        )
        .unwrap();
        assert_eq!(sup.tick().unwrap(), TickOutcome::Dispatched(id));

        // Not due yet: the worker is probed (Alive) but the lease is not renewed.
        let db2 = open(&path);
        let before = task_row(&db2, id);
        assert_eq!(before.status, TaskStatus::Running);
        assert_eq!(sup.tick().unwrap(), TickOutcome::Waiting);
        assert_eq!(task_row(&db2, id).lease_expires_ms, before.lease_expires_ms);

        // Due: renewed twice while Alive.
        for n in 1..=2 {
            cadence.advance(HB as u64);
            clock.advance(10);
            assert_eq!(sup.tick().unwrap(), TickOutcome::Renewed, "renewal {n}");
            assert_eq!(
                task_row(&db2, id).lease_expires_ms,
                Some(clock.now_ms().unwrap() + TTL),
                "renewal {n} extends to now + ttl"
            );
        }

        // Script exhausted -> Exited -> collect once -> complete(Done) -> Completed.
        cadence.advance(HB as u64);
        assert_eq!(sup.tick().unwrap(), TickOutcome::Completed(id));
        let row = task_row(&db2, id);
        assert_eq!(row.status, TaskStatus::Done);
        let stored: WorkerResult =
            serde_json::from_str(row.result_json.as_deref().unwrap()).unwrap();
        assert_eq!(stored.summary, "ok");
        let ev = ledger::events(&db2, id).unwrap();
        assert_eq!(transitions(&ev), ["queued", "leased", "running", "done"]);
        let started = dispatch_started(&ev);
        assert_eq!(started.len(), 1);
        assert_eq!(
            (started[0].attempt, started[0].actor.as_str()),
            (1, "sup-1")
        );
        let payload: String = db2
            .query_row(
                "SELECT payload_json FROM ledger_events WHERE kind='dispatch_started'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        let p: serde_json::Value = serde_json::from_str(&payload).unwrap();
        assert_eq!(p["task_id"], serde_json::json!(id));
        assert_eq!(p["attempt"], serde_json::json!(1));
        assert_eq!(
            p["dispatch_id"].as_str(),
            Some(started[0].dispatch_id.as_deref().unwrap())
        );
        // Probed every tick (Waiting once, two renewals, exit); collected once; dispatched once.
        assert_eq!(heartbeats(&sup.worker), 4);
        assert_eq!(collects(&sup.worker), 1);
        assert_eq!(dispatches(&sup.worker), 1);
        assert_eq!(cancels(&sup.worker), 0);
    }

    #[test]
    fn dispatch_started_records_worker_kind() {
        assert_dispatch_worker(None, "fake");
    }

    #[test]
    fn dispatch_started_records_worker_label() {
        assert_dispatch_worker(Some("exec-claude:review"), "exec-claude:review");
    }

    fn assert_dispatch_worker(label: Option<&str>, expected: &str) {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("db");
        let mut db = open(&path);
        let clock = TestClock::new(1000);
        let cwd = cwd_for(&dir);
        let id = submit(&mut db, &clock, &cwd, "q", "{}", 3);
        let ceiling = ceiling();
        let cadence = FakeCadence::new(0);
        let worker = FakeWorker::new("fake").script(FakeDispatch::result(
            &[],
            result(WorkerStatus::Completed, "done", "ok"),
        ));
        let mut sup = Supervisor::new(
            Ledger::new(&mut db, &clock),
            &ceiling,
            worker,
            cfg(&cwd, "q"),
            &cadence,
        )
        .unwrap();
        if let Some(label) = label {
            sup = sup.with_worker_label(label.into());
        }
        assert_eq!(sup.tick().unwrap(), TickOutcome::Dispatched(id));
        let entries = ledger::events_of_kind(&open(&path), id, EventKind::DispatchStarted).unwrap();
        assert_eq!(entries.len(), 1);
        let p: serde_json::Value = serde_json::from_str(&entries[0].payload_json).unwrap();
        assert_eq!(p["worker"], expected);
    }

    // ---- L3 ----

    #[test]
    fn l3_ceiling_violation_refused_without_dispatch_or_refund() {
        let dir = tempfile::tempdir().unwrap();
        let path = db_file(&dir, "l3");
        let mut db = open(&path);
        let clock = TestClock::new(1_000);
        let cwd = cwd_for(&dir);
        let id = submit(
            &mut db,
            &clock,
            &cwd,
            "q",
            r#"{"caps":{"tools":["write_file"]}}"#,
            3,
        );
        let ceiling = ceiling();
        let cadence = FakeCadence::new(0);
        let mut sup = Supervisor::new(
            Ledger::new(&mut db, &clock),
            &ceiling,
            FakeWorker::new("fake"),
            cfg(&cwd, "q"),
            &cadence,
        )
        .unwrap();
        assert_eq!(sup.tick().unwrap(), TickOutcome::Refused(id));
        let db2 = open(&path);
        let row = task_row(&db2, id);
        assert_eq!((row.status, row.attempt), (TaskStatus::Failed, 1));
        let reason = row.reason.as_deref().unwrap_or("");
        assert!(reason.starts_with("capability_ceiling: "), "{reason}");
        assert!(reason.contains("write_file"), "{reason}");
        assert_eq!(dispatches(&sup.worker), 0, "dispatch must never be called");
        let ev = ledger::events(&db2, id).unwrap();
        assert_eq!(transitions(&ev), ["queued", "leased", "failed"]);
        assert_eq!(terminal_events(&ev), 1);
        assert!(dispatch_started(&ev).is_empty());
        // Not retried: the next tick is idle and the attempt was not refunded.
        assert_eq!(sup.tick().unwrap(), TickOutcome::Idle);
        let after = task_row(&db2, id);
        assert_eq!((after.status, after.attempt), (TaskStatus::Failed, 1));
    }

    // ---- L4 (mutation e: renew when not due / heartbeat before checking Alive) ----

    #[test]
    fn l4_exited_due_tick_and_alive_not_due_never_renew_early() {
        let dir = tempfile::tempdir().unwrap();
        let path = db_file(&dir, "l4");
        let mut db = open(&path);
        let clock = TestClock::new(1_000);
        let cwd = cwd_for(&dir);
        let id = submit(&mut db, &clock, &cwd, "q", "{}", 3);
        let ceiling = ceiling();
        let cadence = FakeCadence::new(0);
        let worker = FakeWorker::new("fake").script(FakeDispatch::result(
            &[ALIVE],
            result(WorkerStatus::Completed, "done", "ok"),
        ));
        let mut sup = Supervisor::new(
            Ledger::new(&mut db, &clock),
            &ceiling,
            worker,
            cfg(&cwd, "q"),
            &cadence,
        )
        .unwrap();
        assert_eq!(sup.tick().unwrap(), TickOutcome::Dispatched(id));
        let db2 = open(&path);

        // Alive, not due: no ledger heartbeat, expiry unchanged.
        let expiry = task_row(&db2, id).lease_expires_ms;
        assert_eq!(sup.tick().unwrap(), TickOutcome::Waiting);
        assert_eq!(task_row(&db2, id).lease_expires_ms, expiry);

        // Exited on a due tick: the completion path is taken and no ledger heartbeat is
        // made first (with the write lock held a first heartbeat would fail Busy before
        // collect). The result is collected once and the write is retried from pending.
        cadence.advance(HB as u64);
        clock.advance(10);
        let err = holding_write_lock(&path, || sup.tick().unwrap_err());
        assert!(
            matches!(&err, SupervisorError::Ledger(e) if is_locked(e)),
            "{err:?}"
        );
        assert_eq!(collects(&sup.worker), 1, "collect ran before the write");
        assert_eq!(task_row(&db2, id).status, TaskStatus::Running);
        // The retry completes with the collected result and does not collect again.
        assert_eq!(sup.tick().unwrap(), TickOutcome::Completed(id));
        assert_eq!(collects(&sup.worker), 1, "the retry never re-collects");
        assert_eq!(task_row(&db2, id).status, TaskStatus::Done);
        assert_eq!(task_row(&db2, id).lease_expires_ms, None);
    }

    // ---- L5 (mutation f: skip cancel on StaleLease) ----

    #[test]
    fn l5_lost_lease_cancels_once_discards_result_and_reports_lost() {
        let dir = tempfile::tempdir().unwrap();
        let path = db_file(&dir, "l5");
        let mut db = open(&path);
        let clock = TestClock::new(1_000);
        let cwd = cwd_for(&dir);
        let id = submit(&mut db, &clock, &cwd, "q", "{}", 3);
        let ceiling = ceiling();
        let cadence = FakeCadence::new(0);
        let worker = FakeWorker::new("fake").script(FakeDispatch::result(
            &[ALIVE, ALIVE],
            result(WorkerStatus::Completed, "done", "late result"),
        ));
        let mut sup = Supervisor::new(
            Ledger::new(&mut db, &clock),
            &ceiling,
            worker,
            cfg(&cwd, "q"),
            &cadence,
        )
        .unwrap();
        assert_eq!(sup.tick().unwrap(), TickOutcome::Dispatched(id));
        let db2 = open(&path);

        // The lease expires; another owner reclaims and re-leases (attempt 2).
        clock.advance(TTL + 1);
        let mut other = open(&path);
        let re = Ledger::new(&mut other, &clock)
            .reclaim_expired(&cwd, "q", "other")
            .unwrap();
        assert_eq!(re.requeued, [id]);
        let other_lease = Ledger::new(&mut other, &clock)
            .lease_next(&cwd, "q", "other", TTL)
            .unwrap()
            .expect("other leases")
            .lease;
        let events_before = ledger::events(&db2, id).unwrap().len();

        // Our due tick: the worker is Alive, so we heartbeat -> StaleLease -> cancel once.
        cadence.advance(HB as u64);
        assert_eq!(sup.tick().unwrap(), TickOutcome::Lost(id));
        assert_eq!(cancels(&sup.worker), 1, "cancel called exactly once");
        assert_eq!(
            collects(&sup.worker),
            0,
            "the result is never collected/written"
        );
        assert!(sup.active.is_none());
        let row = task_row(&db2, id);
        assert_eq!(
            (row.status, row.attempt, row.lease_owner.as_deref()),
            (TaskStatus::Leased, 2, Some("other"))
        );
        assert_eq!(row.lease_token.as_deref(), Some(other_lease.token.as_str()));
        assert_eq!(row.result_json, None);
        assert_eq!(ledger::events(&db2, id).unwrap().len(), events_before);
        // A later idle tick only sweeps its own queue's expired rows; the other lease is live.
        assert_eq!(sup.tick().unwrap(), TickOutcome::Idle);
        assert_eq!(cancels(&sup.worker), 1);
    }

    #[test]
    fn l5_cancel_failure_is_surfaced_and_active_is_dropped_first() {
        let dir = tempfile::tempdir().unwrap();
        let path = db_file(&dir, "l5b");
        let mut db = open(&path);
        let clock = TestClock::new(1_000);
        let cwd = cwd_for(&dir);
        let id = submit(&mut db, &clock, &cwd, "q", "{}", 3);
        let ceiling = ceiling();
        let cadence = FakeCadence::new(0);
        let worker = FakeWorker::new("fake").script(
            FakeDispatch::result(&[ALIVE], result(WorkerStatus::Completed, "done", "never"))
                .cancel_fails(),
        );
        let mut sup = Supervisor::new(
            Ledger::new(&mut db, &clock),
            &ceiling,
            worker,
            cfg(&cwd, "q"),
            &cadence,
        )
        .unwrap();
        assert_eq!(sup.tick().unwrap(), TickOutcome::Dispatched(id));

        clock.advance(TTL + 1);
        let mut other = open(&path);
        let other_lease = {
            let mut l = Ledger::new(&mut other, &clock);
            let _ = l.reclaim_expired(&cwd, "q", "other").unwrap();
            l.lease_next(&cwd, "q", "other", TTL)
                .unwrap()
                .unwrap()
                .lease
        };
        cadence.advance(HB as u64);
        let err = sup.tick().unwrap_err();
        assert!(
            matches!(&err, SupervisorError::Worker(WorkerError::Cancel(r)) if r.contains("fake cancel")),
            "{err:?}"
        );
        assert!(
            err.to_string()
                .starts_with("supervisor worker: cancel failed: "),
            "{err}"
        );
        assert!(
            sup.active.is_none(),
            "Active is dropped despite the cancel failure"
        );
        assert_eq!(cancels(&sup.worker), 1, "cancel was attempted exactly once");
        assert_eq!(collects(&sup.worker), 0);
        let db2 = open(&path);
        let row = task_row(&db2, id);
        assert_eq!(
            (row.status, row.attempt, row.lease_owner.as_deref()),
            (TaskStatus::Leased, 2, Some("other"))
        );
        assert_eq!(row.lease_token.as_deref(), Some(other_lease.token.as_str()));
        assert_eq!(row.result_json, None);
        assert_eq!(sup.tick().unwrap(), TickOutcome::Idle);
        assert_eq!(cancels(&sup.worker), 1, "no second cancel on later ticks");
    }

    #[test]
    fn stopping_cancel_failure_warns_once_per_task_and_keeps_trying() {
        let dir = tempfile::tempdir().unwrap();
        let path = db_file(&dir, "stop-cancel");
        let mut db = open(&path);
        let clock = TestClock::new(1_000);
        let cwd = cwd_for(&dir);
        let id = submit(&mut db, &clock, &cwd, "q", "{}", 3);
        let next = submit(&mut db, &clock, &cwd, "q", "{}", 3);
        let ceiling = ceiling();
        let cadence = FakeCadence::new(0);
        let worker = FakeWorker::new("fake")
            .script(
                FakeDispatch::result(
                    &[ALIVE, ALIVE, ALIVE],
                    result(WorkerStatus::Completed, "done", "first"),
                )
                .cancel_fails(),
            )
            .script(
                FakeDispatch::result(
                    &[ALIVE, ALIVE],
                    result(WorkerStatus::Completed, "done", "second"),
                )
                .cancel_fails(),
            );
        let mut sup = Supervisor::new(
            Ledger::new(&mut db, &clock),
            &ceiling,
            worker,
            cfg(&cwd, "q"),
            &cadence,
        )
        .unwrap();
        assert_eq!(sup.tick().unwrap(), TickOutcome::Dispatched(id));
        let sink = ObservationDiagnostic::default();
        sup.observation_stderr = Some(Box::new(sink.clone()));
        for _ in 0..3 {
            let _ = sup.tick_with_stop(true).unwrap();
        }
        assert_eq!(cancels(&sup.worker), 3, "cancel is attempted every tick");
        let text = String::from_utf8(sink.bytes.borrow().clone()).unwrap();
        assert_eq!(
            text.matches("worker stop request failed").count(),
            1,
            "the failure is printed once per task: {text:?}"
        );
        assert!(text.contains("fake cancel send failed"), "{text:?}");
        // The first task finishes, then the next task reports its own cancel error again.
        assert_eq!(
            sup.tick_with_stop(true).unwrap(),
            TickOutcome::Completed(id)
        );
        assert_eq!(sup.tick().unwrap(), TickOutcome::Dispatched(next));
        let _ = sup.tick_with_stop(true).unwrap();
        let text = String::from_utf8(sink.bytes.borrow().clone()).unwrap();
        assert_eq!(
            text.matches("worker stop request failed").count(),
            2,
            "the next task must report its cancel error again: {text:?}"
        );
        assert_eq!(cancels(&sup.worker), 4);
    }

    // ---- L6 ----

    #[test]
    fn l6_exited_after_lease_lost_discards_result_and_leaves_row() {
        let dir = tempfile::tempdir().unwrap();
        let path = db_file(&dir, "l6");
        let mut db = open(&path);
        let clock = TestClock::new(1_000);
        let cwd = cwd_for(&dir);
        let id = submit(&mut db, &clock, &cwd, "q", "{}", 3);
        let ceiling = ceiling();
        let cadence = FakeCadence::new(0);
        let worker = FakeWorker::new("fake").script(FakeDispatch::result(
            &[],
            result(WorkerStatus::Completed, "done", "ours, too late"),
        ));
        let mut sup = Supervisor::new(
            Ledger::new(&mut db, &clock),
            &ceiling,
            worker,
            cfg(&cwd, "q"),
            &cadence,
        )
        .unwrap();
        assert_eq!(sup.tick().unwrap(), TickOutcome::Dispatched(id));

        clock.advance(TTL + 1);
        let mut other = open(&path);
        {
            let mut l = Ledger::new(&mut other, &clock);
            assert_eq!(
                l.reclaim_expired(&cwd, "q", "other").unwrap().requeued,
                [id]
            );
            let ls = l.lease_next(&cwd, "q", "other", TTL).unwrap().unwrap();
            l.start(&ls.lease).unwrap();
        }
        let before = task_row(&other, id);
        let events_before = ledger::events(&other, id).unwrap();
        let db2 = open(&path);

        // Our worker exited; collect maps to complete(Done), the ledger answers StaleLease,
        // the result is discarded and the other holder's row is untouched.
        assert_eq!(sup.tick().unwrap(), TickOutcome::Lost(id));
        assert_eq!(collects(&sup.worker), 1);
        assert_eq!(cancels(&sup.worker), 1, "cancel after the lost lease");
        assert_eq!(task_row(&db2, id), before);
        assert_eq!(before.status, TaskStatus::Running);
        assert_eq!(
            (before.attempt, before.lease_owner.as_deref()),
            (2, Some("other"))
        );
        assert_eq!(before.result_json, None);
        // P5-b: the accept append is holder-guarded, so the stale owner writes no
        // gate_decision row either; the whole event list is unchanged.
        assert_eq!(
            ledger::events(&db2, id).unwrap(),
            events_before,
            "no event from the stale owner (no accept gate_decision row)"
        );
        assert!(sup.active.is_none());
    }

    #[test]
    fn l6_already_terminal_on_complete_discards_result() {
        let dir = tempfile::tempdir().unwrap();
        let path = db_file(&dir, "l6b");
        let mut db = open(&path);
        let clock = TestClock::new(1_000);
        let cwd = cwd_for(&dir);
        let id = submit(&mut db, &clock, &cwd, "q", "{}", 3);
        let ceiling = ceiling();
        let cadence = FakeCadence::new(0);
        let worker = FakeWorker::new("fake").script(FakeDispatch::result(
            &[],
            result(WorkerStatus::Completed, "done", "ours, discarded"),
        ));
        let mut sup = Supervisor::new(
            Ledger::new(&mut db, &clock),
            &ceiling,
            worker,
            cfg(&cwd, "q"),
            &cadence,
        )
        .unwrap();
        assert_eq!(sup.tick().unwrap(), TickOutcome::Dispatched(id));

        // The operator cancels the running task before our exited worker's write.
        let mut operator = open(&path);
        Ledger::new(&mut operator, &clock)
            .cancel(id, "operator", "operator cancelled")
            .unwrap();
        assert_eq!(sup.tick().unwrap(), TickOutcome::Lost(id));
        assert_eq!(collects(&sup.worker), 1);
        assert_eq!(cancels(&sup.worker), 1);
        let db2 = open(&path);
        let row = task_row(&db2, id);
        assert_eq!(
            (row.status, row.reason.as_deref()),
            (TaskStatus::Cancelled, Some("operator cancelled"))
        );
        assert_eq!(row.result_json, None);
        let ev = ledger::events(&db2, id).unwrap();
        assert_eq!(
            transitions(&ev),
            ["queued", "leased", "running", "cancelled"]
        );
        assert_eq!(terminal_events(&ev), 1);
        assert_eq!(sup.tick().unwrap(), TickOutcome::Idle, "no redispatch");
    }

    // ---- L7 ----

    #[test]
    fn l7_dispatch_error_refuses_with_dispatch_reason_and_one_terminal_event() {
        let dir = tempfile::tempdir().unwrap();
        let path = db_file(&dir, "l7");
        let mut db = open(&path);
        let clock = TestClock::new(1_000);
        let cwd = cwd_for(&dir);
        let id = submit(&mut db, &clock, &cwd, "q", "{}", 3);
        let ceiling = ceiling();
        let cadence = FakeCadence::new(0);
        let worker =
            FakeWorker::new("fake").fail_dispatch(WorkerError::Spawn("exec failed".into()));
        let mut sup = Supervisor::new(
            Ledger::new(&mut db, &clock),
            &ceiling,
            worker,
            cfg(&cwd, "q"),
            &cadence,
        )
        .unwrap();
        assert_eq!(sup.tick().unwrap(), TickOutcome::Refused(id));
        let db2 = open(&path);
        let row = task_row(&db2, id);
        assert_eq!((row.status, row.attempt), (TaskStatus::Failed, 1));
        let reason = row.reason.as_deref().unwrap_or("");
        assert!(reason.starts_with("dispatch: "), "{reason}");
        assert!(reason.contains("exec failed"), "{reason}");
        let ev = ledger::events(&db2, id).unwrap();
        assert_eq!(transitions(&ev), ["queued", "leased", "running", "failed"]);
        assert_eq!(terminal_events(&ev), 1);
        assert_eq!(dispatch_started(&ev).len(), 1, "the dispatch was recorded");
        assert_eq!(dispatches(&sup.worker), 1);
        assert_eq!(collects(&sup.worker), 0);
        assert_eq!(sup.tick().unwrap(), TickOutcome::Idle);
    }

    // ---- L8 (A2: Collected::Lost blocks and reports Lost) ----

    #[test]
    fn l8_worker_lost_without_result_blocks_and_reports_lost() {
        let dir = tempfile::tempdir().unwrap();
        let path = db_file(&dir, "l8");
        let mut db = open(&path);
        let clock = TestClock::new(1_000);
        let cwd = cwd_for(&dir);
        let t1 = submit(&mut db, &clock, &cwd, "q", "{}", 3);
        let t2 = submit(&mut db, &clock, &cwd, "q", "{}", 3);
        let ceiling = ceiling();
        let cadence = FakeCadence::new(0);
        let worker = FakeWorker::new("fake")
            .script(FakeDispatch::lost(&[], "worker crashed"))
            .script(FakeDispatch::lost(&[], ""));
        let mut sup = Supervisor::new(
            Ledger::new(&mut db, &clock),
            &ceiling,
            worker,
            cfg(&cwd, "q"),
            &cadence,
        )
        .unwrap();
        let db2 = open(&path);

        assert_eq!(sup.tick().unwrap(), TickOutcome::Dispatched(t1));
        assert_eq!(sup.tick().unwrap(), TickOutcome::Lost(t1));
        let row = task_row(&db2, t1);
        assert_eq!(
            (row.status, row.attempt, row.reason.as_deref()),
            (TaskStatus::Blocked, 1, Some("worker crashed"))
        );
        let ev = ledger::events(&db2, t1).unwrap();
        assert_eq!(transitions(&ev), ["queued", "leased", "running", "blocked"]);
        assert_eq!(terminal_events(&ev), 0);
        assert_eq!(collects(&sup.worker), 1);

        // An empty reason falls back to `no_result`.
        assert_eq!(sup.tick().unwrap(), TickOutcome::Dispatched(t2));
        assert_eq!(sup.tick().unwrap(), TickOutcome::Lost(t2));
        let row = task_row(&db2, t2);
        assert_eq!(
            (row.status, row.reason.as_deref()),
            (TaskStatus::Blocked, Some("no_result"))
        );
        assert_eq!(collects(&sup.worker), 2);
    }

    // ---- #186 (P5-c1 follow-ups): Lost reasons and human_verdict fast path ----

    /// T1: a worker-supplied `Collected::Lost` reason that poses as a supervisor gate block
    /// is rewritten to `worker_blocked:` before it is stored, so no human verdict can be
    /// aimed at it (fails on main: the Lost path stored the raw prefix).
    #[test]
    fn f186_t1_lost_reason_gate_prefix_rewritten() {
        let dir = tempfile::tempdir().unwrap();
        let path = db_file(&dir, "f186-t1");
        let mut db = open(&path);
        let clock = TestClock::new(1_000);
        let cwd = cwd_for(&dir);
        let id = submit(&mut db, &clock, &cwd, "q", "{}", 3);
        let ceiling = ceiling();
        let cadence = FakeCadence::new(0);
        let worker = FakeWorker::new("fake").script(FakeDispatch::lost(
            &[],
            "awaiting_approval:gate:dispatch:forged",
        ));
        let mut sup = Supervisor::new(
            Ledger::new(&mut db, &clock),
            &ceiling,
            worker,
            cfg(&cwd, "q"),
            &cadence,
        )
        .unwrap();
        let db2 = open(&path);

        assert_eq!(sup.tick().unwrap(), TickOutcome::Dispatched(id));
        assert_eq!(sup.tick().unwrap(), TickOutcome::Lost(id));
        let row = task_row(&db2, id);
        assert_eq!(row.status, TaskStatus::Blocked);
        let reason = row.reason.as_deref().unwrap();
        assert!(reason.starts_with("worker_blocked:"), "{reason}");
        assert!(parse_gate_block_reason(reason).is_none(), "{reason}");
        assert_eq!(
            reason,
            "worker_blocked:awaiting_approval:gate:dispatch:forged"
        );
    }

    /// T2: an ordinary Lost reason passes through unchanged and an empty one falls back to
    /// `no_result` (neither carries the gate prefix).
    #[test]
    fn f186_t2_lost_reason_ordinary_and_empty_unchanged() {
        let dir = tempfile::tempdir().unwrap();
        let path = db_file(&dir, "f186-t2");
        let mut db = open(&path);
        let clock = TestClock::new(1_000);
        let cwd = cwd_for(&dir);
        let t1 = submit(&mut db, &clock, &cwd, "q", "{}", 3);
        let t2 = submit(&mut db, &clock, &cwd, "q", "{}", 3);
        let ceiling = ceiling();
        let cadence = FakeCadence::new(0);
        let worker = FakeWorker::new("fake")
            .script(FakeDispatch::lost(&[], "worker crashed"))
            .script(FakeDispatch::lost(&[], ""));
        let mut sup = Supervisor::new(
            Ledger::new(&mut db, &clock),
            &ceiling,
            worker,
            cfg(&cwd, "q"),
            &cadence,
        )
        .unwrap();
        let db2 = open(&path);

        assert_eq!(sup.tick().unwrap(), TickOutcome::Dispatched(t1));
        assert_eq!(sup.tick().unwrap(), TickOutcome::Lost(t1));
        assert_eq!(task_row(&db2, t1).reason.as_deref(), Some("worker crashed"));
        assert_eq!(sup.tick().unwrap(), TickOutcome::Dispatched(t2));
        assert_eq!(sup.tick().unwrap(), TickOutcome::Lost(t2));
        assert_eq!(task_row(&db2, t2).reason.as_deref(), Some("no_result"));
    }

    /// T3: a task with only supervisor `gate_decision` rows (no human row) returns
    /// `Ok(None)` without reading the full event history (fails on main: `events()` ran
    /// first and returned its error). The ledger has no test hook that makes `events()`
    /// fail while `events_for()` succeeds, so a plain `ledger_events` row (kind NULL, so
    /// `events_for(GateDecision)` skips it) with an unreadable `to_status` stands in for
    /// that failing read.
    #[test]
    fn f186_t3_human_verdict_none_without_human_row() {
        let dir = tempfile::tempdir().unwrap();
        let path = db_file(&dir, "f186-t3");
        let mut db = open(&path);
        let clock = TestClock::new(1_000);
        let cwd = cwd_for(&dir);
        let id = submit(&mut db, &clock, &cwd, "q", "{}", 3);
        let ceiling = ceiling();
        let cadence = FakeCadence::new(0);
        let mut sup = Supervisor::new(
            Ledger::new(&mut db, &clock),
            &ceiling,
            FakeWorker::new("fake"),
            cfg(&cwd, "q"),
            &cadence,
        )
        .unwrap();
        let db2 = open(&path);
        let supervisor_row = serde_json::json!({
            "point": "dispatch",
            "decision": "need_human",
            "reason": "ask",
            "by": "gate",
            "dispatch_id": "d-186",
            "task_id": id,
        })
        .to_string();
        sup.ledger
            .append_event(
                id,
                EventKind::GateDecision,
                &supervisor_row,
                Some("d-186"),
                "gate:dispatch:d-186",
                "supervisor",
            )
            .unwrap();
        db2.execute(
            "INSERT INTO ledger_events (task_id, to_status, attempt, actor, at_ms) \
             VALUES (?1, 'bogus-status', 1, 'worker', 1000)",
            rusqlite::params![id],
        )
        .unwrap();
        assert!(
            sup.ledger.events(id).is_err(),
            "the probe row must make the full history read fail"
        );
        assert!(matches!(
            sup.human_verdict(id, GatePoint::Dispatch),
            Ok(None)
        ));
    }

    // ---- L9 (mutation g: drop the reclaim at tick start) ----

    #[test]
    fn l9_first_tick_reclaims_own_stale_running_row_before_leasing() {
        let dir = tempfile::tempdir().unwrap();
        let path = db_file(&dir, "l9");
        let mut db = open(&path);
        let clock = TestClock::new(1_000);
        let cwd = cwd_for(&dir);
        let id = submit(&mut db, &clock, &cwd, "q", "{}", 2);
        {
            let mut dead = Ledger::new(&mut db, &clock);
            let ls = dead
                .lease_next(&cwd, "q", "dead-supervisor", TTL)
                .unwrap()
                .unwrap();
            assert_eq!(ls.lease.task_id, id);
            dead.start(&ls.lease).unwrap();
        }
        clock.advance(TTL + 1);

        let ceiling = ceiling();
        let cadence = FakeCadence::new(0);
        let worker = FakeWorker::new("fake").script(FakeDispatch::result(
            &[],
            result(WorkerStatus::Completed, "done", "taken over"),
        ));
        let mut sup = Supervisor::new(
            Ledger::new(&mut db, &clock),
            &ceiling,
            worker,
            cfg(&cwd, "q"),
            &cadence,
        )
        .unwrap();
        assert_eq!(sup.tick().unwrap(), TickOutcome::Dispatched(id));
        let db2 = open(&path);
        let row = task_row(&db2, id);
        assert_eq!(
            (row.status, row.attempt, row.lease_owner.as_deref()),
            (TaskStatus::Running, 2, Some("sup-1"))
        );
        let ev = ledger::events(&db2, id).unwrap();
        assert_eq!(
            transitions(&ev),
            ["queued", "leased", "running", "queued", "leased", "running"]
        );
    }

    #[test]
    fn l9_stale_row_at_max_attempts_fails_lease_exhausted() {
        let dir = tempfile::tempdir().unwrap();
        let path = db_file(&dir, "l9b");
        let mut db = open(&path);
        let clock = TestClock::new(1_000);
        let cwd = cwd_for(&dir);
        let id = submit(&mut db, &clock, &cwd, "q", "{}", 1);
        {
            let mut dead = Ledger::new(&mut db, &clock);
            let ls = dead
                .lease_next(&cwd, "q", "dead-supervisor", TTL)
                .unwrap()
                .unwrap();
            dead.start(&ls.lease).unwrap();
        }
        clock.advance(TTL + 1);

        let ceiling = ceiling();
        let cadence = FakeCadence::new(0);
        let mut sup = Supervisor::new(
            Ledger::new(&mut db, &clock),
            &ceiling,
            FakeWorker::new("fake"),
            cfg(&cwd, "q"),
            &cadence,
        )
        .unwrap();
        assert_eq!(sup.tick().unwrap(), TickOutcome::Idle);
        let db2 = open(&path);
        let row = task_row(&db2, id);
        assert_eq!(
            (row.status, row.attempt, row.reason.as_deref()),
            (TaskStatus::Failed, 1, Some("lease_exhausted"))
        );
        let ev = ledger::events(&db2, id).unwrap();
        assert_eq!(transitions(&ev), ["queued", "leased", "running", "failed"]);
    }

    // ---- L10 ----

    #[test]
    fn l10_two_supervisors_on_one_db_complete_each_task_exactly_once() {
        let dir = tempfile::tempdir().unwrap();
        let cwd = cwd_for(&dir);
        let clock = TestClock::new(1_000);
        let ceiling = ceiling();
        for round in 0..100 {
            let path = db_file(&dir, &format!("l10-{round}"));
            let mut db_a = open(&path);
            let mut db_b = open(&path);
            let t1 = submit(&mut db_a, &clock, &cwd, "q", "{}", 3);
            let t2 = submit(&mut db_a, &clock, &cwd, "q", "{}", 3);
            let cadence = FakeCadence::new(0);
            let wa = FakeWorker::new("a")
                .script(FakeDispatch::result(
                    &[],
                    result(WorkerStatus::Completed, "done", "a one"),
                ))
                .script(FakeDispatch::result(
                    &[],
                    result(WorkerStatus::Completed, "done", "a two"),
                ));
            let wb = FakeWorker::new("b")
                .script(FakeDispatch::result(
                    &[],
                    result(WorkerStatus::Completed, "done", "b one"),
                ))
                .script(FakeDispatch::result(
                    &[],
                    result(WorkerStatus::Completed, "done", "b two"),
                ));
            let mut sup_a = Supervisor::new(
                Ledger::new(&mut db_a, &clock),
                &ceiling,
                wa,
                cfg_with(&cwd, "q", "a", TTL, HB),
                &cadence,
            )
            .unwrap();
            let mut sup_b = Supervisor::new(
                Ledger::new(&mut db_b, &clock),
                &ceiling,
                wb,
                cfg_with(&cwd, "q", "b", TTL, HB),
                &cadence,
            )
            .unwrap();
            for _ in 0..8 {
                sup_a.tick().expect("a tick");
                sup_b.tick().expect("b tick");
            }
            let db2 = open(&path);
            for id in [t1, t2] {
                let row = task_row(&db2, id);
                assert_eq!(row.status, TaskStatus::Done, "round {round} task {id}");
                let ev = ledger::events(&db2, id).unwrap();
                assert_eq!(
                    terminal_events(&ev),
                    1,
                    "round {round} task {id}: one terminal transition: {ev:?}"
                );
                assert_eq!(
                    transitions(&ev),
                    ["queued", "leased", "running", "done"],
                    "round {round} task {id}"
                );
                let done = ev.iter().find(|e| e.to_status == TaskStatus::Done).unwrap();
                // The terminal write was made with the lease that held the row (attempt 1).
                assert_eq!(done.attempt, 1, "round {round} task {id}");
                assert_eq!(dispatch_started(&ev).len(), 1, "round {round} task {id}");
                assert!(
                    row.result_json
                        .as_deref()
                        .is_some_and(|j| j.contains("done")),
                    "round {round} task {id}: {row:?}"
                );
            }
            assert_eq!(dispatches(&sup_a.worker) + dispatches(&sup_b.worker), 2);
            assert_eq!(collects(&sup_a.worker) + collects(&sup_b.worker), 2);
            assert_eq!(cancels(&sup_a.worker) + cancels(&sup_b.worker), 0);
        }
    }

    // ---- L11 ----

    #[test]
    fn l11_other_queue_in_same_db_is_never_reclaimed_or_leased() {
        let dir = tempfile::tempdir().unwrap();
        let path = db_file(&dir, "l11");
        let mut db = open(&path);
        let clock = TestClock::new(1_000);
        let cwd = cwd_for(&dir);
        let ours = submit(&mut db, &clock, &cwd, "q", "{}", 3);
        let other_run = submit(&mut db, &clock, &cwd, "other", "{}", 3);
        let other_queued = submit(&mut db, &clock, &cwd, "other", "{}", 3);
        {
            let mut other_sup = Ledger::new(&mut db, &clock);
            let ls = other_sup
                .lease_next(&cwd, "other", "other-sup", TTL)
                .unwrap()
                .unwrap();
            assert_eq!(ls.lease.task_id, other_run);
            other_sup.start(&ls.lease).unwrap();
        }
        clock.advance(TTL + 1);

        let ceiling = ceiling();
        let cadence = FakeCadence::new(0);
        let worker = FakeWorker::new("fake").script(FakeDispatch::result(
            &[],
            result(WorkerStatus::Completed, "done", "ours"),
        ));
        let mut sup = Supervisor::new(
            Ledger::new(&mut db, &clock),
            &ceiling,
            worker,
            cfg(&cwd, "q"),
            &cadence,
        )
        .unwrap();
        let db2 = open(&path);
        let other_ev = ledger::events(&db2, other_run).unwrap();
        let other_queued_ev = ledger::events(&db2, other_queued).unwrap();

        assert_eq!(sup.tick().unwrap(), TickOutcome::Dispatched(ours));
        assert_eq!(sup.tick().unwrap(), TickOutcome::Completed(ours));
        assert_eq!(sup.tick().unwrap(), TickOutcome::Idle);

        let run = task_row(&db2, other_run);
        assert_eq!(
            (run.status, run.attempt, run.lease_owner.as_deref()),
            (TaskStatus::Running, 1, Some("other-sup"))
        );
        let queued = task_row(&db2, other_queued);
        assert_eq!((queued.status, queued.attempt), (TaskStatus::Queued, 0));
        assert_eq!(ledger::events(&db2, other_run).unwrap(), other_ev);
        assert_eq!(ledger::events(&db2, other_queued).unwrap(), other_queued_ev);
        assert_eq!(dispatches(&sup.worker), 1);
    }

    // ---- L12 ----

    #[test]
    fn l12_ttl_below_three_heartbeats_is_a_config_error() {
        let dir = tempfile::tempdir().unwrap();
        let path = db_file(&dir, "l12");
        let mut db = open(&path);
        let clock = TestClock::new(1_000);
        let cwd = cwd_for(&dir);
        let ceiling = ceiling();
        let cadence = FakeCadence::new(0);
        fn try_new(
            db: &mut Connection,
            clock: &TestClock,
            ceiling: &Ceiling,
            cadence: &FakeCadence,
            cfg: SupervisorConfig,
        ) -> Result<(), SupervisorError> {
            Supervisor::new(
                Ledger::new(db, clock),
                ceiling,
                FakeWorker::new("fake"),
                cfg,
                cadence,
            )
            .map(|_sup| ())
        }
        for (ttl, hb, ok) in [
            (3 * HB - 1, HB, false),
            (3 * HB, HB, true),
            (TTL, HB, true),
            (10, 0, false),
            (0, 10, false),
            (-5, HB, false),
        ] {
            let cfg = cfg_with(&cwd, "q", "sup-1", ttl, hb);
            match try_new(&mut db, &clock, &ceiling, &cadence, cfg) {
                Ok(()) => assert!(ok, "ttl={ttl} hb={hb} should have been refused"),
                Err(SupervisorError::Config(msg)) => {
                    assert!(!ok, "ttl={ttl} hb={hb} unexpectedly refused: {msg}");
                    assert!(
                        msg.contains("lease_ttl_ms") || msg.contains("heartbeat_every_ms"),
                        "{msg}"
                    );
                }
                Err(other) => panic!("ttl={ttl} hb={hb}: unexpected error {other:?}"),
            }
        }
        // Empty cwd, queue or owner are config errors too, naming the field (Low 5).
        for (cwd_s, queue_s, owner_s, field) in [
            ("", "q", "sup-1", "cwd"),
            (&cwd[..], "", "sup-1", "queue"),
            (&cwd[..], "q", "", "owner"),
        ] {
            let cfg = cfg_with(cwd_s, queue_s, owner_s, TTL, HB);
            match try_new(&mut db, &clock, &ceiling, &cadence, cfg) {
                Err(SupervisorError::Config(msg)) => {
                    assert!(msg.contains(field), "empty {field}: {msg}")
                }
                Ok(()) => panic!("empty {field} should have been refused"),
                Err(other) => panic!("empty {field}: unexpected error {other:?}"),
            }
        }
    }

    // ---- L13' (mutation h': retry by re-collecting) ----

    #[test]
    fn l13_complete_busy_once_retries_with_the_same_result_and_one_collect() {
        let dir = tempfile::tempdir().unwrap();
        let path = db_file(&dir, "l13");
        let mut db = open(&path);
        let clock = TestClock::new(1_000);
        let cwd = cwd_for(&dir);
        let id = submit(&mut db, &clock, &cwd, "q", "{}", 3);
        let ceiling = ceiling();
        let cadence = FakeCadence::new(0);
        let worker = FakeWorker::new("fake").script(FakeDispatch::result(
            &[],
            result(WorkerStatus::Completed, "done", "kept result"),
        ));
        let mut sup = Supervisor::new(
            Ledger::new(&mut db, &clock),
            &ceiling,
            worker,
            cfg(&cwd, "q"),
            &cadence,
        )
        .unwrap();
        assert_eq!(sup.tick().unwrap(), TickOutcome::Dispatched(id));
        let db2 = open(&path);

        let err = holding_write_lock(&path, || sup.tick().unwrap_err());
        assert!(
            matches!(&err, SupervisorError::Ledger(e) if is_locked(e)),
            "{err:?}"
        );
        assert_eq!(
            collects(&sup.worker),
            1,
            "collect runs before the first write"
        );
        assert!(sup.active.as_ref().unwrap().pending.is_some());
        assert_eq!(task_row(&db2, id).status, TaskStatus::Running);

        assert_eq!(sup.tick().unwrap(), TickOutcome::Completed(id));
        assert_eq!(collects(&sup.worker), 1, "the retry never re-collects");
        let row = task_row(&db2, id);
        assert_eq!(row.status, TaskStatus::Done);
        let stored: WorkerResult =
            serde_json::from_str(row.result_json.as_deref().unwrap()).unwrap();
        assert_eq!(stored.summary, "kept result");
        assert_eq!(
            transitions(&ledger::events(&db2, id).unwrap()),
            ["queued", "leased", "running", "done"]
        );
    }

    // ---- L21 (mutation h': retry by re-collecting) ----

    #[test]
    fn l21_block_busy_once_retries_with_the_same_reason_and_one_collect() {
        let dir = tempfile::tempdir().unwrap();
        let path = db_file(&dir, "l21");
        let mut db = open(&path);
        let clock = TestClock::new(1_000);
        let cwd = cwd_for(&dir);
        let id = submit(&mut db, &clock, &cwd, "q", "{}", 3);
        let ceiling = ceiling();
        let cadence = FakeCadence::new(0);
        let worker = FakeWorker::new("fake").script(FakeDispatch::result(
            &[],
            result(WorkerStatus::Blocked, "awaiting_approval:42", ""),
        ));
        let mut sup = Supervisor::new(
            Ledger::new(&mut db, &clock),
            &ceiling,
            worker,
            cfg(&cwd, "q"),
            &cadence,
        )
        .unwrap();
        assert_eq!(sup.tick().unwrap(), TickOutcome::Dispatched(id));
        let db2 = open(&path);

        let err = holding_write_lock(&path, || sup.tick().unwrap_err());
        assert!(
            matches!(&err, SupervisorError::Ledger(e) if is_locked(e)),
            "{err:?}"
        );
        assert_eq!(collects(&sup.worker), 1);
        assert_eq!(task_row(&db2, id).status, TaskStatus::Running);

        assert_eq!(sup.tick().unwrap(), TickOutcome::Blocked(id));
        assert_eq!(collects(&sup.worker), 1, "the retry never re-collects");
        let row = task_row(&db2, id);
        assert_eq!(
            (row.status, row.attempt, row.reason.as_deref()),
            (TaskStatus::Blocked, 1, Some("awaiting_approval:42"))
        );
        let ev = ledger::events(&db2, id).unwrap();
        assert_eq!(transitions(&ev), ["queued", "leased", "running", "blocked"]);
        assert_eq!(terminal_events(&ev), 0, "no Failed(no_result)");
        assert!(ev.iter().all(|e| e.detail.as_deref() != Some("no_result")));
        let blocked = task_row(&db2, id).reason.clone().unwrap();
        assert!(blocked.starts_with("awaiting_approval:"));
    }

    // ---- L22 ----

    #[test]
    fn l22_operator_cancel_before_retried_block_is_lost_without_redispatch_or_recollect() {
        let dir = tempfile::tempdir().unwrap();
        let path = db_file(&dir, "l22");
        let mut db = open(&path);
        let clock = TestClock::new(1_000);
        let cwd = cwd_for(&dir);
        let id = submit(&mut db, &clock, &cwd, "q", "{}", 3);
        let ceiling = ceiling();
        let cadence = FakeCadence::new(0);
        let worker = FakeWorker::new("fake").script(FakeDispatch::result(
            &[],
            result(WorkerStatus::Blocked, "awaiting_approval:7", ""),
        ));
        let mut sup = Supervisor::new(
            Ledger::new(&mut db, &clock),
            &ceiling,
            worker,
            cfg(&cwd, "q"),
            &cadence,
        )
        .unwrap();
        assert_eq!(sup.tick().unwrap(), TickOutcome::Dispatched(id));
        let db2 = open(&path);

        let err = holding_write_lock(&path, || sup.tick().unwrap_err());
        assert!(
            matches!(&err, SupervisorError::Ledger(e) if is_locked(e)),
            "{err:?}"
        );
        assert_eq!(collects(&sup.worker), 1);

        // The operator cancels before the retried `block` lands.
        let mut operator = open(&path);
        Ledger::new(&mut operator, &clock)
            .cancel(id, "operator", "operator stop")
            .unwrap();

        assert_eq!(sup.tick().unwrap(), TickOutcome::Lost(id));
        let row = task_row(&db2, id);
        assert_eq!(
            (row.status, row.reason.as_deref()),
            (TaskStatus::Cancelled, Some("operator stop"))
        );
        assert_eq!(collects(&sup.worker), 1, "no re-collect");
        assert_eq!(dispatches(&sup.worker), 1, "no redispatch");
        assert_eq!(cancels(&sup.worker), 1);
        let ev = ledger::events(&db2, id).unwrap();
        assert_eq!(
            transitions(&ev),
            ["queued", "leased", "running", "cancelled"]
        );
        assert_eq!(sup.tick().unwrap(), TickOutcome::Idle);
        assert_eq!(dispatches(&sup.worker), 1, "still no redispatch");
    }

    // ---- L23 (mutation l: key Active by (task_id, attempt)) ----

    #[test]
    fn l23_late_answer_from_an_earlier_dispatch_is_dropped() {
        let dir = tempfile::tempdir().unwrap();
        let path = db_file(&dir, "l23");
        let mut db = open(&path);
        let clock = TestClock::new(1_000);
        let cwd = cwd_for(&dir);
        // max_attempts 1: the first lease is at attempt == max, so the block leaves the
        // task blocked at max and unblock returns the attempt: the re-lease reuses (id, 1).
        let id = submit(&mut db, &clock, &cwd, "q", "{}", 1);
        let ceiling = ceiling();
        let cadence = FakeCadence::new(0);
        let proposal = result(WorkerStatus::Blocked, "awaiting_approval:7", "");
        let worker = FakeWorker::new("fake")
            .script(FakeDispatch::result(&[], proposal.clone()))
            .script(FakeDispatch::result(
                &[],
                result(WorkerStatus::Completed, "done", "dispatch two"),
            ));
        let mut sup = Supervisor::new(
            Ledger::new(&mut db, &clock),
            &ceiling,
            worker,
            cfg(&cwd, "q"),
            &cadence,
        )
        .unwrap();
        let db2 = open(&path);

        // Dispatch 1 proposes -> block at attempt == max.
        assert_eq!(sup.tick().unwrap(), TickOutcome::Dispatched(id));
        let job1 = sup.active.as_ref().unwrap().job.clone();
        assert_eq!(sup.tick().unwrap(), TickOutcome::Blocked(id));
        let row1 = task_row(&db2, id);
        assert_eq!(
            (row1.status, row1.attempt, row1.reason.as_deref()),
            (TaskStatus::Blocked, 1, Some("awaiting_approval:7"))
        );
        let d1 = job1.dispatch_id.as_str().to_owned();
        assert_eq!(
            dispatch_ids(&sup.worker, id).as_slice(),
            std::slice::from_ref(&d1)
        );

        // unblock (attempt back to 0, queued) -> re-lease: same attempt 1, new token and
        // new dispatch id.
        let mut operator = open(&path);
        Ledger::new(&mut operator, &clock)
            .unblock(id, "operator")
            .unwrap();
        assert_eq!(sup.tick().unwrap(), TickOutcome::Dispatched(id));
        let ids = dispatch_ids(&sup.worker, id);
        assert_eq!(ids.len(), 2);
        assert_eq!(ids[0], d1);
        let d2 = ids[1].clone();
        assert_ne!(d1, d2, "each lease mints a new dispatch id");
        let job2 = sup.active.as_ref().unwrap().job.clone();
        assert_eq!((job2.task_id, job2.attempt), (id, 1));
        assert_eq!(job2.dispatch_id.as_str(), d2);
        let row2 = task_row(&db2, id);
        assert_eq!((row2.status, row2.attempt), (TaskStatus::Running, 1));

        // A late answer tagged with dispatch 1 arrives: same task, same attempt, other
        // dispatch id. It must be dropped and logged, never written.
        let accepted = sup.accept(&job1, Collected::Result(proposal)).unwrap();
        assert_eq!(accepted, None, "a foreign dispatch's answer is dropped");
        assert!(
            sup.active.as_ref().unwrap().pending.is_none(),
            "nothing is scheduled from the foreign dispatch"
        );
        assert_eq!(task_row(&db2, id).status, TaskStatus::Running);

        // Dispatch 2 completes normally with its own result; one terminal event in total.
        assert_eq!(sup.tick().unwrap(), TickOutcome::Completed(id));
        let row = task_row(&db2, id);
        assert_eq!(row.status, TaskStatus::Done);
        let stored: WorkerResult =
            serde_json::from_str(row.result_json.as_deref().unwrap()).unwrap();
        assert_eq!(stored.summary, "dispatch two");
        let ev = ledger::events(&db2, id).unwrap();
        assert_eq!(terminal_events(&ev), 1);
        let started: Vec<String> = dispatch_started(&ev)
            .into_iter()
            .map(|e| e.dispatch_id.clone().unwrap())
            .collect();
        assert_eq!(started, [d1, d2]);
        assert_eq!(collects(&sup.worker), 2, "collected once per dispatch");
        assert_eq!(dispatches(&sup.worker), 2);
    }

    // ---- A2: AlreadyTaken, NotReady, accept with no active dispatch ----

    #[test]
    fn accept_already_taken_is_treated_as_lost_and_logged() {
        let dir = tempfile::tempdir().unwrap();
        let path = db_file(&dir, "taken");
        let mut db = open(&path);
        let clock = TestClock::new(1_000);
        let cwd = cwd_for(&dir);
        let id = submit(&mut db, &clock, &cwd, "q", "{}", 3);
        let ceiling = ceiling();
        let cadence = FakeCadence::new(0);
        let worker = FakeWorker::new("fake").script(FakeDispatch::result(
            &[],
            result(WorkerStatus::Completed, "done", "never used"),
        ));
        let mut sup = Supervisor::new(
            Ledger::new(&mut db, &clock),
            &ceiling,
            worker,
            cfg(&cwd, "q"),
            &cadence,
        )
        .unwrap();
        assert_eq!(sup.tick().unwrap(), TickOutcome::Dispatched(id));
        let job = sup.active.as_ref().unwrap().job.clone();

        // A second terminal answer for the active dispatch: treated as Lost with reason
        // "already taken"; the task blocks and the worker is not collected again.
        let out = sup.accept(&job, Collected::AlreadyTaken).unwrap();
        assert_eq!(out, Some(TickOutcome::Lost(id)));
        let db2 = open(&path);
        let row = task_row(&db2, id);
        assert_eq!(
            (row.status, row.reason.as_deref()),
            (TaskStatus::Blocked, Some("already taken"))
        );
        assert_eq!(collects(&sup.worker), 0);
        // With no active dispatch any later answer is dropped.
        assert_eq!(
            sup.accept(
                &job,
                Collected::Result(result(WorkerStatus::Completed, "done", "late"))
            )
            .unwrap(),
            None
        );
        assert_eq!(collects(&sup.worker), 0);
    }

    #[test]
    fn accept_not_ready_keeps_the_dispatch_and_writes_nothing() {
        let dir = tempfile::tempdir().unwrap();
        let path = db_file(&dir, "notready");
        let mut db = open(&path);
        let clock = TestClock::new(1_000);
        let cwd = cwd_for(&dir);
        let id = submit(&mut db, &clock, &cwd, "q", "{}", 3);
        let ceiling = ceiling();
        let cadence = FakeCadence::new(0);
        let worker = FakeWorker::new("fake").script(FakeDispatch::result(
            &[],
            result(WorkerStatus::Completed, "done", "ok"),
        ));
        let mut sup = Supervisor::new(
            Ledger::new(&mut db, &clock),
            &ceiling,
            worker,
            cfg(&cwd, "q"),
            &cadence,
        )
        .unwrap();
        assert_eq!(sup.tick().unwrap(), TickOutcome::Dispatched(id));
        let job = sup.active.as_ref().unwrap().job.clone();
        let db2 = open(&path);
        let ev_before = ledger::events(&db2, id).unwrap();

        assert_eq!(
            sup.accept(&job, Collected::NotReady).unwrap(),
            Some(TickOutcome::Waiting)
        );
        assert!(sup.active.as_ref().unwrap().pending.is_none());
        assert_eq!(task_row(&db2, id).status, TaskStatus::Running);
        assert_eq!(ledger::events(&db2, id).unwrap(), ev_before);
        // The dispatch is still alive and later completes normally.
        assert_eq!(sup.tick().unwrap(), TickOutcome::Completed(id));
        assert_eq!(collects(&sup.worker), 1);
    }

    // ---- bad spec / unmodeled caps ----

    #[test]
    fn bad_spec_and_unmodeled_caps_are_refused() {
        let dir = tempfile::tempdir().unwrap();
        let path = db_file(&dir, "spec");
        let mut db = open(&path);
        let clock = TestClock::new(1_000);
        let cwd = cwd_for(&dir);
        let bad = submit_bad_spec(&mut db, &clock, &cwd, "not json");
        let unmodeled = submit(
            &mut db,
            &clock,
            &cwd,
            "q",
            r#"{"caps":{"env":{"A":"B"}}}"#,
            3,
        );
        let ceiling = ceiling();
        let cadence = FakeCadence::new(0);
        let mut sup = Supervisor::new(
            Ledger::new(&mut db, &clock),
            &ceiling,
            FakeWorker::new("fake"),
            cfg(&cwd, "q"),
            &cadence,
        )
        .unwrap();
        let db2 = open(&path);
        assert_eq!(sup.tick().unwrap(), TickOutcome::Refused(bad));
        let row = task_row(&db2, bad);
        assert_eq!(row.status, TaskStatus::Failed);
        assert!(
            row.reason
                .as_deref()
                .unwrap_or("")
                .starts_with("bad_spec: "),
            "{row:?}"
        );
        assert_eq!(sup.tick().unwrap(), TickOutcome::Refused(unmodeled));
        let row = task_row(&db2, unmodeled);
        assert_eq!(row.status, TaskStatus::Failed);
        let reason = row.reason.as_deref().unwrap_or("");
        assert!(reason.starts_with("capability_ceiling: "), "{reason}");
        assert!(reason.contains("env"), "{reason}");
        assert_eq!(dispatches(&sup.worker), 0);
        assert_eq!(sup.tick().unwrap(), TickOutcome::Idle);
    }

    // ---- Important 1: Starting retries re-check lease ownership ----

    /// Make `Ledger::start` fail as a transient store error (SQLITE_ABORT on `leased ->
    /// running`); removed again with [`drop_test_trigger`].
    fn fail_start(db: &Connection) {
        db.execute_batch(
            "CREATE TRIGGER test_fail_start BEFORE UPDATE OF status ON ledger_tasks \
             WHEN NEW.status = 'running' AND OLD.status = 'leased' \
             BEGIN SELECT RAISE(ABORT, 'injected start failure'); END;",
        )
        .expect("install start trigger");
    }

    /// Make `Ledger::append_event` fail for a `dispatch_started` insert (transient store
    /// error; the event is rolled back with its transaction).
    fn fail_dispatch_started(db: &Connection) {
        db.execute_batch(
            "CREATE TRIGGER test_fail_dispatch_started BEFORE INSERT ON ledger_events \
             WHEN NEW.kind = 'dispatch_started' \
             BEGIN SELECT RAISE(ABORT, 'injected append_event failure'); END;",
        )
        .expect("install dispatch_started trigger");
    }

    fn drop_test_trigger(db: &Connection, name: &str) {
        db.execute_batch(&format!("DROP TRIGGER IF EXISTS {name}"))
            .expect("drop trigger");
    }

    fn short_busy_timeout(db: &Connection) {
        db.busy_timeout(std::time::Duration::from_millis(50))
            .expect("busy timeout");
    }

    #[test]
    fn starting_transient_start_error_keeps_active_and_retries_to_dispatch() {
        let dir = tempfile::tempdir().unwrap();
        let path = db_file(&dir, "start-transient");
        let mut db = open(&path);
        let clock = TestClock::new(1_000);
        let cwd = cwd_for(&dir);
        let id = submit(&mut db, &clock, &cwd, "q", "{}", 3);
        let ceiling = ceiling();
        let cadence = FakeCadence::new(0);
        let worker = FakeWorker::new("fake").script(FakeDispatch::result(
            &[],
            result(WorkerStatus::Completed, "done", "ok"),
        ));
        let mut sup = Supervisor::new(
            Ledger::new(&mut db, &clock),
            &ceiling,
            worker,
            cfg(&cwd, "q"),
            &cadence,
        )
        .unwrap();
        let db2 = open(&path);
        fail_start(&db2);

        // The first `start` fails transiently: Active is kept in the Starting stage.
        let err = sup.tick().unwrap_err();
        assert!(matches!(&err, SupervisorError::Ledger(_)), "{err:?}");
        assert!(
            format!("{err:?}").contains("injected start failure"),
            "{err:?}"
        );
        assert!(
            sup.active.is_some(),
            "Active kept after a transient start error"
        );
        let row = task_row(&db2, id);
        assert_eq!(
            (row.status, row.attempt, row.lease_owner.as_deref()),
            (TaskStatus::Leased, 1, Some("sup-1"))
        );
        assert!(row.lease_token.is_some());
        assert_eq!(dispatches(&sup.worker), 0);
        let ev = ledger::events(&db2, id).unwrap();
        assert_eq!(transitions(&ev), ["queued", "leased"]);
        assert!(dispatch_started(&ev).is_empty());

        // Still ours: the retry re-checks ownership (`Ok`), appends the fact and dispatches.
        drop_test_trigger(&db2, "test_fail_start");
        assert_eq!(sup.tick().unwrap(), TickOutcome::Dispatched(id));
        let row = task_row(&db2, id);
        assert_eq!(
            (row.status, row.attempt, row.lease_owner.as_deref()),
            (TaskStatus::Running, 1, Some("sup-1"))
        );
        assert_eq!(dispatches(&sup.worker), 1);
        let ev = ledger::events(&db2, id).unwrap();
        assert_eq!(transitions(&ev), ["queued", "leased", "running"]);
        assert_eq!(dispatch_started(&ev).len(), 1);
        // The dispatched worker exits and completes normally.
        assert_eq!(sup.tick().unwrap(), TickOutcome::Completed(id));
        assert_eq!(task_row(&db2, id).status, TaskStatus::Done);
        assert_eq!(collects(&sup.worker), 1);
    }

    #[test]
    fn starting_retry_after_transient_start_error_drops_when_lease_was_lost() {
        let dir = tempfile::tempdir().unwrap();
        let path = db_file(&dir, "start-lost");
        let mut db = open(&path);
        let clock = TestClock::new(1_000);
        let cwd = cwd_for(&dir);
        let id = submit(&mut db, &clock, &cwd, "q", "{}", 3);
        let ceiling = ceiling();
        let cadence = FakeCadence::new(0);
        let worker = FakeWorker::new("fake").script(FakeDispatch::result(
            &[],
            result(WorkerStatus::Completed, "done", "never"),
        ));
        let mut sup = Supervisor::new(
            Ledger::new(&mut db, &clock),
            &ceiling,
            worker,
            cfg(&cwd, "q"),
            &cadence,
        )
        .unwrap();
        let db2 = open(&path);
        fail_start(&db2);
        let err = sup.tick().unwrap_err();
        assert!(matches!(&err, SupervisorError::Ledger(_)), "{err:?}");
        assert!(sup.active.is_some());
        drop_test_trigger(&db2, "test_fail_start");

        // Lease expires and another owner reclaims, re-leases (attempt 2) and starts it.
        clock.advance(TTL + 1);
        let mut other = open(&path);
        let other_token = {
            let mut l = Ledger::new(&mut other, &clock);
            assert_eq!(
                l.reclaim_expired(&cwd, "q", "other").unwrap().requeued,
                [id]
            );
            let ls = l.lease_next(&cwd, "q", "other", TTL).unwrap().unwrap();
            l.start(&ls.lease).unwrap();
            ls.lease.token
        };
        let before = task_row(&other, id);
        assert_eq!(
            (before.status, before.attempt, before.lease_owner.as_deref()),
            (TaskStatus::Running, 2, Some("other"))
        );
        let events_before = ledger::events(&db2, id).unwrap();

        // The retry re-calls the holder-checked `start` -> StaleLease -> dropped, no
        // dispatch_started fact and no worker dispatch.
        assert_eq!(sup.tick().unwrap(), TickOutcome::Lost(id));
        assert_eq!(dispatches(&sup.worker), 0);
        assert_eq!(collects(&sup.worker), 0);
        assert_eq!(cancels(&sup.worker), 0, "no worker was ever dispatched");
        assert!(sup.active.is_none());
        assert_eq!(task_row(&db2, id), before);
        assert_eq!(
            task_row(&db2, id).lease_token.as_deref(),
            Some(other_token.as_str())
        );
        assert_eq!(ledger::events(&db2, id).unwrap(), events_before);
        assert!(dispatch_started(&ledger::events(&db2, id).unwrap()).is_empty());
        assert_eq!(sup.tick().unwrap(), TickOutcome::Idle);
    }

    #[test]
    fn starting_transient_append_event_error_keeps_active_and_retries_to_dispatch() {
        let dir = tempfile::tempdir().unwrap();
        let path = db_file(&dir, "append-transient");
        let mut db = open(&path);
        let clock = TestClock::new(1_000);
        let cwd = cwd_for(&dir);
        let id = submit(&mut db, &clock, &cwd, "q", "{}", 3);
        let ceiling = ceiling();
        let cadence = FakeCadence::new(0);
        let worker = FakeWorker::new("fake").script(FakeDispatch::result(
            &[],
            result(WorkerStatus::Completed, "done", "ok"),
        ));
        let mut sup = Supervisor::new(
            Ledger::new(&mut db, &clock),
            &ceiling,
            worker,
            cfg(&cwd, "q"),
            &cadence,
        )
        .unwrap();
        let db2 = open(&path);
        fail_dispatch_started(&db2);

        // `start` committed; `append_event` failed transiently: Active is kept.
        let err = sup.tick().unwrap_err();
        assert!(matches!(&err, SupervisorError::Ledger(_)), "{err:?}");
        assert!(
            format!("{err:?}").contains("injected append_event failure"),
            "{err:?}"
        );
        assert!(
            sup.active.is_some(),
            "Active kept after a transient append_event error"
        );
        let row = task_row(&db2, id);
        assert_eq!(
            (row.status, row.attempt, row.lease_owner.as_deref()),
            (TaskStatus::Running, 1, Some("sup-1"))
        );
        assert_eq!(dispatches(&sup.worker), 0);
        let ev = ledger::events(&db2, id).unwrap();
        assert_eq!(transitions(&ev), ["queued", "leased", "running"]);
        assert!(dispatch_started(&ev).is_empty());

        // Still ours: re-calling `start` answers InvalidTransition { from: Running } (held),
        // so the fact is appended once and the worker is dispatched.
        drop_test_trigger(&db2, "test_fail_dispatch_started");
        assert_eq!(sup.tick().unwrap(), TickOutcome::Dispatched(id));
        let row = task_row(&db2, id);
        assert_eq!(
            (row.status, row.attempt, row.lease_owner.as_deref()),
            (TaskStatus::Running, 1, Some("sup-1"))
        );
        assert_eq!(dispatches(&sup.worker), 1);
        let ev = ledger::events(&db2, id).unwrap();
        assert_eq!(transitions(&ev), ["queued", "leased", "running"]);
        assert_eq!(dispatch_started(&ev).len(), 1);
        assert_eq!(sup.tick().unwrap(), TickOutcome::Completed(id));
        assert_eq!(collects(&sup.worker), 1);
    }

    #[test]
    fn starting_retry_lost_between_start_and_dispatch_drops_without_dispatch_or_event() {
        let dir = tempfile::tempdir().unwrap();
        let path = db_file(&dir, "start-dispatch-lost");
        let mut db = open(&path);
        let clock = TestClock::new(1_000);
        let cwd = cwd_for(&dir);
        let id = submit(&mut db, &clock, &cwd, "q", "{}", 3);
        let ceiling = ceiling();
        let cadence = FakeCadence::new(0);
        let worker = FakeWorker::new("fake").script(FakeDispatch::result(
            &[],
            result(WorkerStatus::Completed, "done", "late, never dispatched"),
        ));
        let mut sup = Supervisor::new(
            Ledger::new(&mut db, &clock),
            &ceiling,
            worker,
            cfg(&cwd, "q"),
            &cadence,
        )
        .unwrap();
        let db2 = open(&path);
        fail_dispatch_started(&db2);

        // Tick 1: start committed (row running, attempt 1); append_event failed.
        let err = sup.tick().unwrap_err();
        assert!(matches!(&err, SupervisorError::Ledger(_)), "{err:?}");
        let row = task_row(&db2, id);
        assert_eq!(
            (row.status, row.attempt, row.lease_owner.as_deref()),
            (TaskStatus::Running, 1, Some("sup-1"))
        );
        assert!(sup.active.is_some());

        // Lease lost between start and dispatch: another owner reclaims, re-leases at
        // attempt 2 and starts it (trigger dropped so an unguarded append would succeed).
        drop_test_trigger(&db2, "test_fail_dispatch_started");
        clock.advance(TTL + 1);
        let mut other = open(&path);
        let other_token = {
            let mut l = Ledger::new(&mut other, &clock);
            assert_eq!(
                l.reclaim_expired(&cwd, "q", "other").unwrap().requeued,
                [id]
            );
            let ls = l.lease_next(&cwd, "q", "other", TTL).unwrap().unwrap();
            assert_eq!(ls.lease.attempt, 2);
            l.start(&ls.lease).unwrap();
            ls.lease.token
        };
        let before = task_row(&other, id);
        assert_eq!(
            (before.status, before.attempt, before.lease_owner.as_deref()),
            (TaskStatus::Running, 2, Some("other"))
        );
        let events_before = ledger::events(&db2, id).unwrap();

        // The retry re-checks ownership before `append_event` / dispatch: StaleLease ->
        // dropped. No dispatch_started fact on the other owner's row, no worker dispatch.
        assert_eq!(sup.tick().unwrap(), TickOutcome::Lost(id));
        assert_eq!(
            dispatches(&sup.worker),
            0,
            "no worker dispatched on the lost lease"
        );
        assert_eq!(collects(&sup.worker), 0);
        assert_eq!(cancels(&sup.worker), 0);
        assert!(sup.active.is_none());
        let after = task_row(&db2, id);
        assert_eq!(after, before);
        assert_eq!(after.lease_token.as_deref(), Some(other_token.as_str()));
        let events_after = ledger::events(&db2, id).unwrap();
        assert_eq!(events_after, events_before, "no event appended by our tick");
        assert!(dispatch_started(&events_after).is_empty());
        assert_eq!(sup.tick().unwrap(), TickOutcome::Idle);
        assert_eq!(dispatches(&sup.worker), 0);
    }

    // ---- L24 (Medium 2): Busy heartbeats keep Active; first non-Busy check after loss ----

    #[test]
    fn l24_busy_heartbeats_keep_active_then_stale_lease_cancels_once() {
        let dir = tempfile::tempdir().unwrap();
        let path = db_file(&dir, "l24");
        let mut db = open(&path);
        short_busy_timeout(&db);
        let clock = TestClock::new(1_000);
        let cwd = cwd_for(&dir);
        let id = submit(&mut db, &clock, &cwd, "q", "{}", 3);
        let ceiling = ceiling();
        let cadence = FakeCadence::new(0);
        let worker = FakeWorker::new("fake").script(FakeDispatch::result(
            &[ALIVE, ALIVE, ALIVE, ALIVE, ALIVE],
            result(WorkerStatus::Completed, "done", "ok"),
        ));
        let mut sup = Supervisor::new(
            Ledger::new(&mut db, &clock),
            &ceiling,
            worker,
            cfg(&cwd, "q"),
            &cadence,
        )
        .unwrap();
        assert_eq!(sup.tick().unwrap(), TickOutcome::Dispatched(id));
        let db2 = open(&path);
        cadence.advance(HB as u64); // a ledger heartbeat is due on every tick below

        // Three consecutive Busy heartbeats: each tick returns Err(Ledger(Locked)) and
        // keeps Active (no cancel, no collect, no drop, the lease is not renewed).
        for n in 1..=3 {
            let err = holding_write_lock(&path, || sup.tick().unwrap_err());
            assert!(
                matches!(&err, SupervisorError::Ledger(e) if is_locked(e)),
                "busy heartbeat {n}: {err:?}"
            );
            assert!(sup.active.is_some(), "Active kept on busy heartbeat {n}");
            assert_eq!(heartbeats(&sup.worker), n, "probed on tick {n}");
            assert_eq!(cancels(&sup.worker), 0, "no cancel on busy tick {n}");
            assert_eq!(collects(&sup.worker), 0);
            let row = task_row(&db2, id);
            assert_eq!(
                (row.status, row.attempt, row.lease_owner.as_deref()),
                (TaskStatus::Running, 1, Some("sup-1"))
            );
            assert!(
                row.lease_expires_ms.is_some(),
                "lease not dropped on busy tick {n}"
            );
        }

        // The clock passes expiry and another owner reclaims, re-leases and starts it.
        clock.advance(TTL + 1);
        let mut other = open(&path);
        let other_token = {
            let mut l = Ledger::new(&mut other, &clock);
            assert_eq!(
                l.reclaim_expired(&cwd, "q", "other").unwrap().requeued,
                [id]
            );
            let ls = l.lease_next(&cwd, "q", "other", TTL).unwrap().unwrap();
            assert_eq!(ls.lease.attempt, 2);
            l.start(&ls.lease).unwrap();
            ls.lease.token
        };
        let before = task_row(&other, id);
        assert_eq!(
            (before.status, before.attempt, before.lease_owner.as_deref()),
            (TaskStatus::Running, 2, Some("other"))
        );
        let events_before = ledger::events(&db2, id).unwrap();

        // The first non-Busy result is StaleLease -> cancel once, Lost, no collect.
        assert_eq!(sup.tick().unwrap(), TickOutcome::Lost(id));
        assert_eq!(
            cancels(&sup.worker),
            1,
            "cancel exactly once on the lost lease"
        );
        assert_eq!(collects(&sup.worker), 0);
        assert_eq!(dispatches(&sup.worker), 1);
        assert!(sup.active.is_none());
        let after = task_row(&db2, id);
        assert_eq!(after, before);
        assert_eq!(after.lease_token.as_deref(), Some(other_token.as_str()));
        assert_eq!(ledger::events(&db2, id).unwrap(), events_before);
        assert_eq!(sup.tick().unwrap(), TickOutcome::Idle);
        assert_eq!(cancels(&sup.worker), 1, "no second cancel on a later tick");
    }

    // ---- L15 (Low 4): operator cancel while running -> next heartbeat AlreadyTerminal ----

    #[test]
    fn l15_heartbeat_already_terminal_after_operator_cancel_cancels_once_and_reports_lost() {
        let dir = tempfile::tempdir().unwrap();
        let path = db_file(&dir, "l15");
        let mut db = open(&path);
        let clock = TestClock::new(1_000);
        let cwd = cwd_for(&dir);
        let id = submit(&mut db, &clock, &cwd, "q", "{}", 3);
        let ceiling = ceiling();
        let cadence = FakeCadence::new(0);
        let worker = FakeWorker::new("fake").script(FakeDispatch::result(
            &[ALIVE, ALIVE],
            result(WorkerStatus::Completed, "done", "never"),
        ));
        let mut sup = Supervisor::new(
            Ledger::new(&mut db, &clock),
            &ceiling,
            worker,
            cfg(&cwd, "q"),
            &cadence,
        )
        .unwrap();
        assert_eq!(sup.tick().unwrap(), TickOutcome::Dispatched(id));
        let db2 = open(&path);

        // The operator cancels the running task.
        let mut operator = open(&path);
        Ledger::new(&mut operator, &clock)
            .cancel(id, "operator", "operator stop")
            .unwrap();
        let before = task_row(&db2, id);
        assert_eq!(
            (before.status, before.reason.as_deref()),
            (TaskStatus::Cancelled, Some("operator stop"))
        );
        let events_before = ledger::events(&db2, id).unwrap();

        // A due heartbeat on an Alive worker is the first ownership check: AlreadyTerminal
        // -> cancel once -> Lost; no collect, row and events unchanged.
        cadence.advance(HB as u64);
        assert_eq!(sup.tick().unwrap(), TickOutcome::Lost(id));
        assert_eq!(heartbeats(&sup.worker), 1);
        assert_eq!(cancels(&sup.worker), 1);
        assert_eq!(collects(&sup.worker), 0);
        assert_eq!(dispatches(&sup.worker), 1);
        assert!(sup.active.is_none());
        let after = task_row(&db2, id);
        assert_eq!(after, before);
        assert_eq!(after.result_json, None);
        assert_eq!(after.lease_owner, None);
        assert_eq!(ledger::events(&db2, id).unwrap(), events_before);
        assert_eq!(terminal_events(&events_before), 1);
        assert_eq!(sup.tick().unwrap(), TickOutcome::Idle);
        assert_eq!(cancels(&sup.worker), 1);
    }

    // ---- Low 3: the R0 section 12 mapping table and the >256 KiB result_json trim ----

    fn expect_failed(pending: PendingWrite, want_reason: &str, summary: &str) {
        match pending {
            PendingWrite::Complete {
                outcome:
                    Outcome::Failed {
                        reason,
                        result_json,
                    },
                refused: false,
            } => {
                assert_eq!(reason, want_reason);
                let json = result_json.expect("Failed carries result_json");
                let parsed: WorkerResult =
                    serde_json::from_str(&json).expect("result_json is a WorkerResult");
                assert_eq!(parsed.summary, summary);
            }
            other => panic!("expected Failed({want_reason:?}), got {other:?}"),
        }
    }

    #[test]
    fn pending_from_result_maps_every_worker_status_per_r0_section_12() {
        // Completed -> Done, carrying the serialized WorkerResult.
        let pending = pending_from_result(result(WorkerStatus::Completed, "done", "s-completed"));
        match pending {
            PendingWrite::Complete {
                outcome: Outcome::Done { result_json },
                refused: false,
            } => {
                let parsed: WorkerResult =
                    serde_json::from_str(&result_json).expect("result_json is a WorkerResult");
                assert_eq!(parsed.status, WorkerStatus::Completed);
                assert_eq!(parsed.summary, "s-completed");
                assert_eq!(parsed.exit_reason, "done");
            }
            other => panic!("expected Done, got {other:?}"),
        }
        // Stopped -> Failed("stopped") (fixed token, ignores exit_reason).
        expect_failed(
            pending_from_result(result(WorkerStatus::Stopped, "whatever", "s-stopped")),
            "stopped",
            "s-stopped",
        );
        // Failed -> Failed(exit_reason), falling back to "failed".
        expect_failed(
            pending_from_result(result(WorkerStatus::Failed, "boom", "s-failed")),
            "boom",
            "s-failed",
        );
        expect_failed(
            pending_from_result(result(WorkerStatus::Failed, "", "s-failed-empty")),
            "failed",
            "s-failed-empty",
        );
        // Error -> Failed(exit_reason), falling back to "error".
        expect_failed(
            pending_from_result(result(WorkerStatus::Error, "kaput", "s-error")),
            "kaput",
            "s-error",
        );
        expect_failed(
            pending_from_result(result(WorkerStatus::Error, "", "s-error-empty")),
            "error",
            "s-error-empty",
        );
        // ContextExhausted / Migrated -> Failed with the fixed token.
        expect_failed(
            pending_from_result(result(WorkerStatus::ContextExhausted, "x", "s-ctx")),
            "context_exhausted",
            "s-ctx",
        );
        expect_failed(
            pending_from_result(result(WorkerStatus::Migrated, "x", "s-mig")),
            "migrated",
            "s-mig",
        );
        // Blocked -> Block(exit_reason), falling back to "awaiting_approval".
        match pending_from_result(result(WorkerStatus::Blocked, "awaiting_approval:9", "s")) {
            PendingWrite::Block {
                reason,
                lost: false,
            } => {
                assert_eq!(reason, "awaiting_approval:9")
            }
            other => panic!("expected Block(awaiting_approval:9), got {other:?}"),
        }
        match pending_from_result(result(WorkerStatus::Blocked, "", "s")) {
            PendingWrite::Block {
                reason,
                lost: false,
            } => assert_eq!(reason, "awaiting_approval"),
            other => panic!("expected Block(awaiting_approval), got {other:?}"),
        }
    }

    #[test]
    fn pending_from_result_trims_artifacts_over_256_kib_or_nulls_the_json() {
        // Over the ledger's 256 KiB result cap only through `artifacts`: they are cleared
        // and `truncated` set, so the stored JSON fits and stays a valid WorkerResult.
        let mut r = result(WorkerStatus::Completed, "done", "big");
        r.artifacts = vec!["x".repeat(200 * 1024), "y".repeat(200 * 1024)];
        assert!(serde_json::to_string(&r).unwrap().len() > RESULT_JSON_MAX);
        let pending = pending_from_result(r);
        match pending {
            PendingWrite::Complete {
                outcome: Outcome::Done { result_json },
                refused: false,
            } => {
                assert!(
                    result_json.len() <= RESULT_JSON_MAX,
                    "{}",
                    result_json.len()
                );
                let parsed: WorkerResult =
                    serde_json::from_str(&result_json).expect("trimmed result_json parses");
                assert!(parsed.truncated);
                assert!(parsed.artifacts.is_empty());
                assert_eq!(parsed.summary, "big");
            }
            other => panic!("expected Done with trimmed json, got {other:?}"),
        }
        // Still over the cap after clearing artifacts (a huge `decisions` entry): falls
        // back to the JSON null literal, which the ledger accepts.
        let mut huge = result(WorkerStatus::Completed, "done", "huge");
        huge.decisions = vec!["y".repeat(300 * 1024)];
        let pending = pending_from_result(huge);
        match pending {
            PendingWrite::Complete {
                outcome: Outcome::Done { result_json },
                refused: false,
            } => {
                assert_eq!(result_json, "null");
                let parsed: serde_json::Value = serde_json::from_str(&result_json).unwrap();
                assert!(parsed.is_null());
            }
            other => panic!("expected Done with null json, got {other:?}"),
        }
        // A Failed outcome over the cap is trimmed the same way (result_json stays present).
        let mut failed = result(WorkerStatus::Failed, "boom", "big-failed");
        failed.artifacts = vec!["z".repeat(300 * 1024)];
        match pending_from_result(failed) {
            PendingWrite::Complete {
                outcome:
                    Outcome::Failed {
                        reason,
                        result_json,
                    },
                refused: false,
            } => {
                assert_eq!(reason, "boom");
                let json = result_json.expect("Failed keeps a trimmed result_json");
                assert!(json.len() <= RESULT_JSON_MAX, "{}", json.len());
                let parsed: WorkerResult = serde_json::from_str(&json).unwrap();
                assert!(parsed.truncated && parsed.artifacts.is_empty());
            }
            other => panic!("expected Failed with trimmed json, got {other:?}"),
        }
    }

    // ---- chela#43 P4-a: unenforceable grants refused before spawn (X4) ----

    /// Run one task on a fresh ledger with `ceiling` and `worker` for one tick; returns the
    /// outcome, the stored row's (status, reason), the dispatch count and the task's events.
    fn run_one(
        ceiling: &Ceiling,
        worker: FakeWorker,
        spec: &str,
        tag: &str,
    ) -> (
        TickOutcome,
        TaskStatus,
        Option<String>,
        usize,
        Vec<ledger::EventRow>,
    ) {
        let dir = tempfile::tempdir().unwrap();
        let path = db_file(&dir, tag);
        let mut db = open(&path);
        let clock = TestClock::new(1_000);
        let cwd = cwd_for(&dir);
        let id = submit(&mut db, &clock, &cwd, "q", spec, 3);
        let cadence = FakeCadence::new(0);
        let mut sup = Supervisor::new(
            Ledger::new(&mut db, &clock),
            ceiling,
            worker,
            cfg(&cwd, "q"),
            &cadence,
        )
        .unwrap();
        let outcome = sup.tick().unwrap();
        let db2 = open(&path);
        let row = task_row(&db2, id);
        let ev = ledger::events(&db2, id).unwrap();
        (outcome, row.status, row.reason, dispatches(&sup.worker), ev)
    }

    /// T3 / b1: a finite budget and a worker that cannot enforce budget: refused before any
    /// spawn (`unenforceable:budget`), and the worker never sees a dispatch.
    #[test]
    fn t3_finite_budget_weak_worker_refused_no_spawn() {
        use chela_context::paid_budget::{BudgetLedger, TaskGuard};
        let dir = tempfile::tempdir().unwrap();
        let ledger = BudgetLedger::new(dir.path().join("budget.db"), 1_000_000);
        let guard = Arc::new(TaskGuard::new(ledger, None, Some(100)));
        let (ceiling, _) = ceiling().with_budget(Arc::clone(&guard), 0.5);
        let (outcome, status, reason, dispatched, _ev) = run_one(
            &ceiling,
            FakeWorker::new("fake").with_enforces(Enforces::NONE),
            "{}",
            "t3",
        );
        assert!(matches!(outcome, TickOutcome::Refused(_)), "{outcome:?}");
        assert_eq!(status, TaskStatus::Failed);
        assert_eq!(reason.as_deref(), Some("unenforceable:budget"));
        assert_eq!(dispatched, 0, "weak worker saw no dispatch");
    }

    /// T4 / b2: a narrowed tool set and a worker without tools enforcement: refused.
    #[test]
    fn t4_restricted_tools_refused() {
        let (outcome, status, reason, dispatched, _ev) = run_one(
            &uncapped_ceiling(),
            FakeWorker::new("fake").with_enforces(Enforces::NONE),
            r#"{"caps":{"tools":["bash"]}}"#,
            "t4",
        );
        assert!(matches!(outcome, TickOutcome::Refused(_)), "{outcome:?}");
        assert_eq!(status, TaskStatus::Failed);
        assert_eq!(reason.as_deref(), Some("unenforceable:tools"));
        assert_eq!(dispatched, 0);
    }

    /// T5 / b3, b4: restricted paths and a restricting sandbox preset (filesystem isolation ->
    /// `paths` under the GG round-2 mapping; `network` has no field) are each refused with
    /// their own dimension name, and nothing is dispatched.
    #[test]
    fn t5_restricted_paths_and_network_refused() {
        // b3: a held path root.
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().canonicalize().expect("canonical root");
        let mut c = caps();
        c.trusted_paths = vec![root];
        let paths_ceiling = Ceiling::new(c, |s| s.to_owned())
            .with_budget(uncapped_guard(), 0.5)
            .0;
        let (outcome, status, reason, dispatched, _ev) = run_one(
            &paths_ceiling,
            FakeWorker::new("fake").with_enforces(Enforces {
                budget: true,
                tools: true,
                ..Enforces::NONE
            }),
            "{}",
            "t5-paths",
        );
        assert!(matches!(outcome, TickOutcome::Refused(_)), "{outcome:?}");
        assert_eq!(status, TaskStatus::Failed);
        assert_eq!(reason.as_deref(), Some("unenforceable:paths"));
        assert_eq!(dispatched, 0);

        // b4: a restricting sandbox preset.
        let mut c = caps();
        c.sandbox = Some("read-only".into());
        let net_ceiling = Ceiling::new(c, |s| s.to_owned())
            .with_budget(uncapped_guard(), 0.5)
            .0;
        let (outcome, status, reason, dispatched, _ev) = run_one(
            &net_ceiling,
            FakeWorker::new("fake").with_enforces(Enforces {
                budget: true,
                tools: true,
                ..Enforces::NONE
            }),
            "{}",
            "t5-net",
        );
        assert!(matches!(outcome, TickOutcome::Refused(_)), "{outcome:?}");
        assert_eq!(status, TaskStatus::Failed);
        assert_eq!(reason.as_deref(), Some("unenforceable:paths"));
        assert_eq!(dispatched, 0);
    }

    /// T6 / b5: a worker lacking only dimensions the grant does not need is allowed. Under the
    /// GG round-2 mapping `tools` is absolute and `NotWired` budget fails closed, so the
    /// minimal worker enforces `tools` and the ceiling's budget is wired but `Uncapped`.
    #[test]
    fn t6_unrestricted_grant_none_worker_allowed() {
        use chela_context::paid_budget::{BudgetLedger, TaskGuard};
        let dir = tempfile::tempdir().unwrap();
        let path = db_file(&dir, "t6");
        let mut db = open(&path);
        let clock = TestClock::new(1_000);
        let cwd = cwd_for(&dir);
        let id = submit(&mut db, &clock, &cwd, "q", "{}", 3);
        let budget_db = BudgetLedger::new(dir.path().join("t6-budget.db"), 1_000_000);
        let guard = Arc::new(TaskGuard::new(budget_db, None, None));
        let (ceiling, _) = ceiling().with_budget(guard, 0.5);
        let needed = ceiling
            .admit(&Request::default())
            .expect("plain grant")
            .needs();
        assert_eq!(
            needed,
            Enforces {
                budget: false,
                tools: true,
                paths: false,
                network: false
            }
        );
        let cadence = FakeCadence::new(0);
        let worker = FakeWorker::new("fake")
            .with_enforces(Enforces {
                tools: true,
                ..Enforces::NONE
            })
            .script(FakeDispatch::result(
                &[],
                result(WorkerStatus::Completed, "done", "ok"),
            ));
        let mut sup = Supervisor::new(
            Ledger::new(&mut db, &clock),
            &ceiling,
            worker,
            cfg(&cwd, "q"),
            &cadence,
        )
        .unwrap();
        assert_eq!(sup.tick().unwrap(), TickOutcome::Dispatched(id));
        assert_eq!(dispatches(&sup.worker), 1);
        assert_eq!(sup.tick().unwrap(), TickOutcome::Completed(id));
    }

    /// T7 / b6: the default `FakeWorker` declares `Enforces::ALL` and a normal grant runs
    /// exactly as on main.
    #[test]
    fn t7_all_worker_unchanged() {
        let worker = FakeWorker::new("fake");
        assert_eq!(worker.enforces(), Enforces::ALL);
        let dir = tempfile::tempdir().unwrap();
        let path = db_file(&dir, "t7");
        let mut db = open(&path);
        let clock = TestClock::new(1_000);
        let cwd = cwd_for(&dir);
        let id = submit(&mut db, &clock, &cwd, "q", "{}", 3);
        let ceiling = ceiling();
        let cadence = FakeCadence::new(0);
        let mut sup = Supervisor::new(
            Ledger::new(&mut db, &clock),
            &ceiling,
            worker.script(FakeDispatch::result(
                &[],
                result(WorkerStatus::Completed, "done", "ok"),
            )),
            cfg(&cwd, "q"),
            &cadence,
        )
        .unwrap();
        assert_eq!(sup.tick().unwrap(), TickOutcome::Dispatched(id));
        assert_eq!(sup.tick().unwrap(), TickOutcome::Completed(id));
        let db2 = open(&path);
        let ev = ledger::events(&db2, id).unwrap();
        assert_eq!(transitions(&ev), ["queued", "leased", "running", "done"]);
        assert_eq!(dispatch_started(&ev).len(), 1);
        assert_eq!(dispatches(&sup.worker), 1);
    }

    fn observation_rows(db: &Connection, id: i64) -> Vec<serde_json::Value> {
        ledger::events_of_kind(db, id, EventKind::BudgetObservation)
            .unwrap()
            .into_iter()
            .map(|row| serde_json::from_str(&row.payload_json).unwrap())
            .collect()
    }

    fn observation_fixture(
        capped: bool,
        script: FakeDispatch,
        run: impl FnOnce(&mut Supervisor<'_, FakeWorker>, &mut Connection, i64, u64),
    ) {
        use chela_context::paid_budget::{BudgetLedger, TaskGuard};
        let dir = tempfile::tempdir().unwrap();
        let path = db_file(&dir, "p4e");
        let mut db = open(&path);
        install_observation_busy(&db);
        let mut reader = open(&path);
        let clock = TestClock::new(1_000);
        let cwd = cwd_for(&dir);
        let id = submit(&mut db, &clock, &cwd, "q", "{}", 3);
        let guard = Arc::new(TaskGuard::new(
            BudgetLedger::new(dir.path().join("budget"), 1_000_000),
            None,
            capped.then_some(100),
        ));
        if capped {
            guard.reset();
        }
        let generation = guard.balance().generation;
        let ceiling = ceiling().with_budget(guard, 0.5).0;
        let cadence = FakeCadence::new(0);
        let mut sup = Supervisor::new(
            Ledger::new(&mut db, &clock),
            &ceiling,
            FakeWorker::new("fake").script(script),
            cfg(&cwd, "q"),
            &cadence,
        )
        .unwrap();
        run(&mut sup, &mut reader, id, generation);
    }

    fn priced_result(usd: Option<f64>, unpriced: u32, missing: u32) -> FakeDispatch {
        let mut r = result(WorkerStatus::Completed, "done", "not observation data");
        r.cost.usd = usd;
        r.cost.unpriced_calls = unpriced;
        r.cost.usage_missing_calls = missing;
        FakeDispatch::result(&[], r)
    }

    #[test]
    fn p4e_t1_charge_and_end_payload() {
        observation_fixture(
            true,
            priced_result(Some(0.000_020_1), 0, 0),
            |sup, db, id, generation| {
                assert_eq!(sup.tick().unwrap(), TickOutcome::Dispatched(id));
                let dispatch_id = sup
                    .active
                    .as_ref()
                    .unwrap()
                    .job
                    .dispatch_id
                    .as_str()
                    .to_owned();
                let charge = serde_json::json!({"dispatch_id":dispatch_id,"phase":"charge","generation":generation,"carved_micros":50,"reported_actual_micros":null,"unknown":true,"partial":false,"overrun_micros":null});
                assert_eq!(
                    observation_rows(db, id).as_slice(),
                    std::slice::from_ref(&charge)
                );
                assert_eq!(sup.tick().unwrap(), TickOutcome::Completed(id));
                let end = serde_json::json!({"dispatch_id":dispatch_id,"phase":"end","generation":generation,"carved_micros":50,"reported_actual_micros":20,"unknown":false,"partial":false,"overrun_micros":0});
                assert_eq!(observation_rows(db, id), [charge, end]);
                for phase in ["charge", "end"] {
                    let key = format!("budget:{phase}:{dispatch_id}");
                    let meta: (String, String) = db.query_row("SELECT actor, dispatch_id FROM ledger_events WHERE task_id=?1 AND idempotency_key=?2", rusqlite::params![id, key], |r| Ok((r.get(0)?, r.get(1)?))).unwrap();
                    assert_eq!(meta, ("sup-1".to_owned(), dispatch_id.clone()));
                }
            },
        );
    }

    #[test]
    fn p4e_t2_overrun_with_half_up_and_missing_usage() {
        observation_fixture(
            true,
            priced_result(Some(0.000_062_5), 0, 1),
            |sup, db, id, _| {
                assert_eq!(sup.tick().unwrap(), TickOutcome::Dispatched(id));
                assert_eq!(sup.tick().unwrap(), TickOutcome::Completed(id));
                let rows = observation_rows(db, id);
                assert_eq!(rows.len(), 2);
                assert_eq!(rows[1]["reported_actual_micros"], 63);
                assert_eq!(rows[1]["overrun_micros"], 13);
                assert_eq!(rows[1]["partial"], true);
            },
        );
    }

    #[test]
    fn p4e_t3_unknown_partial_cost() {
        observation_fixture(true, priced_result(None, 1, 0), |sup, db, id, _| {
            assert_eq!(sup.tick().unwrap(), TickOutcome::Dispatched(id));
            assert_eq!(sup.tick().unwrap(), TickOutcome::Completed(id));
            let rows = observation_rows(db, id);
            assert_eq!(rows.len(), 2);
            let end = rows[1].as_object().unwrap();
            assert_eq!(end["unknown"], true);
            assert_eq!(end["partial"], true);
            assert!(end["reported_actual_micros"].is_null());
            assert!(end["overrun_micros"].is_null());
            assert!(!end.contains_key("reason"));
        });
    }

    #[test]
    fn p4e_t4_uncapped_has_no_observation() {
        observation_fixture(false, priced_result(Some(1.0), 0, 0), |sup, db, id, _| {
            assert_eq!(sup.tick().unwrap(), TickOutcome::Dispatched(id));
            assert_eq!(sup.tick().unwrap(), TickOutcome::Completed(id));
            assert!(observation_rows(db, id).is_empty());
        });
    }

    #[test]
    fn p4e_t6_lost_has_fixed_reason() {
        observation_fixture(
            true,
            FakeDispatch::lost(&[], "private worker reason"),
            |sup, db, id, _| {
                assert_eq!(sup.tick().unwrap(), TickOutcome::Dispatched(id));
                assert_eq!(sup.tick().unwrap(), TickOutcome::Lost(id));
                let rows = observation_rows(db, id);
                assert_eq!(rows.len(), 2);
                assert_eq!(rows[0]["phase"], "charge");
                assert_eq!(rows[1]["phase"], "end");
                assert_eq!(rows[1]["reason"], "lost");
                assert_eq!(rows[1]["unknown"], true);
                assert!(!rows[1].to_string().contains("private"));
            },
        );
    }

    // SQLite RAISE(ABORT) is a permanent constraint error, not BUSY. Make the
    // phase-specific trigger return a real SQLITE_BUSY from a test-only scalar function.
    fn install_observation_busy(db: &Connection) {
        use rusqlite::ffi;
        unsafe extern "C" fn busy(
            ctx: *mut ffi::sqlite3_context,
            _: i32,
            _: *mut *mut ffi::sqlite3_value,
        ) {
            // SAFETY: SQLite passes a live function context for this callback.
            unsafe { ffi::sqlite3_result_error_code(ctx, ffi::SQLITE_BUSY) };
        }
        unsafe extern "C" fn ioerr(
            ctx: *mut ffi::sqlite3_context,
            _: i32,
            _: *mut *mut ffi::sqlite3_value,
        ) {
            // SAFETY: SQLite passes a live function context for this callback.
            unsafe { ffi::sqlite3_result_error_code(ctx, ffi::SQLITE_IOERR) };
        }
        type Callback =
            unsafe extern "C" fn(*mut ffi::sqlite3_context, i32, *mut *mut ffi::sqlite3_value);
        let functions: [(&std::ffi::CStr, Callback); 2] = [
            (c"test_observation_busy", busy),
            (c"test_observation_ioerr", ioerr),
        ];
        for (name, callback) in functions {
            // SAFETY: the handle belongs to the live connection; the callback has no userdata.
            let rc = unsafe {
                ffi::sqlite3_create_function_v2(
                    db.handle(),
                    name.as_ptr(),
                    0,
                    ffi::SQLITE_UTF8,
                    std::ptr::null_mut(),
                    Some(callback),
                    None,
                    None,
                    None,
                )
            };
            assert_eq!(rc, ffi::SQLITE_OK);
        }
    }

    fn fail_observation(db: &Connection, phase: &str) {
        fail_observation_with(db, phase, "test_observation_busy");
    }

    fn fail_observation_with(db: &Connection, phase: &str, func: &str) {
        db.execute_batch(&format!("CREATE TRIGGER test_fail_observation BEFORE INSERT ON ledger_events \
            WHEN NEW.kind='budget_observation' AND json_extract(NEW.payload_json, '$.phase')='{phase}' \
            BEGIN SELECT {func}(); END;")).unwrap();
    }

    #[test]
    fn p4e_t7_end_retries_after_terminal_without_recollecting() {
        observation_fixture(true, priced_result(Some(0.0), 0, 0), |sup, db, id, _| {
            assert_eq!(sup.tick().unwrap(), TickOutcome::Dispatched(id));
            fail_observation(db, "end");
            assert_eq!(sup.tick().unwrap(), TickOutcome::Completed(id));
            assert_eq!(task_row(db, id).status, TaskStatus::Done);
            assert_eq!(observation_rows(db, id).len(), 1);
            let retry = sup
                .pending_obs
                .pop_front()
                .expect("end append is queued for retry");
            sup.pending_obs.push_back(BudgetObservation {
                task_id: retry.task_id,
                dispatch_id: retry.dispatch_id.clone(),
                key: retry.key.clone(),
                payload: retry.payload.clone(),
            });
            drop_test_trigger(db, "test_fail_observation");
            assert_eq!(sup.tick().unwrap(), TickOutcome::Idle);
            assert_eq!(observation_rows(db, id).len(), 2);
            assert_eq!(terminal_events(&ledger::events(db, id).unwrap()), 1);
            assert_eq!(collects(&sup.worker), 1);

            // Replay the saved end write as if its previous success was not acknowledged.
            // The ledger dedupes it; the supervisor must also stop retrying it.
            sup.pending_obs.push_back(retry);
            assert_eq!(sup.tick().unwrap(), TickOutcome::Idle);
            assert_eq!(observation_rows(db, id).len(), 2);
            assert!(
                sup.pending_obs.is_empty(),
                "duplicate retry was not retired"
            );
        });
    }

    #[test]
    fn p4e_t10_admission_does_not_reference_observations() {
        for src in [
            include_str!("capability.rs"),
            include_str!("../../chela-context/src/paid_budget.rs"),
        ] {
            assert!(!src.contains("BudgetObservation"));
            assert!(!src.contains("budget_observation"));
        }
        let admission = include_str!("supervisor.rs")
            .split("fn admit_active(")
            .nth(1)
            .unwrap()
            .split("fn refuse_active(")
            .next()
            .unwrap();
        assert!(!admission.contains("observation"));
    }

    #[test]
    fn p4e_t8_charge_retries_without_redispatch() {
        observation_fixture(true, priced_result(Some(0.0), 0, 0), |sup, db, id, _| {
            fail_observation(db, "charge");
            assert_eq!(sup.tick().unwrap(), TickOutcome::Dispatched(id));
            assert!(observation_rows(db, id).is_empty());
            drop_test_trigger(db, "test_fail_observation");
            assert_eq!(sup.tick().unwrap(), TickOutcome::Completed(id));
            assert_eq!(observation_rows(db, id).len(), 1);
            assert_eq!(sup.tick().unwrap(), TickOutcome::Idle);
            let rows = observation_rows(db, id);
            assert_eq!(rows.len(), 2);
            assert_eq!(rows[0]["phase"], "charge");
            assert_eq!(rows[1]["phase"], "end");
            assert_eq!(dispatches(&sup.worker), 1);
        });
    }

    #[test]
    fn p4e_r1_nonfinite_cost_is_unknown() {
        for usd in [f64::NAN, f64::INFINITY, f64::NEG_INFINITY] {
            observation_fixture(true, priced_result(Some(usd), 0, 1), |sup, db, id, _| {
                assert_eq!(sup.tick().unwrap(), TickOutcome::Dispatched(id));
                assert_eq!(sup.tick().unwrap(), TickOutcome::Completed(id));
                let end = &observation_rows(db, id)[1];
                assert_eq!(end["unknown"], true, "cost {usd}");
                assert_eq!(end["partial"], true);
                assert!(end["reported_actual_micros"].is_null());
                assert!(end["overrun_micros"].is_null());
            });
        }
    }

    #[test]
    fn p4e_r1_already_taken_has_end_observation() {
        observation_fixture(true, priced_result(None, 0, 0), |sup, db, id, _| {
            assert_eq!(sup.tick().unwrap(), TickOutcome::Dispatched(id));
            let job = sup.active.as_ref().unwrap().job.clone();
            assert_eq!(
                sup.accept(&job, Collected::AlreadyTaken).unwrap(),
                Some(TickOutcome::Lost(id))
            );
            assert_eq!(sup.tick().unwrap(), TickOutcome::Idle);
            let rows = observation_rows(db, id);
            assert_eq!(rows.len(), 2);
            let end = &rows[1];
            assert_eq!(end["phase"], "end");
            assert_eq!(end["reason"], "lost");
            assert_eq!(end["unknown"], true);
            assert!(end["reported_actual_micros"].is_null());
            assert!(end["overrun_micros"].is_null());
        });
    }

    #[test]
    fn p4e_r1_end_waits_for_successful_terminal_retry() {
        observation_fixture(true, priced_result(Some(0.0), 0, 0), |sup, db, id, _| {
            assert_eq!(sup.tick().unwrap(), TickOutcome::Dispatched(id));
            db.execute_batch(
                "CREATE TRIGGER test_fail_complete BEFORE UPDATE OF status ON ledger_tasks \
                              WHEN NEW.status = 'done' BEGIN SELECT RAISE(ABORT, 'test'); END;",
            )
            .unwrap();
            assert!(sup.tick().is_err());
            assert_eq!(task_row(db, id).status, TaskStatus::Running);
            assert_eq!(observation_rows(db, id).len(), 1);
            assert_eq!(collects(&sup.worker), 1);
            drop_test_trigger(db, "test_fail_complete");
            assert_eq!(sup.tick().unwrap(), TickOutcome::Completed(id));
            assert_eq!(observation_rows(db, id).len(), 2);
            assert_eq!(terminal_events(&ledger::events(db, id).unwrap()), 1);
            assert_eq!(collects(&sup.worker), 1);
        });
    }

    #[derive(Clone, Default)]
    struct ObservationDiagnostic {
        bytes: std::rc::Rc<std::cell::RefCell<Vec<u8>>>,
        broken: bool,
    }

    impl Write for ObservationDiagnostic {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            self.bytes.borrow_mut().extend_from_slice(bytes);
            if self.broken {
                return Err(std::io::ErrorKind::BrokenPipe.into());
            }
            Ok(bytes.len())
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    #[test]
    fn p4e_r1_failed_end_and_diagnostic_do_not_strand_task() {
        observation_fixture(true, priced_result(None, 0, 0), |sup, db, id, _| {
            assert_eq!(sup.tick().unwrap(), TickOutcome::Dispatched(id));
            let sink = ObservationDiagnostic {
                broken: true,
                ..Default::default()
            };
            sup.observation_stderr = Some(Box::new(sink.clone()));
            db.execute_batch("CREATE TRIGGER test_reject_end BEFORE INSERT ON ledger_events \
                WHEN NEW.kind='budget_observation' AND json_extract(NEW.payload_json, '$.phase')='end' \
                BEGIN SELECT RAISE(ABORT, 'private diagnostic data'); END;").unwrap();
            assert_eq!(sup.tick().unwrap(), TickOutcome::Completed(id));
            assert_eq!(task_row(db, id).status, TaskStatus::Done);
            assert_eq!(terminal_events(&ledger::events(db, id).unwrap()), 1);
            assert_eq!(collects(&sup.worker), 1);
            assert_eq!(observation_rows(db, id).len(), 1);
            assert!(sup.pending_obs.is_empty());
            let text = String::from_utf8(sink.bytes.borrow().clone()).unwrap();
            assert_eq!(
                text.trim_end_matches('\n'),
                "chela: [supervisor] budget observation not recorded",
                "broken sink was not exercised with the fixed warning"
            );
            assert!(!text.contains("private"));
        });
    }

    fn queue_test_observations(sup: &mut Supervisor<'_, FakeWorker>, count: usize) {
        for n in 0..count {
            let active = sup.active.as_ref().unwrap();
            let mut obs =
                Supervisor::<FakeWorker>::budget_observation(active, "charge", None, false)
                    .unwrap();
            obs.key = format!("test-budget:{n}");
            sup.queue_budget_observation(obs);
        }
    }

    #[test]
    fn p4e_r1_busy_head_does_not_delay_primary_work_or_drain_tail() {
        let mut script = priced_result(None, 0, 0);
        script.liveness.push(Liveness::Alive { progressed: false });
        observation_fixture(true, script, |sup, db, id, _| {
            assert_eq!(sup.tick().unwrap(), TickOutcome::Dispatched(id));
            queue_test_observations(sup, 3);
            // The first retry sees writer contention; the tail would succeed if attempted.
            // Inject it at the observation write so the lease/terminal writes can succeed.
            db.execute_batch("CREATE TRIGGER test_busy_head BEFORE INSERT ON ledger_events \
                WHEN NEW.idempotency_key='test-budget:0' BEGIN SELECT test_observation_busy(); END;").unwrap();
            // Make renewal due without relying on wall-clock sleeps.
            sup.cfg.heartbeat_every_ms = 0;
            assert_eq!(sup.tick().unwrap(), TickOutcome::Renewed);
            assert_eq!(observation_rows(db, id).len(), 1);
            assert_eq!(sup.pending_obs.len(), 3);
            assert_eq!(sup.tick().unwrap(), TickOutcome::Completed(id));
            assert_eq!(task_row(db, id).status, TaskStatus::Done);
            assert_eq!(observation_rows(db, id).len(), 1);
            assert_eq!(sup.pending_obs.len(), 4);
            drop_test_trigger(db, "test_busy_head");
            for remaining in (0..4).rev() {
                assert_eq!(sup.tick().unwrap(), TickOutcome::Idle);
                assert_eq!(sup.pending_obs.len(), remaining);
                assert_eq!(observation_rows(db, id).len(), 5 - remaining);
            }
            let rows = observation_rows(db, id);
            assert_eq!(rows[4]["phase"], "end");
            assert_eq!(collects(&sup.worker), 1);
        });
    }

    #[test]
    fn p4e_r1_queue_drops_only_oldest_with_one_fixed_warning() {
        observation_fixture(true, priced_result(None, 0, 0), |sup, _, id, _| {
            assert_eq!(sup.tick().unwrap(), TickOutcome::Dispatched(id));
            let sink = ObservationDiagnostic::default();
            sup.observation_stderr = Some(Box::new(sink.clone()));
            queue_test_observations(sup, 65);
            let keys: Vec<_> = sup.pending_obs.iter().map(|obs| obs.key.clone()).collect();
            assert_eq!(
                keys,
                (1..=64)
                    .map(|n| format!("test-budget:{n}"))
                    .collect::<Vec<_>>()
            );
            assert_eq!(
                sink.bytes.borrow().as_slice(),
                b"chela: [supervisor] budget observation not recorded\n"
            );
        });
    }

    /// #232: the end observation is queued only after the terminal write commits, so a lost
    /// terminal write leaves no end row (mutant: queue the end in `accept`).
    #[test]
    fn p4e_r2_no_end_row_when_terminal_write_is_lost() {
        observation_fixture(true, priced_result(None, 0, 0), |sup, db, id, _| {
            assert_eq!(sup.tick().unwrap(), TickOutcome::Dispatched(id));
            db.execute_batch(
                "CREATE TRIGGER test_fail_done BEFORE UPDATE OF status ON ledger_tasks \
                 WHEN NEW.status = 'done' BEGIN SELECT RAISE(ABORT, 'test'); END;",
            )
            .unwrap();
            assert!(sup.tick().is_err());
            drop_test_trigger(db, "test_fail_done");
            // The lease is lost for good: the operator cancels the task.
            let mut other = open(std::path::Path::new(db.path().unwrap()));
            Ledger::new(&mut other, &TestClock::new(1_000))
                .cancel(id, "operator", "operator stop")
                .unwrap();
            assert_eq!(sup.tick().unwrap(), TickOutcome::Lost(id));
            assert_eq!(sup.tick().unwrap(), TickOutcome::Idle);
            assert_eq!(observation_rows(db, id).len(), 1);
            assert_eq!(collects(&sup.worker), 1);
        });
    }

    /// #232: `IoFailure` keeps the queue head for a later tick and writes no warning.
    #[test]
    fn f232_io_failure_keeps_observation_for_retry() {
        observation_fixture(true, priced_result(Some(0.0), 0, 0), |sup, db, id, _| {
            let sink = ObservationDiagnostic::default();
            sup.observation_stderr = Some(Box::new(sink.clone()));
            fail_observation_with(db, "charge", "test_observation_ioerr");
            assert_eq!(sup.tick().unwrap(), TickOutcome::Dispatched(id));
            assert!(observation_rows(db, id).is_empty());
            assert_eq!(sup.pending_obs.len(), 1);
            assert!(sink.bytes.borrow().is_empty(), "IoFailure wrote a warning");
            drop_test_trigger(db, "test_fail_observation");
            assert_eq!(sup.tick().unwrap(), TickOutcome::Completed(id));
            assert_eq!(observation_rows(db, id).len(), 1);
            assert_eq!(sup.tick().unwrap(), TickOutcome::Idle);
            let rows = observation_rows(db, id);
            assert_eq!(rows.len(), 2);
            assert_eq!(rows[0]["phase"], "charge");
            assert_eq!(rows[1]["phase"], "end");
            assert_eq!(dispatches(&sup.worker), 1);
        });
    }

    /// #232: a failed observation write warns with fixed text only, never the ledger error.
    #[test]
    fn f232_failed_end_warning_is_fixed_text() {
        observation_fixture(true, priced_result(None, 0, 0), |sup, db, id, _| {
            assert_eq!(sup.tick().unwrap(), TickOutcome::Dispatched(id));
            let sink = ObservationDiagnostic::default();
            sup.observation_stderr = Some(Box::new(sink.clone()));
            db.execute_batch("CREATE TRIGGER test_reject_end BEFORE INSERT ON ledger_events \
                WHEN NEW.kind='budget_observation' AND json_extract(NEW.payload_json, '$.phase')='end' \
                BEGIN SELECT RAISE(ABORT, 'private diagnostic data'); END;").unwrap();
            assert_eq!(sup.tick().unwrap(), TickOutcome::Completed(id));
            assert_eq!(sup.tick().unwrap(), TickOutcome::Idle);
            let text = String::from_utf8(sink.bytes.borrow().clone()).unwrap();
            assert_eq!(
                text,
                "chela: [supervisor] budget observation not recorded\n"
            );
            assert!(!text.contains("private"));
        });
    }

    /// T8 / b7: a post-admit refusal refunds the carve and does not report a charge.
    #[test]
    fn p4e_t5_refusal_refunds_carve() {
        use chela_context::paid_budget::{BudgetLedger, TaskGuard};
        let dir = tempfile::tempdir().unwrap();
        let ledger = BudgetLedger::new(dir.path().join("budget.db"), 1_000_000);
        let guard = Arc::new(TaskGuard::new(ledger, None, Some(100)));
        let (ceiling, _) = ceiling().with_budget(Arc::clone(&guard), 0.5);
        assert_eq!(guard.remaining(), Some(100));
        let (outcome, status, reason, dispatched, ev) = run_one(
            &ceiling,
            FakeWorker::new("fake").with_enforces(Enforces::NONE),
            "{}",
            "t8",
        );
        assert!(ev
            .iter()
            .all(|e| e.kind.as_deref() != Some("budget_observation")));
        assert!(matches!(outcome, TickOutcome::Refused(_)), "{outcome:?}");
        assert_eq!(status, TaskStatus::Failed);
        assert_eq!(reason.as_deref(), Some("unenforceable:budget"));
        assert_eq!(dispatched, 0);
        assert_eq!(guard.remaining(), Some(100), "the carve is refunded");
        let b = guard.balance();
        assert_eq!((b.carved, b.live), (0, 0), "no carve left held");
        let next = ceiling
            .admit(&Request::default())
            .expect("allowance restored");
        assert_eq!(
            guard.remaining(),
            Some(50),
            "the next admit carves 50 again"
        );
        drop(next);
        assert_eq!(guard.remaining(), Some(100));
    }

    /// T9 / b8: a refusal writes no `start` (no `running` transition) and no
    /// `dispatch_started` ledger row: only `queued`, `leased`, `failed`.
    #[test]
    fn t9_refusal_writes_no_start_or_dispatch_started() {
        let (outcome, status, _reason, dispatched, ev) = run_one(
            &uncapped_ceiling(),
            FakeWorker::new("fake").with_enforces(Enforces::NONE),
            r#"{"caps":{"tools":["bash"]}}"#,
            "t9",
        );
        assert!(matches!(outcome, TickOutcome::Refused(_)), "{outcome:?}");
        assert_eq!(status, TaskStatus::Failed);
        assert_eq!(dispatched, 0);
        assert_eq!(transitions(&ev), ["queued", "leased", "failed"]);
        assert!(dispatch_started(&ev).is_empty(), "no dispatch_started row");
        assert_eq!(terminal_events(&ev), 1);
    }

    /// T10 (GG review round 2): an inherited bounded tool set and a Headless-policy grant
    /// each map to `tools` absolutely; an `Enforces::NONE` worker is refused with
    /// `unenforceable:tools` and 0 dispatches.
    #[test]
    fn t10_inherited_tools_and_headless_policy_refused() {
        for (tag, spec) in [
            ("t10-inherited", "{}"),
            ("t10-headless", r#"{"caps":{"policy":"headless"}}"#),
        ] {
            let (outcome, status, reason, dispatched, _ev) = run_one(
                &uncapped_ceiling(),
                FakeWorker::new("fake")
                    .with_enforces(Enforces::NONE)
                    .script(FakeDispatch::result(
                        &[],
                        result(WorkerStatus::Completed, "done", "ok"),
                    )),
                spec,
                tag,
            );
            assert!(
                matches!(outcome, TickOutcome::Refused(_)),
                "{tag}: {outcome:?}"
            );
            assert_eq!(status, TaskStatus::Failed, "{tag}");
            assert_eq!(reason.as_deref(), Some("unenforceable:tools"), "{tag}");
            assert_eq!(dispatched, 0, "{tag}: weak worker saw no dispatch");
        }
    }

    // ---- P5-b tests (supervisor gate) ----

    /// T1 / b1: with no gate installed the happy path is unchanged apart from the two
    /// `gate_decision` rows (dispatch and accept, both Allow by `default`).
    #[test]
    fn p5b_t1_no_gate_unchanged() {
        let dir = tempfile::tempdir().unwrap();
        let path = db_file(&dir, "p5b-t1");
        let mut db = open(&path);
        let clock = TestClock::new(1_000);
        let cwd = cwd_for(&dir);
        let id = submit(&mut db, &clock, &cwd, "q", "{}", 3);
        let ceiling = ceiling();
        let cadence = FakeCadence::new(0);
        let worker = FakeWorker::new("fake").script(FakeDispatch::result(
            &[],
            result(WorkerStatus::Completed, "done", "ok"),
        ));
        let mut sup = Supervisor::new(
            Ledger::new(&mut db, &clock),
            &ceiling,
            worker,
            cfg(&cwd, "q"),
            &cadence,
        )
        .unwrap();
        assert_eq!(sup.tick().unwrap(), TickOutcome::Dispatched(id));
        assert_eq!(sup.tick().unwrap(), TickOutcome::Completed(id));
        let db2 = open(&path);
        assert_eq!(task_row(&db2, id).status, TaskStatus::Done);
        let ev = ledger::events(&db2, id).unwrap();
        assert_eq!(transitions(&ev), ["queued", "leased", "running", "done"]);
        assert_eq!(dispatch_started(&ev).len(), 1);
        assert_eq!(dispatches(&sup.worker), 1);
        let rows = gate_rows(&db2, id);
        assert_eq!(rows.len(), 2, "one dispatch and one accept decision");
        let dispatch_id = dispatch_started(&ev)[0].dispatch_id.clone().unwrap();
        assert_eq!(rows[0].0, format!("gate:dispatch:{dispatch_id}"));
        assert_eq!(rows[1].0, format!("gate:accept:{dispatch_id}"));
        assert_eq!(rows[0].1, "sup-1");
        assert_eq!(rows[1].1, "sup-1");
        let payloads = gate_payloads(&db2, id);
        assert_eq!(payloads[0]["point"], "dispatch");
        assert_eq!(payloads[0]["decision"], "allow");
        assert_eq!(payloads[0]["by"], "default");
        assert_eq!(payloads[0]["reason"], "");
        assert_eq!(payloads[1]["point"], "accept");
        assert_eq!(payloads[1]["decision"], "allow");
        assert_eq!(payloads[1]["by"], "default");
        assert_eq!(payloads[1]["reason"], "");
    }

    /// T2 / b2: a Dispatch Deny refuses the task (`gate_denied:<reason>`) with no worker
    /// dispatch and no `dispatch_started` event.
    #[test]
    fn p5b_t2_dispatch_deny_refuses_no_worker() {
        let dir = tempfile::tempdir().unwrap();
        let path = db_file(&dir, "p5b-t2");
        let mut db = open(&path);
        let clock = TestClock::new(1_000);
        let cwd = cwd_for(&dir);
        let id = submit(&mut db, &clock, &cwd, "q", "{}", 3);
        let ceiling = ceiling();
        let cadence = FakeCadence::new(0);
        let worker = FakeWorker::new("fake").script(FakeDispatch::result(
            &[],
            result(WorkerStatus::Completed, "done", "must not run"),
        ));
        let mut sup = Supervisor::new(
            Ledger::new(&mut db, &clock),
            &ceiling,
            worker,
            cfg(&cwd, "q"),
            &cadence,
        )
        .unwrap()
        .with_gate(composed(vec![StubGate::all(
            "deny-gate",
            Answer::Deny("no way"),
        )]));
        assert_eq!(sup.tick().unwrap(), TickOutcome::Refused(id));
        let db2 = open(&path);
        let row = task_row(&db2, id);
        assert_eq!((row.status, row.attempt), (TaskStatus::Failed, 1));
        assert_eq!(row.reason.as_deref(), Some("gate_denied:no way"));
        assert_eq!(dispatches(&sup.worker), 0, "worker must never be called");
        let ev = ledger::events(&db2, id).unwrap();
        assert_eq!(transitions(&ev), ["queued", "leased", "running", "failed"]);
        assert!(dispatch_started(&ev).is_empty(), "no dispatch_started row");
        assert_eq!(terminal_events(&ev), 1);
        let payloads = gate_payloads(&db2, id);
        assert_eq!(payloads.len(), 1, "dispatch denied, accept never reached");
        assert_eq!(payloads[0]["point"], "dispatch");
        assert_eq!(payloads[0]["decision"], "deny");
        assert_eq!(payloads[0]["reason"], "no way");
        assert_eq!(payloads[0]["by"], "deny-gate");
        assert_eq!(sup.tick().unwrap(), TickOutcome::Idle, "not retried");
    }

    /// T3 / b3: a Dispatch NeedHuman blocks the task with the approval reason token and
    /// runs no worker.
    #[test]
    fn p5b_t3_dispatch_need_human_blocks() {
        let dir = tempfile::tempdir().unwrap();
        let path = db_file(&dir, "p5b-t3");
        let mut db = open(&path);
        let clock = TestClock::new(1_000);
        let cwd = cwd_for(&dir);
        let id = submit(&mut db, &clock, &cwd, "q", "{}", 3);
        let ceiling = ceiling();
        let cadence = FakeCadence::new(0);
        let worker = FakeWorker::new("fake").script(FakeDispatch::result(
            &[],
            result(WorkerStatus::Completed, "done", "must not run"),
        ));
        let mut sup = Supervisor::new(
            Ledger::new(&mut db, &clock),
            &ceiling,
            worker,
            cfg(&cwd, "q"),
            &cadence,
        )
        .unwrap()
        .with_gate(composed(vec![StubGate::all(
            "human-gate",
            Answer::NeedHuman("ask first"),
        )]));
        assert_eq!(sup.tick().unwrap(), TickOutcome::Blocked(id));
        let db2 = open(&path);
        let row = task_row(&db2, id);
        assert_eq!((row.status, row.attempt), (TaskStatus::Blocked, 1));
        let ev = ledger::events(&db2, id).unwrap();
        let decision = ev
            .iter()
            .find(|e| e.kind.as_deref() == Some("gate_decision"))
            .expect("gate_decision row");
        let dispatch_id = decision.dispatch_id.clone().expect("dispatch id");
        assert_eq!(
            row.reason.as_deref(),
            Some(format!("awaiting_approval:gate:dispatch:{dispatch_id}").as_str())
        );
        assert_eq!(dispatches(&sup.worker), 0, "no worker call");
        assert!(dispatch_started(&ev).is_empty(), "no dispatch_started row");
        assert_eq!(transitions(&ev), ["queued", "leased", "running", "blocked"]);
        assert_eq!(terminal_events(&ev), 0);
        let payloads = gate_payloads(&db2, id);
        assert_eq!(payloads.len(), 1);
        assert_eq!(payloads[0]["point"], "dispatch");
        assert_eq!(payloads[0]["decision"], "need_human");
        assert_eq!(payloads[0]["reason"], "ask first");
        assert_eq!(payloads[0]["by"], "human-gate");
        assert_eq!(sup.tick().unwrap(), TickOutcome::Idle, "not retried");
    }

    /// T4 / b4: an Accept Deny fails the task (`gate_denied:<reason>`) and keeps the
    /// original result JSON.
    #[test]
    fn p5b_t4_accept_deny_fails_keeps_result() {
        let dir = tempfile::tempdir().unwrap();
        let path = db_file(&dir, "p5b-t4");
        let mut db = open(&path);
        let clock = TestClock::new(1_000);
        let cwd = cwd_for(&dir);
        let id = submit(&mut db, &clock, &cwd, "q", "{}", 3);
        let ceiling = ceiling();
        let cadence = FakeCadence::new(0);
        let worker = FakeWorker::new("fake").script(FakeDispatch::result(
            &[],
            result(WorkerStatus::Completed, "done", "ok"),
        ));
        let mut sup = Supervisor::new(
            Ledger::new(&mut db, &clock),
            &ceiling,
            worker,
            cfg(&cwd, "q"),
            &cadence,
        )
        .unwrap()
        .with_gate(composed(vec![StubGate::per_point(
            "acc-gate",
            Answer::Allow,
            Answer::Deny("bad result"),
        )]));
        assert_eq!(sup.tick().unwrap(), TickOutcome::Dispatched(id));
        assert_eq!(sup.tick().unwrap(), TickOutcome::Completed(id));
        let db2 = open(&path);
        let row = task_row(&db2, id);
        assert_eq!(row.status, TaskStatus::Failed);
        assert_eq!(row.reason.as_deref(), Some("gate_denied:bad result"));
        let stored: WorkerResult =
            serde_json::from_str(row.result_json.as_deref().expect("result kept")).unwrap();
        assert_eq!(stored.summary, "ok");
        assert_eq!(dispatches(&sup.worker), 1);
        let ev = ledger::events(&db2, id).unwrap();
        assert_eq!(transitions(&ev), ["queued", "leased", "running", "failed"]);
        assert_eq!(terminal_events(&ev), 1);
        let payloads = gate_payloads(&db2, id);
        assert_eq!(payloads.len(), 2);
        assert_eq!(payloads[1]["point"], "accept");
        assert_eq!(payloads[1]["decision"], "deny");
        assert_eq!(payloads[1]["reason"], "bad result");
        assert_eq!(payloads[1]["by"], "acc-gate");
    }

    /// T5 / b5: an Accept NeedHuman blocks the task with the approval reason token.
    #[test]
    fn p5b_t5_accept_need_human_blocks() {
        let dir = tempfile::tempdir().unwrap();
        let path = db_file(&dir, "p5b-t5");
        let mut db = open(&path);
        let clock = TestClock::new(1_000);
        let cwd = cwd_for(&dir);
        let id = submit(&mut db, &clock, &cwd, "q", "{}", 3);
        let ceiling = ceiling();
        let cadence = FakeCadence::new(0);
        let worker = FakeWorker::new("fake").script(FakeDispatch::result(
            &[],
            result(WorkerStatus::Completed, "done", "ok"),
        ));
        let mut sup = Supervisor::new(
            Ledger::new(&mut db, &clock),
            &ceiling,
            worker,
            cfg(&cwd, "q"),
            &cadence,
        )
        .unwrap()
        .with_gate(composed(vec![StubGate::per_point(
            "acc-human",
            Answer::Allow,
            Answer::NeedHuman("review"),
        )]));
        assert_eq!(sup.tick().unwrap(), TickOutcome::Dispatched(id));
        assert_eq!(sup.tick().unwrap(), TickOutcome::Blocked(id));
        let db2 = open(&path);
        let row = task_row(&db2, id);
        assert_eq!((row.status, row.attempt), (TaskStatus::Blocked, 1));
        let ev = ledger::events(&db2, id).unwrap();
        let dispatch_id = dispatch_started(&ev)[0]
            .dispatch_id
            .clone()
            .expect("dispatch id");
        assert_eq!(
            row.reason.as_deref(),
            Some(format!("awaiting_approval:gate:accept:{dispatch_id}").as_str())
        );
        assert_eq!(
            row.result_json,
            Some(result_json(&result(WorkerStatus::Completed, "done", "ok")))
        );
        assert_eq!(dispatches(&sup.worker), 1);
        assert_eq!(transitions(&ev), ["queued", "leased", "running", "blocked"]);
        let payloads = gate_payloads(&db2, id);
        assert_eq!(payloads.len(), 2);
        assert_eq!(payloads[1]["point"], "accept");
        assert_eq!(payloads[1]["retained_result"], true);
        assert_eq!(payloads[1]["decision"], "need_human");
        assert_eq!(payloads[1]["reason"], "review");
        assert_eq!(payloads[1]["by"], "acc-human");
    }

    /// T6 / b6: a Failed worker result is not gated at Accept (no accept decision row is
    /// written; the task becomes `failed`).
    #[test]
    fn p5b_t6_failed_result_not_gated() {
        let dir = tempfile::tempdir().unwrap();
        let path = db_file(&dir, "p5b-t6");
        let mut db = open(&path);
        let clock = TestClock::new(1_000);
        let cwd = cwd_for(&dir);
        let id = submit(&mut db, &clock, &cwd, "q", "{}", 3);
        let ceiling = ceiling();
        let cadence = FakeCadence::new(0);
        let worker = FakeWorker::new("fake").script(FakeDispatch::result(
            &[],
            result(WorkerStatus::Failed, "worker failed", "nope"),
        ));
        let (gate, calls) = StubGate::per_point(
            "no-accept",
            Answer::Allow,
            Answer::Deny("must not be asked"),
        )
        .counted();
        let mut sup = Supervisor::new(
            Ledger::new(&mut db, &clock),
            &ceiling,
            worker,
            cfg(&cwd, "q"),
            &cadence,
        )
        .unwrap()
        .with_gate(composed(vec![gate]));
        assert_eq!(sup.tick().unwrap(), TickOutcome::Dispatched(id));
        assert_eq!(sup.tick().unwrap(), TickOutcome::Completed(id));
        let db2 = open(&path);
        let row = task_row(&db2, id);
        assert_eq!(row.status, TaskStatus::Failed);
        assert_eq!(row.reason.as_deref(), Some("worker failed"));
        assert_eq!(calls.load(Ordering::SeqCst), 1, "only Dispatch was asked");
        let payloads = gate_payloads(&db2, id);
        assert_eq!(payloads.len(), 1, "no accept gate_decision row");
        assert_eq!(payloads[0]["point"], "dispatch");
    }

    /// T7 / b7: a transient failure to append `gate_decision` is retried next tick with
    /// the cached verdict (the gate is asked once per point) and the row is written once.
    #[test]
    fn p5b_t7_verdict_cached_across_retry() {
        let dir = tempfile::tempdir().unwrap();
        let path = db_file(&dir, "p5b-t7");
        let mut db = open(&path);
        let clock = TestClock::new(1_000);
        let cwd = cwd_for(&dir);
        let id = submit(&mut db, &clock, &cwd, "q", "{}", 3);
        let ceiling = ceiling();
        let cadence = FakeCadence::new(0);
        let worker = FakeWorker::new("fake").script(FakeDispatch::result(
            &[],
            result(WorkerStatus::Completed, "done", "ok"),
        ));
        let (gate, calls) = StubGate::all("counted", Answer::Allow).counted();
        let mut sup = Supervisor::new(
            Ledger::new(&mut db, &clock),
            &ceiling,
            worker,
            cfg(&cwd, "q"),
            &cadence,
        )
        .unwrap()
        .with_gate(composed(vec![gate]));
        let db2 = open(&path);

        // Dispatch point: the verdict is evaluated and cached, the append fails.
        fail_gate_decision(&db2);
        let err = sup.tick().unwrap_err();
        assert!(matches!(&err, SupervisorError::Ledger(_)), "{err:?}");
        assert!(
            format!("{err:?}").contains("injected gate_decision failure"),
            "{err:?}"
        );
        assert_eq!(calls.load(Ordering::SeqCst), 1, "gate asked once");
        assert_eq!(dispatches(&sup.worker), 0);
        assert_eq!(task_row(&db2, id).status, TaskStatus::Running);

        drop_test_trigger(&db2, "test_fail_gate_decision");
        assert_eq!(sup.tick().unwrap(), TickOutcome::Dispatched(id));
        assert_eq!(
            calls.load(Ordering::SeqCst),
            1,
            "the cached verdict is reused"
        );
        assert_eq!(dispatches(&sup.worker), 1);
        assert_eq!(gate_rows(&db2, id).len(), 1, "event written once");

        // Accept point: the collected result is kept and the cached verdict reused.
        fail_gate_decision(&db2);
        let err = sup.tick().unwrap_err();
        assert!(matches!(&err, SupervisorError::Ledger(_)), "{err:?}");
        assert_eq!(calls.load(Ordering::SeqCst), 2, "accept asked once");
        assert_eq!(collects(&sup.worker), 1);
        assert_eq!(task_row(&db2, id).status, TaskStatus::Running);

        drop_test_trigger(&db2, "test_fail_gate_decision");
        assert_eq!(sup.tick().unwrap(), TickOutcome::Completed(id));
        assert_eq!(
            calls.load(Ordering::SeqCst),
            2,
            "the cached accept verdict is reused"
        );
        assert_eq!(
            collects(&sup.worker),
            1,
            "the result was never re-collected"
        );
        assert_eq!(gate_rows(&db2, id).len(), 2);
        let ev = ledger::events(&db2, id).unwrap();
        assert_eq!(transitions(&ev), ["queued", "leased", "running", "done"]);
        assert_eq!(
            transitions(&ev).len() + dispatch_started(&ev).len() + gate_rows(&db2, id).len(),
            ev.len(),
            "no duplicate rows"
        );
    }

    /// T8: the `gate_decision` payload has exactly the planned keys and values, and rows
    /// are keyed `gate:<point>:<dispatch_id>` with the supervisor owner as actor.
    #[test]
    fn p5b_t8_gate_decision_payload_shape() {
        let dir = tempfile::tempdir().unwrap();
        let path = db_file(&dir, "p5b-t8");
        let mut db = open(&path);
        let clock = TestClock::new(1_000);
        let cwd = cwd_for(&dir);
        let id = submit(&mut db, &clock, &cwd, "q", "{}", 3);
        let ceiling = ceiling();
        let cadence = FakeCadence::new(0);
        let worker = FakeWorker::new("fake").script(FakeDispatch::result(
            &[],
            result(WorkerStatus::Completed, "done", "ok"),
        ));
        let mut sup = Supervisor::new(
            Ledger::new(&mut db, &clock),
            &ceiling,
            worker,
            cfg(&cwd, "q"),
            &cadence,
        )
        .unwrap()
        .with_gate(composed(vec![StubGate::all("shape-gate", Answer::Allow)]));
        assert_eq!(sup.tick().unwrap(), TickOutcome::Dispatched(id));
        assert_eq!(sup.tick().unwrap(), TickOutcome::Completed(id));
        let db2 = open(&path);
        let ev = ledger::events(&db2, id).unwrap();
        let dispatch_id = dispatch_started(&ev)[0]
            .dispatch_id
            .clone()
            .expect("dispatch id");
        let rows = gate_rows(&db2, id);
        assert_eq!(rows.len(), 2);
        let keys: BTreeSet<&str> = BTreeSet::from([
            "point",
            "decision",
            "reason",
            "by",
            "dispatch_id",
            "task_id",
            "chain",
        ]);
        for (index, point) in ["dispatch", "accept"].into_iter().enumerate() {
            assert_eq!(rows[index].0, format!("gate:{point}:{dispatch_id}"));
            assert_eq!(rows[index].1, "sup-1");
            let p: serde_json::Value = serde_json::from_str(&rows[index].2).unwrap();
            let got: BTreeSet<&str> = p
                .as_object()
                .expect("object")
                .keys()
                .map(String::as_str)
                .collect();
            assert_eq!(got, keys, "{point}");
            assert_eq!(p["point"], point);
            assert_eq!(p["decision"], "allow");
            assert_eq!(p["reason"], "");
            assert_eq!(p["by"], "shape-gate");
            assert_eq!(p["dispatch_id"], dispatch_id.as_str());
            assert_eq!(p["task_id"], serde_json::json!(id));
        }
    }

    /// T9 / b8: a panicking gate is Deny via `Composed` (`gate_panic:<id>`) and refuses
    /// the dispatch without calling the worker.
    #[test]
    fn p5b_t9_panicking_gate_refuses() {
        let dir = tempfile::tempdir().unwrap();
        let path = db_file(&dir, "p5b-t9");
        let mut db = open(&path);
        let clock = TestClock::new(1_000);
        let cwd = cwd_for(&dir);
        let id = submit(&mut db, &clock, &cwd, "q", "{}", 3);
        let ceiling = ceiling();
        let cadence = FakeCadence::new(0);
        let worker = FakeWorker::new("fake").script(FakeDispatch::result(
            &[],
            result(WorkerStatus::Completed, "done", "must not run"),
        ));
        let mut sup = Supervisor::new(
            Ledger::new(&mut db, &clock),
            &ceiling,
            worker,
            cfg(&cwd, "q"),
            &cadence,
        )
        .unwrap()
        .with_gate(composed(vec![StubGate::all("boom-gate", Answer::Panic)]));
        assert_eq!(sup.tick().unwrap(), TickOutcome::Refused(id));
        let db2 = open(&path);
        let row = task_row(&db2, id);
        assert_eq!(row.status, TaskStatus::Failed);
        assert_eq!(
            row.reason.as_deref(),
            Some("gate_denied:gate_panic:boom-gate")
        );
        assert_eq!(dispatches(&sup.worker), 0);
        let ev = ledger::events(&db2, id).unwrap();
        assert!(dispatch_started(&ev).is_empty());
        let payloads = gate_payloads(&db2, id);
        assert_eq!(payloads.len(), 1);
        assert_eq!(payloads[0]["decision"], "deny");
        assert_eq!(payloads[0]["reason"], "gate_panic:boom-gate");
        assert_eq!(payloads[0]["by"], "boom-gate");
    }

    /// An Allow from a named gate still requires a human decision on the reported command.
    #[test]
    fn p5c2b2a_t1_t17_irreversible_report_blocks() {
        let dir = tempfile::tempdir().unwrap();
        let path = db_file(&dir, "p5b-t10");
        let mut db = open(&path);
        let clock = TestClock::new(1_000);
        let cwd = cwd_for(&dir);
        let id = submit(&mut db, &clock, &cwd, "q", "{}", 3);
        let ceiling = ceiling();
        let cadence = FakeCadence::new(0);
        let mut wire = serde_json::to_value(result(WorkerStatus::Completed, "done", "ok")).unwrap();
        wire["irreversible_requests"] = serde_json::json!([
            {"tool":"bash", "action":"git_push", "command":"git push origin topic", "approvable":true},
            {"tool":"monitor_start", "action":"git_push", "command":"git push origin other", "approvable":true}
        ]);
        let worker = FakeWorker::new("fake").script(FakeDispatch::result(
            &[],
            serde_json::from_value(wire).unwrap(),
        ));
        let (gate, seen) = StubGate::all("record", Answer::Allow).recording();
        let mut sup = Supervisor::new(
            Ledger::new(&mut db, &clock),
            &ceiling,
            worker,
            cfg(&cwd, "q"),
            &cadence,
        )
        .unwrap()
        .with_gate(composed(vec![gate]).with_irreversible_approvers(&["record"]));
        assert_eq!(sup.tick().unwrap(), TickOutcome::Dispatched(id));
        assert_eq!(sup.tick().unwrap(), TickOutcome::Blocked(id));
        let db2 = open(&path);
        let ev = ledger::events(&db2, id).unwrap();
        let dispatch_id = dispatch_started(&ev)[0].dispatch_id.as_deref().unwrap();
        let seen = seen.lock().unwrap();
        assert_eq!(seen.len(), 2, "Dispatch and Irreversible, not Accept");
        assert_eq!(seen[0].point, GatePoint::Dispatch);
        assert_eq!(seen[1].point, GatePoint::Irreversible);
        assert_eq!(seen[1].action, "git_push");
        assert!(seen.iter().all(|ctx| ctx.chain_len == 0));
        assert_eq!(seen[1].dispatch_id.as_deref(), Some(dispatch_id));
        let row = ledger::get(&db2, id).unwrap().unwrap();
        assert_eq!(
            row.reason.unwrap(),
            format!("awaiting_approval:gate:irreversible:{dispatch_id}")
        );
        let saved: serde_json::Value = serde_json::from_str(&row.result_json.unwrap()).unwrap();
        assert_eq!(saved["irreversible_requests"].as_array().unwrap().len(), 2);
        let payloads = gate_payloads(&db2, id);
        assert_eq!(payloads[1]["decision"], "need_human");
        assert_eq!(payloads[1]["gate_decision"], "allow");
        assert_eq!(payloads[1]["command"], "git push origin topic");
    }

    #[test]
    fn p5d_t3_t7a_supervisor_grant() {
        use sha2::{Digest, Sha256};
        let command = "chela -p x";
        let grant = issued_test_grant_for(command, "agent_spawn");
        assert_eq!(grant.tool, "bash");
        assert_eq!(grant.action, "agent_spawn");
        assert_eq!(
            grant.sha256,
            format!("{:x}", Sha256::digest(command.as_bytes()))
        );
    }

    /// Issue a real grant from an inert fake-worker report and a matching ledger approval.
    pub(crate) fn issued_test_grant(command: &str) -> IrreversibleGrant {
        issued_test_grant_for(command, "git_push")
    }

    fn issued_test_grant_for(command: &str, action: &str) -> IrreversibleGrant {
        use sha2::{Digest, Sha256};
        let dir = tempfile::tempdir().unwrap();
        let path = db_file(&dir, "issued-grant");
        let mut db = open(&path);
        let clock = TestClock::new(1_000);
        let cwd = cwd_for(&dir);
        let id = submit(&mut db, &clock, &cwd, "q", "{}", 3);
        let ceiling = ceiling();
        let cadence = FakeCadence::new(0);
        let mut report = result(WorkerStatus::Completed, "done", "ok");
        report
            .irreversible_requests
            .push(chela_context::worker_result::IrreversibleRequest {
                tool: "bash".into(),
                action: action.into(),
                command: command.into(),
                approvable: true,
                unapprovable_reason: None,
            });
        let worker = FakeWorker::new("fake")
            .script(FakeDispatch::result(&[], report))
            .script(FakeDispatch::result(
                &[],
                result(WorkerStatus::Completed, "done", "ok"),
            ));
        let mut sup = Supervisor::new(
            Ledger::new(&mut db, &clock),
            &ceiling,
            worker,
            cfg(&cwd, "q"),
            &cadence,
        )
        .unwrap();
        assert_eq!(sup.tick().unwrap(), TickOutcome::Dispatched(id));
        let outcome = sup.tick().unwrap();
        let conn = open(&path);
        let request = gate_payloads(&conn, id)
            .into_iter()
            .find(|p| p["point"] == "irreversible")
            .expect("irreversible audit row");
        assert!(
            request.get("invalid_irreversible_request").is_none(),
            "invalid report: {request}"
        );
        assert_eq!(outcome, TickOutcome::Blocked(id));
        let row = task_row(&conn, id);
        let dispatch = blocked_dispatch(&row, "irreversible");
        let saved: serde_json::Value = serde_json::from_str(&row.result_json.unwrap()).unwrap();
        let reports = saved["irreversible_requests"].as_array().unwrap();
        assert_eq!(reports.len(), 1);
        for stage in [&reports[0], &request] {
            assert_eq!(stage["tool"], "bash");
            assert_eq!(stage["action"], action);
            assert_eq!(stage["command"], command);
            assert_eq!(stage["approvable"], true);
        }
        assert_eq!(request["decision"], "need_human");
        assert_eq!(
            request["command_sha256"],
            format!("{:x}", Sha256::digest(command.as_bytes()))
        );
        let approval = serde_json::json!({
            "human": true, "decision": "allow", "point": "irreversible", "approves_dispatch_id": dispatch,
            "tool": request["tool"], "action": request["action"], "command_sha256": request["command_sha256"],
        });
        sup.ledger
            .append_event(
                id,
                EventKind::GateDecision,
                &approval.to_string(),
                Some(&dispatch),
                &format!("gate:human:irreversible:{dispatch}"),
                "human:test",
            )
            .unwrap();
        sup.ledger.unblock(id, "human:test").unwrap();
        assert_eq!(sup.tick().unwrap(), TickOutcome::Dispatched(id));
        let job = &sup.active.as_ref().unwrap().job;
        let grant = job.irreversible_grant.clone().expect("issued grant");
        assert_eq!(grant.call_id, job.call_id());
        grant
    }

    fn r3_report_push() -> WorkerResult {
        let mut report = result(WorkerStatus::Completed, "done", "needs approval");
        report.irreversible_requests.push(IrreversibleRequest {
            tool: "bash".into(),
            action: "git_push".into(),
            command: "git push origin topic".into(),
            approvable: true,
            unapprovable_reason: None,
        });
        report
    }

    fn r3_approve_push(sup: &mut Supervisor<'_, FakeWorker>, observer: &Connection, id: i64) {
        let dispatch = blocked_dispatch(&task_row(observer, id), "irreversible");
        let request = gate_payloads(observer, id)
            .into_iter()
            .find(|p| p["point"] == "irreversible" && p["dispatch_id"] == dispatch)
            .unwrap();
        let approval = serde_json::json!({
            "human": true, "decision": "allow", "point": "irreversible", "approves_dispatch_id": dispatch,
            "tool": request["tool"], "action": request["action"], "command_sha256": request["command_sha256"],
        });
        sup.ledger
            .append_event(
                id,
                EventKind::GateDecision,
                &approval.to_string(),
                Some(&dispatch),
                &format!("gate:human:irreversible:{dispatch}"),
                "human:test",
            )
            .unwrap();
        sup.ledger.unblock(id, "human:test").unwrap();
    }

    // ---- #240.3 supervisor-side anchoring layers, one test per layer ----

    /// K1: an unconsumed human Accept for an earlier block's dispatch does not resolve the
    /// Accept gate of a later dispatch (`lookup_human_verdict(.., Some(&dispatch_id))`). No
    /// other block follows, so only the dispatch binding rejects it.
    #[test]
    fn f240_k1_accept_verdict_is_bound_to_this_dispatch() {
        let dir = tempfile::tempdir().unwrap();
        let path = db_file(&dir, "f240-k1");
        let mut db = open(&path);
        let clock = TestClock::new(1_000);
        let cwd = cwd_for(&dir);
        let id = submit(&mut db, &clock, &cwd, "q", "{}", 5);
        let ceiling = ceiling();
        let cadence = FakeCadence::new(0);
        let completed = result(WorkerStatus::Completed, "done", "later dispatch");
        let mut ledger = Ledger::new(&mut db, &clock);
        // An older ordinary Accept block whose result was discarded.
        let lease = ledger
            .lease_next(&cwd, "q", "fixture", TTL)
            .unwrap()
            .unwrap()
            .lease;
        ledger.start(&lease).unwrap();
        ledger
            .append_event_held(
                &lease,
                EventKind::GateDecision,
                r#"{"point":"accept","decision":"need_human","dispatch_id":"legacy"}"#,
                Some("legacy"),
                "gate:accept:legacy",
                "fixture",
            )
            .unwrap();
        ledger
            .block(&lease, "awaiting_approval:gate:accept:legacy")
            .unwrap();
        let worker = FakeWorker::new("fake").script(FakeDispatch::result(&[], completed));
        let mut sup = Supervisor::new(ledger, &ceiling, worker, cfg(&cwd, "q"), &cadence)
            .unwrap()
            .with_gate(composed(vec![StubGate::per_point(
                "review",
                Answer::Allow,
                Answer::NeedHuman("review"),
            )]));
        let observer = open(&path);
        let stale = record_human_verdict(&mut sup, id, "accept", "legacy", "allow", "", "alice");
        assert_eq!(sup.tick().unwrap(), TickOutcome::Dispatched(id));
        let dispatch = sup
            .active
            .as_ref()
            .unwrap()
            .job
            .dispatch_id
            .as_str()
            .to_owned();
        assert_ne!(dispatch, "legacy");
        assert_eq!(sup.tick().unwrap(), TickOutcome::Blocked(id));
        assert_eq!(
            blocked_dispatch(&task_row(&observer, id), "accept"),
            dispatch
        );
        assert!(!gate_payloads(&observer, id)
            .iter()
            .any(|p| p["consumed_human_event"] == stale));
    }

    /// K7: a Deny recorded at the latest block vetoes even when the Irreversible lookup's own
    /// (earlier) block has an unconsumed Allow (`deny_dispatch` comes from `latest`, not `own`).
    #[test]
    fn f240_k7_latest_block_deny_vetoes_earlier_irreversible_allow() {
        use serde_json::json;
        let mut db = Connection::open_in_memory().unwrap();
        ensure_schema(&db).unwrap();
        let clock = TestClock::new(1_000);
        let dir = tempfile::tempdir().unwrap();
        let cwd = cwd_for(&dir);
        let id = submit(&mut db, &clock, &cwd, "q", "{}", 5);
        let ceiling = ceiling();
        let cadence = FakeCadence::new(0);
        let mut sup = Supervisor::new(
            Ledger::new(&mut db, &clock),
            &ceiling,
            FakeWorker::new("fake"),
            cfg(&cwd, "q"),
            &cadence,
        )
        .unwrap();
        let append = |sup: &mut Supervisor<'_, FakeWorker>,
                      lease: &Lease,
                      key: &str,
                      dispatch: &str,
                      payload: serde_json::Value| {
            sup.ledger
                .append_event_held(
                    lease,
                    EventKind::GateDecision,
                    &payload.to_string(),
                    Some(dispatch),
                    key,
                    "test",
                )
                .unwrap();
        };
        // Block 1: Irreversible at d1, with a human Allow that nothing consumed.
        let lease = sup
            .ledger
            .lease_next(&cwd, "q", "sup", TTL)
            .unwrap()
            .unwrap()
            .lease;
        sup.ledger.start(&lease).unwrap();
        append(
            &mut sup,
            &lease,
            "ask1",
            "d1",
            json!({"point":"irreversible","decision":"need_human","dispatch_id":"d1"}),
        );
        append(
            &mut sup,
            &lease,
            "allow1",
            "d1",
            json!({"human":true,"point":"irreversible","decision":"allow","approves_dispatch_id":"d1"}),
        );
        sup.ledger
            .block(&lease, "awaiting_approval:gate:irreversible:d1")
            .unwrap();
        sup.ledger.unblock(id, "op").unwrap();
        // Block 2 (latest): Dispatch at d2, with a human Deny.
        let lease = sup
            .ledger
            .lease_next(&cwd, "q", "sup", TTL)
            .unwrap()
            .unwrap()
            .lease;
        sup.ledger.start(&lease).unwrap();
        append(
            &mut sup,
            &lease,
            "ask2",
            "d2",
            json!({"point":"dispatch","decision":"need_human","dispatch_id":"d2"}),
        );
        append(
            &mut sup,
            &lease,
            "deny2",
            "d2",
            json!({"human":true,"point":"dispatch","decision":"deny","reason":"no","approves_dispatch_id":"d2"}),
        );
        sup.ledger
            .block(&lease, "awaiting_approval:gate:dispatch:d2")
            .unwrap();
        let (verdict, _) = sup
            .human_verdict(id, GatePoint::Irreversible)
            .unwrap()
            .expect("the latest block's Deny must veto");
        assert_eq!(verdict.decision, GateDecision::Deny("human:no".into()));
    }

    /// R4: the retained-Accept consumed exemption applies only to a supervisor row naming the
    /// same original dispatch (`retained_accept_dispatch_id == original`).
    #[test]
    fn f240_r4_consumed_exemption_needs_the_same_original_dispatch() {
        use serde_json::json;
        for (named, resolves) in [("original", true), ("other", false)] {
            let dir = tempfile::tempdir().unwrap();
            let path = db_file(&dir, &format!("f240-r4-{named}"));
            let mut db = open(&path);
            let clock = TestClock::new(1_000);
            let cwd = cwd_for(&dir);
            let id = submit(&mut db, &clock, &cwd, "q", "{}", 3);
            let mut ledger = Ledger::new(&mut db, &clock);
            let lease = ledger
                .lease_next(&cwd, "q", "fixture", TTL)
                .unwrap()
                .unwrap()
                .lease;
            ledger.start(&lease).unwrap();
            let saved = result_json(&result(WorkerStatus::Completed, "done", "retained bytes"));
            ledger
                .append_event(
                    id,
                    EventKind::GateDecision,
                    &json!({"point":"accept","dispatch_id":"original",
                        "decision":"need_human","retained_result":true})
                    .to_string(),
                    Some("original"),
                    "ask",
                    "fixture",
                )
                .unwrap();
            ledger
                .block_with_result(&lease, "awaiting_approval:gate:accept:original", &saved)
                .unwrap();
            let ceiling = ceiling();
            let cadence = FakeCadence::new(0);
            let mut sup = Supervisor::new(
                ledger,
                &ceiling,
                FakeWorker::new("fake"),
                cfg(&cwd, "q"),
                &cadence,
            )
            .unwrap();
            let human =
                record_human_verdict(&mut sup, id, "accept", "original", "allow", "", "alice");
            // A supervisor Accept-allow row that consumed the human event.
            sup.ledger
                .append_event(
                    id,
                    EventKind::GateDecision,
                    &json!({"point":"accept","decision":"allow",
                        "retained_accept_dispatch_id":named,"consumed_human_event":human})
                    .to_string(),
                    Some("original"),
                    "consumption",
                    "fixture",
                )
                .unwrap();
            let found = sup
                .lookup_human_verdict(id, GatePoint::Accept, Some("original"))
                .unwrap();
            assert_eq!(found.is_some(), resolves, "row names {named}");
        }
    }

    #[test]
    fn p5c2b2b_stale_accept_does_not_accept_granted_result() {
        let dir = tempfile::tempdir().unwrap();
        let path = db_file(&dir, "stale-accept");
        let mut db = open(&path);
        let clock = TestClock::new(1_000);
        let cwd = cwd_for(&dir);
        let id = submit(&mut db, &clock, &cwd, "q", "{}", 5);
        let ceiling = ceiling();
        let cadence = FakeCadence::new(0);
        let completed = result(WorkerStatus::Completed, "done", "grant-bearing completion");
        let mut ledger = Ledger::new(&mut db, &clock);
        // Seed a pre-round-three ordinary Accept block: its result was discarded.
        let lease = ledger
            .lease_next(&cwd, "q", "fixture", TTL)
            .unwrap()
            .unwrap()
            .lease;
        ledger.start(&lease).unwrap();
        ledger
            .append_event_held(
                &lease,
                EventKind::GateDecision,
                r#"{"point":"accept","decision":"need_human","dispatch_id":"legacy"}"#,
                Some("legacy"),
                "gate:accept:legacy",
                "fixture",
            )
            .unwrap();
        ledger
            .block(&lease, "awaiting_approval:gate:accept:legacy")
            .unwrap();
        let worker = FakeWorker::new("fake")
            .script(FakeDispatch::result(&[], r3_report_push()))
            .script(FakeDispatch::result(&[], completed.clone()));
        let (gate, calls) =
            StubGate::per_point("review", Answer::Allow, Answer::NeedHuman("review")).counted();
        let mut sup = Supervisor::new(ledger, &ceiling, worker, cfg(&cwd, "q"), &cadence)
            .unwrap()
            .with_gate(composed(vec![gate]));
        let observer = open(&path);
        let stale = record_human_verdict(&mut sup, id, "accept", "legacy", "allow", "", "alice");
        assert_eq!(sup.tick().unwrap(), TickOutcome::Dispatched(id));
        assert_eq!(sup.tick().unwrap(), TickOutcome::Blocked(id));
        r3_approve_push(&mut sup, &observer, id);
        assert_eq!(sup.tick().unwrap(), TickOutcome::Dispatched(id));
        let job = &sup.active.as_ref().unwrap().job;
        assert!(job.irreversible_grant.is_some());
        let granted = job.dispatch_id.as_str().to_owned();
        let before = calls.load(Ordering::SeqCst);
        assert_eq!(sup.tick().unwrap(), TickOutcome::Blocked(id));
        assert_eq!(calls.load(Ordering::SeqCst), before + 1);
        let row = task_row(&observer, id);
        assert_eq!(blocked_dispatch(&row, "accept"), granted);
        assert_eq!(row.result_json, Some(result_json(&completed)));
        assert!(!gate_payloads(&observer, id)
            .iter()
            .any(|p| p["consumed_human_event"] == stale));
    }

    // P4–P6 and malformed audit evidence: isolated ledger fixtures exercise each
    // retained path without launching real workers or requiring a live provider.
    fn retained_accept_case(mode: &str) {
        use serde_json::json;
        let dir = tempfile::tempdir().unwrap();
        let path = db_file(&dir, mode);
        let mut db = open(&path);
        let clock = TestClock::new(1_000);
        let cwd = cwd_for(&dir);
        let id = submit(&mut db, &clock, &cwd, "q", "{}", 3);
        let mut ledger = Ledger::new(&mut db, &clock);
        let lease = ledger
            .lease_next(&cwd, "q", "fixture", TTL)
            .unwrap()
            .unwrap()
            .lease;
        ledger.start(&lease).unwrap();
        let saved = result_json(&result(WorkerStatus::Completed, "done", "retained bytes"));
        let reason = "awaiting_approval:gate:accept:original";
        let append = |ledger: &mut Ledger<'_>, key: &str, p: serde_json::Value| {
            ledger
                .append_event(
                    id,
                    EventKind::GateDecision,
                    &p.to_string(),
                    Some("original"),
                    key,
                    "fixture",
                )
                .unwrap()
        };
        append(
            &mut ledger,
            "ask",
            json!({"point":"accept", "dispatch_id":"original",
            "decision":"need_human", "retained_result": mode != "human_marker"}),
        );
        if mode == "human_marker" {
            append(
                &mut ledger,
                "fake-marker",
                json!({"point":"accept", "dispatch_id":"original",
                "decision":"need_human", "human":true, "retained_result":true}),
            );
        }
        ledger.block_with_result(&lease, reason, &saved).unwrap();
        let ceiling = ceiling();
        let cadence = FakeCadence::new(0);
        let worker = FakeWorker::new("fake").script(FakeDispatch::result(&[], r3_report_push()));
        let mut sup = Supervisor::new(ledger, &ceiling, worker, cfg(&cwd, "q"), &cadence).unwrap();
        let observer = open(&path);
        match mode {
            "deny" => {
                record_human_verdict(&mut sup, id, "accept", "original", "deny", "no", "alice");
            }
            "foreign_consumption" | "other_dispatch" => {
                let event =
                    record_human_verdict(&mut sup, id, "accept", "original", "allow", "", "alice");
                if mode == "other_dispatch" {
                    assert!(sup
                        .lookup_human_verdict(id, GatePoint::Accept, Some("other"))
                        .unwrap()
                        .is_none());
                    return;
                }
                append(
                    &mut sup.ledger,
                    "foreign-consumption",
                    json!({"point":"dispatch", "decision":"allow",
                    "retained_accept_dispatch_id":"original", "consumed_human_event":event}),
                );
            }
            _ => sup.ledger.unblock(id, "operator").unwrap(),
        }
        let outcome = sup.tick().unwrap();
        let row = task_row(&observer, id);
        if mode == "human_marker" {
            assert_eq!(
                outcome,
                TickOutcome::Dispatched(id),
                "a human row cannot mark a result for Accept"
            );
            return;
        }
        if mode == "deny" {
            assert_eq!(row.status, TaskStatus::Failed);
            assert_eq!(row.reason.as_deref(), Some("gate_denied:human:no"));
            assert_eq!(outcome, TickOutcome::Refused(id));
        } else {
            assert_eq!(outcome, TickOutcome::Blocked(id));
            assert_eq!(blocked_dispatch(&row, "accept"), "original");
        }
        assert_eq!(dispatches(&sup.worker), 0);
        assert_eq!(row.result_json.as_deref(), Some(saved.as_str()));
    }

    #[test]
    fn p5c2b2b_retained_deny_refuses() {
        retained_accept_case("deny");
    }

    #[test]
    fn p5c2b2b_retained_without_verdict_reblocks() {
        retained_accept_case("no_verdict");
    }

    #[test]
    fn p5c2b2b_retained_marker_must_not_be_human() {
        retained_accept_case("human_marker");
    }

    #[test]
    fn p5c2b2b_retained_retry_requires_accept_consumption() {
        retained_accept_case("foreign_consumption");
    }

    #[test]
    fn p5c2b2b_retained_allow_must_name_original_dispatch() {
        retained_accept_case("other_dispatch");
    }

    #[test]
    fn p5c2b2b_accept_resolves_granted_result_without_rerun() {
        let dir = tempfile::tempdir().unwrap();
        let path = db_file(&dir, "accept-granted");
        let mut db = open(&path);
        let clock = TestClock::new(1_000);
        let cwd = cwd_for(&dir);
        let id = submit(&mut db, &clock, &cwd, "q", "{}", 3);
        let ceiling = ceiling();
        let cadence = FakeCadence::new(0);
        let mut report = result(WorkerStatus::Completed, "done", "needs approval");
        report.irreversible_requests.push(IrreversibleRequest {
            tool: "bash".into(),
            action: "git_push".into(),
            command: "git push origin topic".into(),
            approvable: true,
            unapprovable_reason: None,
        });
        let completed = result(WorkerStatus::Completed, "done", "original completion");
        let worker = FakeWorker::new("fake")
            .script(FakeDispatch::result(&[], report))
            .script(FakeDispatch::result(&[], completed.clone()));
        let mut sup = Supervisor::new(
            Ledger::new(&mut db, &clock),
            &ceiling,
            worker,
            cfg(&cwd, "q"),
            &cadence,
        )
        .unwrap()
        .with_gate(composed(vec![StubGate::per_point(
            "review",
            Answer::Allow,
            Answer::NeedHuman("review result"),
        )]));
        let observer = open(&path);
        assert_eq!(sup.tick().unwrap(), TickOutcome::Dispatched(id));
        assert_eq!(sup.tick().unwrap(), TickOutcome::Blocked(id));
        let dispatch = blocked_dispatch(&task_row(&observer, id), "irreversible");
        let request = gate_payloads(&observer, id)
            .into_iter()
            .find(|p| p["point"] == "irreversible")
            .unwrap();
        let approval = serde_json::json!({
            "human": true, "decision": "allow", "point": "irreversible", "approves_dispatch_id": dispatch,
            "tool": request["tool"], "action": request["action"], "command_sha256": request["command_sha256"],
        });
        sup.ledger
            .append_event(
                id,
                EventKind::GateDecision,
                &approval.to_string(),
                Some(&dispatch),
                &format!("gate:human:irreversible:{dispatch}"),
                "human:test",
            )
            .unwrap();
        sup.ledger.unblock(id, "human:test").unwrap();
        assert_eq!(sup.tick().unwrap(), TickOutcome::Dispatched(id));
        assert!(sup
            .active
            .as_ref()
            .unwrap()
            .job
            .irreversible_grant
            .is_some());
        assert_eq!(sup.tick().unwrap(), TickOutcome::Blocked(id));
        let accept = blocked_dispatch(&task_row(&observer, id), "accept");
        let human = record_human_verdict(&mut sup, id, "accept", &accept, "allow", "", "alice");
        // Restart the supervisor to prove resolution does not rely on its in-memory state.
        drop(sup);
        let mut sup = Supervisor::new(
            Ledger::new(&mut db, &clock),
            &ceiling,
            FakeWorker::new("fake").script(FakeDispatch::result(&[], completed.clone())),
            cfg(&cwd, "q"),
            &cadence,
        )
        .unwrap();
        observer
            .execute_batch(
                "CREATE TRIGGER fail_accept_completion BEFORE UPDATE OF status ON ledger_tasks \
             WHEN NEW.status = 'done' BEGIN SELECT RAISE(ABORT, 'retry'); END;",
            )
            .unwrap();
        let first = sup.tick();
        assert_eq!(
            dispatches(&sup.worker),
            0,
            "Accept approval relaunched the worker: {first:?}"
        );
        assert!(matches!(first, Err(SupervisorError::Ledger(_))));
        assert!(gate_payloads(&observer, id)
            .iter()
            .any(|p| p["consumed_human_event"] == human));
        observer
            .execute_batch("DROP TRIGGER fail_accept_completion")
            .unwrap();
        // Lose the lease after the audit append but before the terminal write. The
        // same approval can resolve this saved result, not authorize another launch.
        drop(sup);
        clock.advance(TTL + 1);
        let mut sup = Supervisor::new(
            Ledger::new(&mut db, &clock),
            &ceiling,
            FakeWorker::new("fake"),
            cfg(&cwd, "q"),
            &cadence,
        )
        .unwrap();
        assert_eq!(sup.tick().unwrap(), TickOutcome::Completed(id));
        assert_eq!(dispatches(&sup.worker), 0);
        let row = task_row(&observer, id);
        assert_eq!(row.status, TaskStatus::Done);
        assert_eq!(
            row.result_json.as_deref(),
            Some(result_json(&completed).as_str())
        );
        let events = ledger::events(&observer, id).unwrap();
        assert_eq!(dispatch_started(&events).len(), 2);
        let payloads = gate_payloads(&observer, id);
        assert_eq!(
            payloads
                .iter()
                .filter(|p| p["point"] == "irreversible" && p["decision"] == "need_human")
                .count(),
            1
        );
        assert_eq!(
            payloads
                .iter()
                .filter(|p| p["point"] == "irreversible_grant")
                .count(),
            1
        );
        let mut retained = payloads.iter().filter(|p| {
            p["point"] == "accept"
                && p["dispatch_id"] == accept
                && p["retained_accept_dispatch_id"] == accept
                && p["consumed_human_event"] == human
        });
        let row = retained.next().expect("missing retained Accept audit row");
        assert!(row.get("chain").is_none(), "unexpected chain: {row}");
        assert!(
            retained.next().is_none(),
            "duplicate retained Accept audit row"
        );
    }

    #[test]
    fn p5c2b2b_grant_checks_ledger_evidence_and_duplicate_write() {
        use serde_json::json;
        use sha2::{Digest, Sha256};
        let command = "git push origin topic";
        let digest = format!("{:x}", Sha256::digest(command.as_bytes()));
        for case in [
            "control",
            "not approvable",
            "human digest",
            "human tool",
            "human action",
            "stored bytes",
            "older request",
            "newer block",
            "tool",
            "duplicate",
        ] {
            let dir = tempfile::tempdir().unwrap();
            let path = db_file(&dir, "grant-evidence");
            let mut db = open(&path);
            let clock = TestClock::new(1_000);
            let cwd = cwd_for(&dir);
            let id = submit(&mut db, &clock, &cwd, "q", "{}", 3);
            let ceiling = ceiling();
            let cadence = FakeCadence::new(0);
            let worker = FakeWorker::new("fake").script(FakeDispatch::result(
                &[],
                result(WorkerStatus::Completed, "done", "ok"),
            ));
            let mut sup = Supervisor::new(
                Ledger::new(&mut db, &clock),
                &ceiling,
                worker,
                cfg(&cwd, "q"),
                &cadence,
            )
            .unwrap();
            let append =
                |sup: &mut Supervisor<'_, FakeWorker>, key: &str, payload: serde_json::Value| {
                    sup.ledger
                        .append_event(
                            id,
                            EventKind::GateDecision,
                            &payload.to_string(),
                            None,
                            key,
                            "test",
                        )
                        .unwrap();
                };
            let block = |sup: &mut Supervisor<'_, FakeWorker>, dispatch: &str| {
                let lease = sup
                    .ledger
                    .lease_next(&cwd, "q", "sup", TTL)
                    .unwrap()
                    .unwrap()
                    .lease;
                sup.ledger.start(&lease).unwrap();
                sup.ledger
                    .block(
                        &lease,
                        &format!("awaiting_approval:gate:irreversible:{dispatch}"),
                    )
                    .unwrap();
            };
            block(&mut sup, "approved");
            let tool = if case == "tool" {
                "monitor_start"
            } else {
                "bash"
            };
            let request = |dispatch, bytes| {
                json!({"point":"irreversible", "decision":"need_human", "dispatch_id":dispatch,
                "approvable":case != "not approvable", "tool":tool, "action":"git_push", "command":bytes,
                "command_sha256":digest})
            };
            let stored = if case == "stored bytes" || case == "older request" {
                "git push origin different"
            } else {
                command
            };
            append(&mut sup, "ask", request("approved", stored));
            if case == "older request" {
                // Append a valid late row for an older dispatch so a lookup without the
                // dispatch filter picks it instead of the invalid matching request.
                append(&mut sup, "older-ask", request("older", command));
            }
            let human_digest = if case == "human digest" {
                "0".repeat(64)
            } else {
                digest.clone()
            };
            let human_tool = if case == "human tool" {
                "monitor_start"
            } else {
                tool
            };
            let human_action = if case == "human action" {
                "gh_pr_merge"
            } else {
                "git_push"
            };
            append(
                &mut sup,
                "human",
                json!({"point":"irreversible", "decision":"allow", "human":true,
                "approves_dispatch_id":"approved", "tool":human_tool, "action":human_action, "command_sha256":human_digest}),
            );
            sup.ledger.unblock(id, "test").unwrap();
            if case == "newer block" {
                block(&mut sup, "newer");
                append(&mut sup, "newer-ask", request("newer", command));
                sup.ledger.unblock(id, "test").unwrap();
            }
            let observer = open(&path);
            if case == "duplicate" {
                // Pause before the grant path to learn the new dispatch ID; the seeded
                // key deliberately has no consumption marker, so we reach Duplicate.
                observer.execute_batch("CREATE TRIGGER fail_gate BEFORE INSERT ON ledger_events WHEN NEW.kind = 'gate_decision' BEGIN SELECT RAISE(ABORT, 'retry'); END;").unwrap();
                assert!(matches!(sup.tick(), Err(SupervisorError::Ledger(_))));
                observer.execute_batch("DROP TRIGGER fail_gate").unwrap();
                let dispatch = sup.active.as_ref().unwrap().job.dispatch_id.to_string();
                append(
                    &mut sup,
                    &format!("gate:irreversible_grant:{dispatch}"),
                    json!({"point":"irreversible_grant"}),
                );
            }
            assert_eq!(sup.tick().unwrap(), TickOutcome::Dispatched(id), "{case}");
            assert_eq!(
                sup.active
                    .as_ref()
                    .unwrap()
                    .job
                    .irreversible_grant
                    .is_some(),
                case == "control",
                "{case}"
            );
            assert_eq!(
                gate_payloads(&observer, id)
                    .iter()
                    .filter(|p| p["point"] == "irreversible_grant"
                        && p.get("consumed_human_event").is_some())
                    .count(),
                usize::from(case == "control"),
                "{case}"
            );
        }
    }

    #[test]
    fn p5c2b2b_irreversible_verdict_is_point_dispatch_and_consumption_bound() {
        use serde_json::json;
        let mut db = Connection::open_in_memory().unwrap();
        ensure_schema(&db).unwrap();
        let clock = TestClock::new(1_000);
        let dir = tempfile::tempdir().unwrap();
        let cwd = cwd_for(&dir);
        let id = submit(&mut db, &clock, &cwd, "q", "{}", 3);
        let ceiling = ceiling();
        let cadence = FakeCadence::new(0);
        let mut sup = Supervisor::new(
            Ledger::new(&mut db, &clock),
            &ceiling,
            FakeWorker::new("fake"),
            cfg(&cwd, "q"),
            &cadence,
        )
        .unwrap();
        let lease = sup
            .ledger
            .lease_next(&cwd, "q", "sup", TTL)
            .unwrap()
            .unwrap()
            .lease;
        sup.ledger.start(&lease).unwrap();
        sup.ledger
            .block(&lease, "awaiting_approval:gate:irreversible:d2")
            .unwrap();
        let append =
            |sup: &mut Supervisor<'_, FakeWorker>, key: &str, payload: serde_json::Value| {
                let Appended::Appended { id: event_id } = sup
                    .ledger
                    .append_event(
                        id,
                        EventKind::GateDecision,
                        &payload.to_string(),
                        Some("d2"),
                        key,
                        "test",
                    )
                    .unwrap()
                else {
                    panic!("duplicate")
                };
                event_id
            };
        append(
            &mut sup,
            "ask",
            json!({"point":"irreversible", "decision":"need_human", "dispatch_id":"d2"}),
        );
        for (point, dispatch) in [("irreversible", "d1"), ("dispatch", "d2"), ("accept", "d2")] {
            append(
                &mut sup,
                &format!("{point}:{dispatch}"),
                json!({"human":true,"point":point,
                "decision":"allow","approves_dispatch_id":dispatch}),
            );
        }
        assert!(sup
            .human_verdict(id, GatePoint::Irreversible)
            .unwrap()
            .is_none());
        assert!(sup
            .human_verdict(id, GatePoint::Dispatch)
            .unwrap()
            .is_none());
        assert!(sup.human_verdict(id, GatePoint::Accept).unwrap().is_none());
        let event_id = append(
            &mut sup,
            "allow",
            json!({"human":true,"point":"irreversible",
            "decision":"allow","approves_dispatch_id":"d2"}),
        );
        assert_eq!(
            sup.human_verdict(id, GatePoint::Irreversible)
                .unwrap()
                .unwrap()
                .1,
            event_id
        );
        append(
            &mut sup,
            "gate:irreversible_grant:d3",
            json!({"point":"irreversible_grant",
            "decision":"allow","consumed_human_event":event_id}),
        );
        assert!(sup
            .human_verdict(id, GatePoint::Irreversible)
            .unwrap()
            .is_none());
    }

    #[test]
    fn p5c2b2a_invalid_only_report_is_ignored_before_accept() {
        let dir = tempfile::tempdir().unwrap();
        let path = db_file(&dir, "invalid-only");
        let mut db = open(&path);
        let clock = TestClock::new(1_000);
        let cwd = cwd_for(&dir);
        let id = submit(&mut db, &clock, &cwd, "q", "{}", 3);
        let ceiling = ceiling();
        let cadence = FakeCadence::new(0);
        let mut wire = serde_json::to_value(result(WorkerStatus::Completed, "done", "ok")).unwrap();
        wire["irreversible_requests"] = serde_json::json!([
            {"tool":"bash", "action":"not_in_classifier", "command":"fixture", "approvable":true}
        ]);
        let worker = FakeWorker::new("fake").script(FakeDispatch::result(
            &[],
            serde_json::from_value(wire).unwrap(),
        ));
        let mut sup = Supervisor::new(
            Ledger::new(&mut db, &clock),
            &ceiling,
            worker,
            cfg(&cwd, "q"),
            &cadence,
        )
        .unwrap();
        assert_eq!(sup.tick().unwrap(), TickOutcome::Dispatched(id));
        assert_eq!(sup.tick().unwrap(), TickOutcome::Completed(id));
        let observer = open(&path);
        let row = task_row(&observer, id);
        assert_eq!(row.status, TaskStatus::Done);
        let saved: WorkerResult = serde_json::from_str(&row.result_json.unwrap()).unwrap();
        assert!(saved.irreversible_requests.is_empty());
        let payloads = gate_payloads(&observer, id);
        assert_eq!(payloads[1]["point"], "irreversible");
        assert_eq!(payloads[1]["decision"], "ignored");
        assert_eq!(payloads[1]["invalid_irreversible_request"], true);
        assert_eq!(payloads[2]["point"], "accept");
        assert!(sup
            .human_verdict(id, GatePoint::Dispatch)
            .unwrap()
            .is_none());
    }

    #[test]
    fn p5c2b2a_t23_only_three_irreversible_blocks() {
        let dir = tempfile::tempdir().unwrap();
        let path = db_file(&dir, "p5c2b2a-limit");
        let mut db = open(&path);
        let clock = TestClock::new(1_000);
        let cwd = cwd_for(&dir);
        let id = submit(&mut db, &clock, &cwd, "q", "{}", 3);
        let ceiling = ceiling();
        let cadence = FakeCadence::new(0);
        let mut wire =
            serde_json::to_value(result(WorkerStatus::Blocked, "worker reason", "ok")).unwrap();
        wire["irreversible_requests"] = serde_json::json!([
            {"tool":"bash", "action":"git_push", "command":"git push origin topic"}
        ]);
        let mut worker = FakeWorker::new("fake");
        for _ in 0..4 {
            worker = worker.script(FakeDispatch::result(
                &[],
                serde_json::from_value(wire.clone()).unwrap(),
            ));
        }
        let mut sup = Supervisor::new(
            Ledger::new(&mut db, &clock),
            &ceiling,
            worker,
            cfg(&cwd, "q"),
            &cadence,
        )
        .unwrap();
        let mut observer = open(&path);
        for _ in 0..3 {
            assert_eq!(sup.tick().unwrap(), TickOutcome::Dispatched(id));
            assert_eq!(sup.tick().unwrap(), TickOutcome::Blocked(id));
            let row = ledger::get(&observer, id).unwrap().unwrap();
            assert!(row
                .reason
                .unwrap()
                .starts_with("awaiting_approval:gate:irreversible:"));
            Ledger::new(&mut observer, &clock)
                .unblock(id, "retry")
                .unwrap();
        }
        assert_eq!(sup.tick().unwrap(), TickOutcome::Dispatched(id));
        assert_eq!(sup.tick().unwrap(), TickOutcome::Completed(id));
        let row = ledger::get(&observer, id).unwrap().unwrap();
        assert_eq!(row.status, TaskStatus::Failed);
        assert_eq!(row.reason.as_deref(), Some("irreversible_block_limit"));
        assert!(row.result_json.unwrap().contains("irreversible_requests"));
        let payloads = gate_payloads(&observer, id);
        let asks: Vec<_> = payloads
            .iter()
            .filter(|p| p["point"] == "irreversible")
            .collect();
        assert_eq!(asks.len(), 4);
        assert!(asks[..3].iter().all(|p| p["decision"] == "need_human"
            && p["approvable"] == false
            && p["unapprovable_reason"] == "child_did_not_mark_approvable"));
        assert_eq!(asks[3]["decision"], "deny");
    }

    #[test]
    fn p5c2b2a_t23_retry_restarts_the_irreversible_block_limit() {
        let dir = tempfile::tempdir().unwrap();
        let path = db_file(&dir, "p5c2b2a-limit-retry");
        let mut db = open(&path);
        let clock = TestClock::new(1_000);
        let cwd = cwd_for(&dir);
        let id = submit(&mut db, &clock, &cwd, "q", "{}", 3);
        let ceiling = ceiling();
        let cadence = FakeCadence::new(0);
        let mut wire =
            serde_json::to_value(result(WorkerStatus::Blocked, "worker reason", "ok")).unwrap();
        wire["irreversible_requests"] = serde_json::json!([
            {"tool":"bash", "action":"git_push", "command":"git push origin topic"}
        ]);
        let mut worker = FakeWorker::new("fake");
        for _ in 0..8 {
            worker = worker.script(FakeDispatch::result(
                &[],
                serde_json::from_value(wire.clone()).unwrap(),
            ));
        }
        let mut sup = Supervisor::new(
            Ledger::new(&mut db, &clock),
            &ceiling,
            worker,
            cfg(&cwd, "q"),
            &cadence,
        )
        .unwrap();
        let mut observer = open(&path);
        for _ in 0..3 {
            assert_eq!(sup.tick().unwrap(), TickOutcome::Dispatched(id));
            assert_eq!(sup.tick().unwrap(), TickOutcome::Blocked(id));
            Ledger::new(&mut observer, &clock)
                .unblock(id, "retry")
                .unwrap();
        }
        Ledger::new(&mut observer, &clock)
            .cancel(id, "operator", "cancel")
            .unwrap();
        Ledger::new(&mut observer, &clock)
            .retry(id, "operator", "retry")
            .unwrap();
        // A retry starts a new cycle: the first hold in it asks again instead of failing.
        assert_eq!(sup.tick().unwrap(), TickOutcome::Dispatched(id));
        assert_eq!(sup.tick().unwrap(), TickOutcome::Blocked(id));
        let row = ledger::get(&observer, id).unwrap().unwrap();
        assert!(row
            .reason
            .unwrap()
            .starts_with("awaiting_approval:gate:irreversible:"));
        for _ in 0..2 {
            Ledger::new(&mut observer, &clock)
                .unblock(id, "retry")
                .unwrap();
            assert_eq!(sup.tick().unwrap(), TickOutcome::Dispatched(id));
            assert_eq!(sup.tick().unwrap(), TickOutcome::Blocked(id));
        }
        Ledger::new(&mut observer, &clock)
            .unblock(id, "retry")
            .unwrap();
        assert_eq!(sup.tick().unwrap(), TickOutcome::Dispatched(id));
        assert_eq!(sup.tick().unwrap(), TickOutcome::Completed(id));
        let row = ledger::get(&observer, id).unwrap().unwrap();
        assert_eq!(row.status, TaskStatus::Failed);
        assert_eq!(row.reason.as_deref(), Some("irreversible_block_limit"));
        Ledger::new(&mut observer, &clock)
            .retry(id, "operator", "retry")
            .unwrap();
        assert_eq!(sup.tick().unwrap(), TickOutcome::Dispatched(id));
        assert_eq!(sup.tick().unwrap(), TickOutcome::Blocked(id));
        let row = ledger::get(&observer, id).unwrap().unwrap();
        assert!(row
            .reason
            .unwrap()
            .starts_with("awaiting_approval:gate:irreversible:"));
    }

    #[test]
    fn p5c2b2a_t23_requeue_stopped_is_not_a_new_irreversible_cycle() {
        let dir = tempfile::tempdir().unwrap();
        let path = db_file(&dir, "p5c2b2a-limit-requeue");
        let mut db = open(&path);
        let clock = TestClock::new(1_000);
        let cwd = cwd_for(&dir);
        let id = submit(&mut db, &clock, &cwd, "q", "{}", 3);
        let ceiling = ceiling();
        let cadence = FakeCadence::new(0);
        let mut wire =
            serde_json::to_value(result(WorkerStatus::Blocked, "worker reason", "ok")).unwrap();
        wire["irreversible_requests"] = serde_json::json!([
            {"tool":"bash", "action":"git_push", "command":"git push origin topic"}
        ]);
        let held: WorkerResult = serde_json::from_value(wire).unwrap();
        let stopped = result(WorkerStatus::Stopped, "interrupted", "stopped");
        let worker = FakeWorker::new("fake")
            .script(FakeDispatch::result(&[], held.clone()))
            .script(FakeDispatch::result(&[], held.clone()))
            .script(FakeDispatch::result(&[], stopped))
            .script(FakeDispatch::result(&[], held.clone()))
            .script(FakeDispatch::result(&[], held));
        let mut sup = Supervisor::new(
            Ledger::new(&mut db, &clock),
            &ceiling,
            worker,
            cfg(&cwd, "q"),
            &cadence,
        )
        .unwrap();
        let mut observer = open(&path);
        for _ in 0..2 {
            assert_eq!(sup.tick().unwrap(), TickOutcome::Dispatched(id));
            assert_eq!(sup.tick().unwrap(), TickOutcome::Blocked(id));
            let row = ledger::get(&observer, id).unwrap().unwrap();
            assert!(row
                .reason
                .unwrap()
                .starts_with("awaiting_approval:gate:irreversible:"));
            Ledger::new(&mut observer, &clock)
                .unblock(id, "retry")
                .unwrap();
        }
        // A stop that puts the task back in the queue is not a new cycle.
        assert_eq!(sup.tick().unwrap(), TickOutcome::Dispatched(id));
        assert_eq!(sup.tick_with_stop(true).unwrap(), TickOutcome::Requeued(id));
        assert_eq!(sup.tick().unwrap(), TickOutcome::Dispatched(id));
        assert_eq!(sup.tick().unwrap(), TickOutcome::Blocked(id));
        let row = ledger::get(&observer, id).unwrap().unwrap();
        assert!(row
            .reason
            .unwrap()
            .starts_with("awaiting_approval:gate:irreversible:"));
        Ledger::new(&mut observer, &clock)
            .unblock(id, "retry")
            .unwrap();
        assert_eq!(sup.tick().unwrap(), TickOutcome::Dispatched(id));
        assert_eq!(sup.tick().unwrap(), TickOutcome::Completed(id));
        let row = ledger::get(&observer, id).unwrap().unwrap();
        assert_eq!(row.status, TaskStatus::Failed);
        assert_eq!(row.reason.as_deref(), Some("irreversible_block_limit"));
    }

    #[test]
    fn p5c2b2a_report_deny_keeps_result_and_failed_statuses_skip_gate() {
        for status in [
            WorkerStatus::Completed,
            WorkerStatus::Failed,
            WorkerStatus::Error,
            WorkerStatus::Stopped,
            WorkerStatus::ContextExhausted,
            WorkerStatus::Migrated,
        ] {
            let dir = tempfile::tempdir().unwrap();
            let path = db_file(&dir, "p5c2b2a-deny");
            let mut db = open(&path);
            let clock = TestClock::new(1_000);
            let cwd = cwd_for(&dir);
            let id = submit(&mut db, &clock, &cwd, "q", "{}", 3);
            let ceiling = ceiling();
            let cadence = FakeCadence::new(0);
            let mut wire =
                serde_json::to_value(result(status.clone(), "worker exit", "ok")).unwrap();
            wire["irreversible_requests"] = serde_json::json!([
                {"tool":"bash", "action":"git_push", "command":"git push origin topic", "approvable":true},
                {"tool":"bash", "action":"git_push", "command":"git push origin topic", "approvable":true},
                {"tool":"fake-tool", "action":"git_push", "command":"drop me"}
            ]);
            let worker = FakeWorker::new("fake").script(FakeDispatch::result(
                &[],
                serde_json::from_value(wire).unwrap(),
            ));
            let mut gate = StubGate::per_point("report", Answer::Allow, Answer::Allow);
            gate.irreversible = Some(Answer::Deny("no"));
            let mut sup = Supervisor::new(
                Ledger::new(&mut db, &clock),
                &ceiling,
                worker,
                cfg(&cwd, "q"),
                &cadence,
            )
            .unwrap()
            .with_gate(composed(vec![gate]));
            assert_eq!(sup.tick().unwrap(), TickOutcome::Dispatched(id));
            assert_eq!(sup.tick().unwrap(), TickOutcome::Completed(id));
            let observer = open(&path);
            let row = ledger::get(&observer, id).unwrap().unwrap();
            assert_eq!(row.status, TaskStatus::Failed);
            let saved: serde_json::Value = serde_json::from_str(&row.result_json.unwrap()).unwrap();
            assert_eq!(saved["irreversible_requests"].as_array().unwrap().len(), 1);
            let payloads = gate_payloads(&observer, id);
            if matches!(status, WorkerStatus::Completed | WorkerStatus::Stopped) {
                assert_eq!(row.reason.as_deref(), Some("gate_denied:irreversible:no"));
                assert_eq!(payloads[1]["invalid_irreversible_request"], true);
            } else {
                assert_eq!(payloads.len(), 1, "{status:?}");
            }
        }
    }

    // ---- P5-c1: human approve/deny consumed once at a gate point ----

    /// The blocked dispatch id in `awaiting_approval:gate:<point>:<dispatch_id>`.
    fn blocked_dispatch(row: &ledger::TaskRow, point: &str) -> String {
        let prefix = format!("awaiting_approval:gate:{point}:");
        row.reason
            .as_deref()
            .and_then(|r| r.strip_prefix(&prefix))
            .unwrap_or_else(|| panic!("not blocked at {point}: {:?}", row.reason))
            .to_owned()
    }

    /// Write the human verdict the CLI records and re-queue the task (`unblock`); returns
    /// the human event's id. The payload and key match `chela tasks approve|deny`.
    fn record_human_verdict<W: Worker>(
        sup: &mut Supervisor<'_, W>,
        task_id: i64,
        point: &str,
        dispatch_id: &str,
        decision: &str,
        reason: &str,
        actor: &str,
    ) -> i64 {
        let by = format!("human:{actor}");
        let payload = serde_json::json!({
            "point": point,
            "decision": decision,
            "reason": sanitize_reason(reason),
            "by": by,
            "human": true,
            "approves_dispatch_id": dispatch_id,
            "task_id": task_id,
        })
        .to_string();
        let key = format!("gate:human:{point}:{dispatch_id}");
        let appended = sup
            .ledger
            .append_event(
                task_id,
                EventKind::GateDecision,
                &payload,
                Some(dispatch_id),
                &key,
                &by,
            )
            .expect("append human verdict");
        let ledger::Appended::Appended { id } = appended else {
            panic!("human verdict not appended: {appended:?}")
        };
        sup.ledger.unblock(task_id, &by).expect("unblock");
        id
    }

    /// #224: a blank human `by` (empty, whitespace, invisible) is recorded as "human" in the
    /// verdict and in the supervisor's `gate_decision` row.
    #[test]
    fn f224_blank_human_by_defaults_to_human() {
        for (n, by) in ["", "   ", "\t", "\u{200B}", "\u{FE0F}"]
            .into_iter()
            .enumerate()
        {
            let dir = tempfile::tempdir().unwrap();
            let path = db_file(&dir, &format!("f224-{n}"));
            let mut db = open(&path);
            let clock = TestClock::new(1_000);
            let cwd = cwd_for(&dir);
            let id = submit(&mut db, &clock, &cwd, "q", "{}", 3);
            let ceiling = ceiling();
            let cadence = FakeCadence::new(0);
            let worker = FakeWorker::new("fake").script(FakeDispatch::result(
                &[],
                result(WorkerStatus::Completed, "done", "ok"),
            ));
            let mut sup = Supervisor::new(
                Ledger::new(&mut db, &clock),
                &ceiling,
                worker,
                cfg(&cwd, "q"),
                &cadence,
            )
            .unwrap()
            .with_gate(composed(vec![StubGate::per_point(
                "need-human",
                Answer::NeedHuman("ask"),
                Answer::Allow,
            )]));
            assert_eq!(sup.tick().unwrap(), TickOutcome::Blocked(id));
            let observer = open(&path);
            let blocked = blocked_dispatch(&task_row(&observer, id), "dispatch");
            let payload = serde_json::json!({
                "point": "dispatch", "decision": "allow", "reason": "", "by": by,
                "human": true, "approves_dispatch_id": blocked, "task_id": id,
            });
            sup.ledger
                .append_event(
                    id,
                    EventKind::GateDecision,
                    &payload.to_string(),
                    Some(&blocked),
                    &format!("gate:human:dispatch:{blocked}"),
                    "human:test",
                )
                .unwrap();
            sup.ledger.unblock(id, "human:test").unwrap();
            let (verdict, _) = sup
                .lookup_human_verdict(id, GatePoint::Dispatch, None)
                .unwrap()
                .unwrap();
            assert_eq!(verdict.by, "human", "by {by:?}");
            assert_eq!(sup.tick().unwrap(), TickOutcome::Dispatched(id));
            let consumed: Vec<_> = gate_payloads(&observer, id)
                .into_iter()
                .filter(|p| p.get("consumed_human_event").is_some())
                .collect();
            assert_eq!(consumed.len(), 1, "by {by:?}");
            assert_eq!(consumed[0]["by"], "human", "by {by:?}");
        }
    }

    /// #240.1: a retained Accept resolution at the last attempt, whose terminal write fails
    /// and whose lease then expires, finishes the same saved result (no `lease_exhausted`).
    #[test]
    fn f240_retained_accept_last_attempt_lease_loss_finishes_saved_result() {
        let dir = tempfile::tempdir().unwrap();
        let path = db_file(&dir, "f240");
        let mut db = open(&path);
        let clock = TestClock::new(1_000);
        let cwd = cwd_for(&dir);
        let id = submit(&mut db, &clock, &cwd, "q", "{}", 1);
        let ceiling = ceiling();
        let cadence = FakeCadence::new(0);
        let saved = result(WorkerStatus::Completed, "done", "saved");
        let worker = FakeWorker::new("fake").script(FakeDispatch::result(&[], saved.clone()));
        let mut sup = Supervisor::new(
            Ledger::new(&mut db, &clock),
            &ceiling,
            worker,
            cfg(&cwd, "q"),
            &cadence,
        )
        .unwrap()
        .with_gate(composed(vec![StubGate::per_point(
            "review",
            Answer::Allow,
            Answer::NeedHuman("review"),
        )]));
        let observer = open(&path);
        assert_eq!(sup.tick().unwrap(), TickOutcome::Dispatched(id));
        assert_eq!(sup.tick().unwrap(), TickOutcome::Blocked(id));
        let accept = blocked_dispatch(&task_row(&observer, id), "accept");
        let human = record_human_verdict(&mut sup, id, "accept", &accept, "allow", "", "alice");
        observer
            .execute_batch(
                "CREATE TRIGGER fail_resolution BEFORE UPDATE OF status ON ledger_tasks \
                 WHEN NEW.status = 'done' BEGIN SELECT RAISE(ABORT, 'retry'); END;",
            )
            .unwrap();
        assert!(matches!(sup.tick(), Err(SupervisorError::Ledger(_))));
        drop_test_trigger(&observer, "fail_resolution");
        drop(sup);
        clock.advance(TTL + 1);
        let mut sup = Supervisor::new(
            Ledger::new(&mut db, &clock),
            &ceiling,
            FakeWorker::new("fake"),
            cfg(&cwd, "q"),
            &cadence,
        )
        .unwrap();
        assert_eq!(sup.tick().unwrap(), TickOutcome::Completed(id));
        assert_eq!(dispatches(&sup.worker), 0);
        let row = task_row(&observer, id);
        assert_eq!(row.status, TaskStatus::Done);
        assert_eq!(
            row.result_json.as_deref(),
            Some(result_json(&saved).as_str())
        );
        assert_eq!(row.attempt, 0, "the resolution used no attempt");
        let events = ledger::events(&observer, id).unwrap();
        assert_eq!(dispatch_started(&events).len(), 1);
        assert!(
            events
                .iter()
                .all(|e| e.detail.as_deref() != Some("lease_exhausted")),
            "the saved result was failed lease_exhausted"
        );
        let resolutions = gate_payloads(&observer, id)
            .into_iter()
            .filter(|p| {
                p["retained_accept_dispatch_id"] == accept && p["consumed_human_event"] == human
            })
            .count();
        assert_eq!(resolutions, 1);
    }

    /// T1 / b1: an approval at a Dispatch block re-queues the task; the next lease
    /// dispatches without asking the gates, and the supervisor row records the consumed
    /// human event id.
    #[test]
    fn p5c1_t1_approve_requeues_and_skips_gate() {
        let dir = tempfile::tempdir().unwrap();
        let path = db_file(&dir, "p5c1-t1");
        let mut db = open(&path);
        let clock = TestClock::new(1_000);
        let cwd = cwd_for(&dir);
        let id = submit(&mut db, &clock, &cwd, "q", "{}", 3);
        let ceiling = ceiling();
        let cadence = FakeCadence::new(0);
        let worker = FakeWorker::new("fake").script(FakeDispatch::result(
            &[],
            result(WorkerStatus::Completed, "done", "ok"),
        ));
        let (gate, calls) =
            StubGate::per_point("need-human", Answer::NeedHuman("ask"), Answer::Allow).counted();
        let mut sup = Supervisor::new(
            Ledger::new(&mut db, &clock),
            &ceiling,
            worker,
            cfg(&cwd, "q"),
            &cadence,
        )
        .unwrap()
        .with_gate(composed(vec![gate]));
        assert_eq!(sup.tick().unwrap(), TickOutcome::Blocked(id));
        assert_eq!(calls.load(Ordering::SeqCst), 1);
        let db2 = open(&path);
        let blocked = blocked_dispatch(&task_row(&db2, id), "dispatch");
        let event_id =
            record_human_verdict(&mut sup, id, "dispatch", &blocked, "allow", "", "alice");
        assert_eq!(sup.tick().unwrap(), TickOutcome::Dispatched(id));
        assert_eq!(
            calls.load(Ordering::SeqCst),
            1,
            "the gate must not be asked at dispatch"
        );
        let db3 = open(&path);
        let row = task_row(&db3, id);
        assert_eq!((row.status, row.attempt), (TaskStatus::Running, 1));
        let ev = ledger::events(&db3, id).unwrap();
        let want = [
            "queued", "leased", "running", "blocked", "queued", "leased", "running",
        ];
        assert_eq!(transitions(&ev), want);
        let rows = gate_rows(&db3, id);
        assert_eq!(
            rows.len(),
            3,
            "block row, human event, supervisor allow row"
        );
        assert_eq!(rows[1].0, format!("gate:human:dispatch:{blocked}"));
        assert_eq!(rows[1].1, "human:alice");
        let human: serde_json::Value = serde_json::from_str(&rows[1].2).unwrap();
        assert_eq!(human["human"], true);
        assert_eq!(human["by"], "human:alice");
        assert_eq!(human["approves_dispatch_id"], blocked.as_str());
        let fresh: serde_json::Value = serde_json::from_str(&rows[0].2).unwrap();
        assert!(human.get("chain").is_none());
        let supervisor: serde_json::Value = serde_json::from_str(&rows[2].2).unwrap();
        assert_eq!(
            [&fresh["chain"], &supervisor["chain"]],
            [&serde_json::json!([]); 2],
            "fresh and human-consuming gate audit chains"
        );
        assert_eq!(supervisor["decision"], "allow");
        assert_eq!(supervisor["by"], "human:alice");
        assert_eq!(
            supervisor["consumed_human_event"],
            serde_json::json!(event_id)
        );
        assert_eq!(rows[2].1, "sup-1");
        let new_dispatch = dispatch_started(&ev)
            .last()
            .unwrap()
            .dispatch_id
            .clone()
            .unwrap();
        assert_ne!(new_dispatch, blocked);
        assert_eq!(rows[2].0, format!("gate:dispatch:{new_dispatch}"));
    }

    /// T2 / b2: a human Deny at a Dispatch block fails the task
    /// (`gate_denied:human:<reason>`) with no worker dispatch and no gate call.
    #[test]
    fn p5c1_t2_deny_refuses() {
        let dir = tempfile::tempdir().unwrap();
        let path = db_file(&dir, "p5c1-t2");
        let mut db = open(&path);
        let clock = TestClock::new(1_000);
        let cwd = cwd_for(&dir);
        let id = submit(&mut db, &clock, &cwd, "q", "{}", 3);
        let ceiling = ceiling();
        let cadence = FakeCadence::new(0);
        let worker = FakeWorker::new("fake").script(FakeDispatch::result(
            &[],
            result(WorkerStatus::Completed, "done", "must not run"),
        ));
        let (gate, calls) =
            StubGate::per_point("need-human", Answer::NeedHuman("ask"), Answer::Allow).counted();
        let mut sup = Supervisor::new(
            Ledger::new(&mut db, &clock),
            &ceiling,
            worker,
            cfg(&cwd, "q"),
            &cadence,
        )
        .unwrap()
        .with_gate(composed(vec![gate]));
        assert_eq!(sup.tick().unwrap(), TickOutcome::Blocked(id));
        let db2 = open(&path);
        let blocked = blocked_dispatch(&task_row(&db2, id), "dispatch");
        let event_id =
            record_human_verdict(&mut sup, id, "dispatch", &blocked, "deny", "no way", "bob");
        assert_eq!(sup.tick().unwrap(), TickOutcome::Refused(id));
        assert_eq!(calls.load(Ordering::SeqCst), 1, "the gate is not asked");
        assert_eq!(dispatches(&sup.worker), 0);
        let db3 = open(&path);
        let row = task_row(&db3, id);
        assert_eq!((row.status, row.attempt), (TaskStatus::Failed, 1));
        assert_eq!(row.reason.as_deref(), Some("gate_denied:human:no way"));
        let ev = ledger::events(&db3, id).unwrap();
        let want = [
            "queued", "leased", "running", "blocked", "queued", "leased", "running", "failed",
        ];
        assert_eq!(transitions(&ev), want);
        assert!(dispatch_started(&ev).is_empty(), "no dispatch_started row");
        let rows = gate_rows(&db3, id);
        assert_eq!(rows.len(), 3);
        let supervisor: serde_json::Value = serde_json::from_str(&rows[2].2).unwrap();
        assert_eq!(supervisor["decision"], "deny");
        assert_eq!(supervisor["reason"], "human:no way");
        assert_eq!(supervisor["by"], "human:bob");
        assert_eq!(
            supervisor["consumed_human_event"],
            serde_json::json!(event_id)
        );
    }

    /// T3 / b3: a human approval is consumed once; the next re-lease after that asks the
    /// gates again.
    #[test]
    fn p5c1_t3_human_verdict_one_shot() {
        let dir = tempfile::tempdir().unwrap();
        let path = db_file(&dir, "p5c1-t3");
        let mut db = open(&path);
        let clock = TestClock::new(1_000);
        let cwd = cwd_for(&dir);
        let id = submit(&mut db, &clock, &cwd, "q", "{}", 3);
        let ceiling = ceiling();
        let cadence = FakeCadence::new(0);
        let worker = FakeWorker::new("fake").script(FakeDispatch::result(
            &[],
            result(WorkerStatus::Blocked, "awaiting_approval:again", ""),
        ));
        let (gate, calls) =
            StubGate::per_point("need-human", Answer::NeedHuman("ask"), Answer::Allow).counted();
        let mut sup = Supervisor::new(
            Ledger::new(&mut db, &clock),
            &ceiling,
            worker,
            cfg(&cwd, "q"),
            &cadence,
        )
        .unwrap()
        .with_gate(composed(vec![gate]));
        assert_eq!(sup.tick().unwrap(), TickOutcome::Blocked(id));
        let db2 = open(&path);
        let old = blocked_dispatch(&task_row(&db2, id), "dispatch");
        let event_id = record_human_verdict(&mut sup, id, "dispatch", &old, "allow", "", "alice");
        assert_eq!(sup.tick().unwrap(), TickOutcome::Dispatched(id));
        assert_eq!(calls.load(Ordering::SeqCst), 1, "consumed human allow");
        assert_eq!(sup.tick().unwrap(), TickOutcome::Blocked(id));
        assert_eq!(calls.load(Ordering::SeqCst), 1, "accept still Allow");
        sup.ledger.unblock(id, "operator").unwrap();
        assert_eq!(sup.tick().unwrap(), TickOutcome::Blocked(id));
        assert_eq!(
            calls.load(Ordering::SeqCst),
            2,
            "the consumed approval is not reused"
        );
        let db3 = open(&path);
        let row = task_row(&db3, id);
        let new = blocked_dispatch(&row, "dispatch");
        assert_ne!(new, old);
        assert_eq!(dispatches(&sup.worker), 1);
        let rows = gate_rows(&db3, id);
        let consumed: Vec<serde_json::Value> = rows
            .iter()
            .map(|(_, _, p)| serde_json::from_str(p).unwrap())
            .filter(|p: &serde_json::Value| p.get("consumed_human_event").is_some())
            .collect();
        assert_eq!(consumed.len(), 1);
        assert_eq!(
            consumed[0]["consumed_human_event"],
            serde_json::json!(event_id)
        );
    }

    /// T4 / b10: a human event for one point does not satisfy the other point.
    #[test]
    fn p5c1_t4_point_mismatch_ignored() {
        // A: an accept-point approval on a dispatch block is ignored at Dispatch.
        let dir = tempfile::tempdir().unwrap();
        let path = db_file(&dir, "p5c1-t4a");
        let mut db = open(&path);
        let clock = TestClock::new(1_000);
        let cwd = cwd_for(&dir);
        let id = submit(&mut db, &clock, &cwd, "q", "{}", 3);
        let ceil = ceiling();
        let cadence = FakeCadence::new(0);
        let (gate, calls) =
            StubGate::per_point("dispatch-human", Answer::NeedHuman("ask"), Answer::Allow)
                .counted();
        let mut sup = Supervisor::new(
            Ledger::new(&mut db, &clock),
            &ceil,
            FakeWorker::new("fake"),
            cfg(&cwd, "q"),
            &cadence,
        )
        .unwrap()
        .with_gate(composed(vec![gate]));
        assert_eq!(sup.tick().unwrap(), TickOutcome::Blocked(id));
        let db2 = open(&path);
        let old = blocked_dispatch(&task_row(&db2, id), "dispatch");
        record_human_verdict(&mut sup, id, "accept", &old, "allow", "", "alice");
        assert_eq!(sup.tick().unwrap(), TickOutcome::Blocked(id));
        assert_eq!(calls.load(Ordering::SeqCst), 2);
        assert_eq!(dispatches(&sup.worker), 0);
        let db3 = open(&path);
        let row = task_row(&db3, id);
        assert_eq!(row.status, TaskStatus::Blocked);
        assert_ne!(blocked_dispatch(&row, "dispatch"), old);

        // B: a mislabeled dispatch approval naming an Accept block cannot satisfy
        // either point, even though its dispatch id matches the most recent block.
        let dir = tempfile::tempdir().unwrap();
        let path = db_file(&dir, "p5c1-t4b");
        let mut db = open(&path);
        let clock = TestClock::new(1_000);
        let cwd = cwd_for(&dir);
        let id = submit(&mut db, &clock, &cwd, "q", "{}", 3);
        let ceil = ceiling();
        let cadence = FakeCadence::new(0);
        let worker = FakeWorker::new("fake")
            .script(FakeDispatch::result(
                &[],
                result(WorkerStatus::Completed, "done", "first"),
            ))
            .script(FakeDispatch::result(
                &[],
                result(WorkerStatus::Completed, "done", "second"),
            ));
        let (gate, calls) =
            StubGate::per_point("accept-human", Answer::Allow, Answer::NeedHuman("review"))
                .counted();
        let mut sup = Supervisor::new(
            Ledger::new(&mut db, &clock),
            &ceil,
            worker,
            cfg(&cwd, "q"),
            &cadence,
        )
        .unwrap()
        .with_gate(composed(vec![gate]));
        assert_eq!(sup.tick().unwrap(), TickOutcome::Dispatched(id));
        assert_eq!(sup.tick().unwrap(), TickOutcome::Blocked(id));
        assert_eq!(calls.load(Ordering::SeqCst), 2);
        let db2 = open(&path);
        let old = blocked_dispatch(&task_row(&db2, id), "accept");
        let event_id = record_human_verdict(&mut sup, id, "dispatch", &old, "allow", "", "alice");
        assert_eq!(sup.tick().unwrap(), TickOutcome::Blocked(id));
        assert_eq!(calls.load(Ordering::SeqCst), 2, "no new gate evaluation");
        let db3 = open(&path);
        let row = task_row(&db3, id);
        assert_eq!(row.status, TaskStatus::Blocked);
        assert_eq!(blocked_dispatch(&row, "accept"), old);
        assert_eq!(dispatches(&sup.worker), 1);
        let rows = gate_rows(&db3, id);
        let dispatch_rows: Vec<serde_json::Value> = rows
            .iter()
            .map(|(_, _, p)| serde_json::from_str::<serde_json::Value>(p).unwrap())
            .filter(|p| p["point"] == "dispatch" && p.get("consumed_human_event").is_some())
            .collect();
        assert!(
            dispatch_rows.is_empty(),
            "wrong-point approval {event_id} was consumed"
        );
    }

    /// An ordinary Accept approval resolves only the original dispatch's saved result.
    #[test]
    fn p5c1_t5_accept_approval_applies_to_original_dispatch() {
        let dir = tempfile::tempdir().unwrap();
        let path = db_file(&dir, "p5c1-t5");
        let mut db = open(&path);
        let clock = TestClock::new(1_000);
        let cwd = cwd_for(&dir);
        let id = submit(&mut db, &clock, &cwd, "q", "{}", 3);
        let ceiling = ceiling();
        let cadence = FakeCadence::new(0);
        let worker = FakeWorker::new("fake")
            .script(FakeDispatch::result(
                &[],
                result(WorkerStatus::Completed, "done", "first"),
            ))
            .script(FakeDispatch::result(
                &[],
                result(WorkerStatus::Completed, "done", "second"),
            ));
        let (gate, calls) =
            StubGate::per_point("acc-human", Answer::Allow, Answer::NeedHuman("review")).counted();
        let mut sup = Supervisor::new(
            Ledger::new(&mut db, &clock),
            &ceiling,
            worker,
            cfg(&cwd, "q"),
            &cadence,
        )
        .unwrap()
        .with_gate(composed(vec![gate]));
        assert_eq!(sup.tick().unwrap(), TickOutcome::Dispatched(id));
        assert_eq!(sup.tick().unwrap(), TickOutcome::Blocked(id));
        let db2 = open(&path);
        let blocked_row = task_row(&db2, id);
        assert!(blocked_row.result_json.is_some());
        let old = blocked_dispatch(&blocked_row, "accept");
        let event_id = record_human_verdict(&mut sup, id, "accept", &old, "allow", "", "alice");
        assert_eq!(sup.tick().unwrap(), TickOutcome::Completed(id));
        assert_eq!(calls.load(Ordering::SeqCst), 2, "no new gate evaluation");
        let db3 = open(&path);
        let row = task_row(&db3, id);
        assert_eq!(row.status, TaskStatus::Done);
        assert_eq!(row.attempt, 0, "Accept resolution gave the attempt back");
        let stored: WorkerResult =
            serde_json::from_str(row.result_json.as_deref().expect("result")).unwrap();
        assert_eq!(row.result_json, blocked_row.result_json);
        assert_eq!(stored.summary, "first");
        assert_eq!(dispatches(&sup.worker), 1);
        let ev = ledger::events(&db3, id).unwrap();
        let want = [
            "queued", "leased", "running", "blocked", "queued", "leased", "running", "done",
        ];
        assert_eq!(transitions(&ev), want);
        let rows = gate_rows(&db3, id);
        assert_eq!(rows.len(), 4);
        let last: serde_json::Value = serde_json::from_str(&rows[3].2).unwrap();
        assert_eq!(last["dispatch_id"], old);
        assert_eq!(last["point"], "accept");
        assert_eq!(last["decision"], "allow");
        assert_eq!(last["reason"], "");
        assert_eq!(last["by"], "human:alice");
        assert_eq!(last["consumed_human_event"], serde_json::json!(event_id));
    }

    /// T6 / b8: with no human event the supervisor is unchanged from P5-b: the same two
    /// `gate_decision` rows with the root chain and no human fields.
    #[test]
    fn p5c1_t6_no_human_event_unchanged() {
        let dir = tempfile::tempdir().unwrap();
        let path = db_file(&dir, "p5c1-t6");
        let mut db = open(&path);
        let clock = TestClock::new(1_000);
        let cwd = cwd_for(&dir);
        let id = submit(&mut db, &clock, &cwd, "q", "{}", 3);
        let ceiling = ceiling();
        let cadence = FakeCadence::new(0);
        let worker = FakeWorker::new("fake").script(FakeDispatch::result(
            &[],
            result(WorkerStatus::Completed, "done", "ok"),
        ));
        let (gate, calls) = StubGate::all("plain", Answer::Allow).counted();
        let mut sup = Supervisor::new(
            Ledger::new(&mut db, &clock),
            &ceiling,
            worker,
            cfg(&cwd, "q"),
            &cadence,
        )
        .unwrap()
        .with_gate(composed(vec![gate]));
        assert_eq!(sup.tick().unwrap(), TickOutcome::Dispatched(id));
        assert_eq!(sup.tick().unwrap(), TickOutcome::Completed(id));
        assert_eq!(calls.load(Ordering::SeqCst), 2);
        let db2 = open(&path);
        let rows = gate_rows(&db2, id);
        assert_eq!(rows.len(), 2);
        let keys: BTreeSet<&str> = BTreeSet::from([
            "point",
            "decision",
            "reason",
            "by",
            "dispatch_id",
            "task_id",
            "chain",
        ]);
        for (index, point) in ["dispatch", "accept"].into_iter().enumerate() {
            let p: serde_json::Value = serde_json::from_str(&rows[index].2).unwrap();
            let got: BTreeSet<&str> = p
                .as_object()
                .expect("object")
                .keys()
                .map(String::as_str)
                .collect();
            assert_eq!(got, keys, "{point}");
            assert!(p.get("human").is_none());
            assert!(p.get("consumed_human_event").is_none());
            assert_eq!(p["point"], point);
            assert_eq!(p["decision"], "allow");
            assert_eq!(p["by"], "plain");
        }
        let ev = ledger::events(&db2, id).unwrap();
        assert_eq!(transitions(&ev), ["queued", "leased", "running", "done"]);
        assert_eq!(
            transitions(&ev).len() + dispatch_started(&ev).len() + rows.len(),
            ev.len(),
            "no extra rows"
        );
    }

    /// An Accept Deny refuses the saved result without dispatching another worker.
    #[test]
    fn p5c1_r2_t2_accept_deny_blocks_redispatch() {
        let dir = tempfile::tempdir().unwrap();
        let path = db_file(&dir, "p5c1-r2-t2");
        let mut db = open(&path);
        let clock = TestClock::new(1_000);
        let cwd = cwd_for(&dir);
        let id = submit(&mut db, &clock, &cwd, "q", "{}", 3);
        let ceiling = ceiling();
        let cadence = FakeCadence::new(0);
        let worker = FakeWorker::new("fake")
            .script(FakeDispatch::result(
                &[],
                result(WorkerStatus::Completed, "done", "first"),
            ))
            .script(FakeDispatch::result(
                &[],
                result(WorkerStatus::Completed, "done", "second"),
            ));
        let (gate, calls) =
            StubGate::per_point("r2-accept-deny", Answer::Allow, Answer::NeedHuman("review"))
                .counted();
        let mut sup = Supervisor::new(
            Ledger::new(&mut db, &clock),
            &ceiling,
            worker,
            cfg(&cwd, "q"),
            &cadence,
        )
        .unwrap()
        .with_gate(composed(vec![gate]));
        assert_eq!(sup.tick().unwrap(), TickOutcome::Dispatched(id));
        assert_eq!(sup.tick().unwrap(), TickOutcome::Blocked(id));
        assert_eq!(calls.load(Ordering::SeqCst), 2);
        assert_eq!(dispatches(&sup.worker), 1);
        let db2 = open(&path);
        let old = blocked_dispatch(&task_row(&db2, id), "accept");
        let event_id = record_human_verdict(&mut sup, id, "accept", &old, "deny", "not-now", "bob");
        assert_eq!(sup.tick().unwrap(), TickOutcome::Refused(id));
        assert_eq!(
            calls.load(Ordering::SeqCst),
            2,
            "resolving the saved result does not ask the gates"
        );
        assert_eq!(dispatches(&sup.worker), 1, "no second worker dispatch");
        let db3 = open(&path);
        let row = task_row(&db3, id);
        assert_eq!(row.status, TaskStatus::Failed);
        assert_eq!(row.reason.as_deref(), Some("gate_denied:human:not-now"));
        assert_eq!(
            dispatch_started(&ledger::events(&db3, id).unwrap()).len(),
            1
        );
        let rows = gate_rows(&db3, id);
        let last: serde_json::Value = serde_json::from_str(&rows.last().unwrap().2).unwrap();
        assert_eq!(last["point"], "accept");
        assert_eq!(last["dispatch_id"], old);
        assert_eq!(last["decision"], "deny");
        assert_eq!(last["reason"], "human:not-now");
        assert_eq!(last["by"], "human:bob");
        assert_eq!(last["consumed_human_event"], serde_json::json!(event_id));
    }

    /// Row 3 (P5-c1 fix round 2): a human verdict counts only when its
    /// `approves_dispatch_id` equals the dispatch id of the task's most recent
    /// `awaiting_approval:gate:` block from the ledger history; a stale verdict is ignored,
    /// stays unconsumed and is never applied.
    #[test]
    fn p5c1_r2_t3_stale_verdict_ignored() {
        let dir = tempfile::tempdir().unwrap();
        let path = db_file(&dir, "p5c1-r2-t3");
        let mut db = open(&path);
        let clock = TestClock::new(1_000);
        let cwd = cwd_for(&dir);
        let id = submit(&mut db, &clock, &cwd, "q", "{}", 3);
        let ceiling = ceiling();
        let cadence = FakeCadence::new(0);
        let worker = FakeWorker::new("fake").script(FakeDispatch::result(
            &[],
            result(WorkerStatus::Completed, "done", "must not run"),
        ));
        let (gate, calls) =
            StubGate::per_point("r2-stale", Answer::NeedHuman("ask"), Answer::Allow).counted();
        let mut sup = Supervisor::new(
            Ledger::new(&mut db, &clock),
            &ceiling,
            worker,
            cfg(&cwd, "q"),
            &cadence,
        )
        .unwrap()
        .with_gate(composed(vec![gate]));
        assert_eq!(sup.tick().unwrap(), TickOutcome::Blocked(id));
        assert_eq!(calls.load(Ordering::SeqCst), 1);
        let db2 = open(&path);
        let old = blocked_dispatch(&task_row(&db2, id), "dispatch");
        // An unconsumed allow verdict for the old block.
        let stale = record_human_verdict(&mut sup, id, "dispatch", &old, "allow", "", "alice");
        // A newer gate block with a different dispatch id becomes the most recent block.
        let lease = sup
            .ledger
            .lease_next(&cwd, "q", "other-owner", 600_000)
            .unwrap()
            .unwrap()
            .lease;
        sup.ledger.start(&lease).unwrap();
        let newer = "d-newer";
        sup.ledger
            .block(&lease, &format!("awaiting_approval:gate:dispatch:{newer}"))
            .unwrap();
        sup.ledger.unblock(id, "operator").unwrap();
        assert_eq!(sup.tick().unwrap(), TickOutcome::Blocked(id));
        assert_eq!(
            calls.load(Ordering::SeqCst),
            2,
            "the stale verdict must not skip the gate"
        );
        assert_eq!(dispatches(&sup.worker), 0);
        let db3 = open(&path);
        let rows = gate_rows(&db3, id);
        for (_, _, payload) in &rows {
            let p: serde_json::Value = serde_json::from_str(payload).unwrap();
            if let Some(consumed) = p.get("consumed_human_event") {
                assert_ne!(
                    *consumed,
                    serde_json::json!(stale),
                    "the stale verdict must stay unconsumed"
                );
            }
        }
        let row = task_row(&db3, id);
        assert_eq!(row.status, TaskStatus::Blocked);
        assert_ne!(
            blocked_dispatch(&row, "dispatch"),
            "d-newer",
            "the NeedHuman block mints a new dispatch id"
        );
    }

    /// P5-c1 round 3, row 1: a human Deny is never consumed. A previous supervisor attempt
    /// recorded consumption of the Deny and lost its lease before the terminal write; the
    /// next lease still refuses with `gate_denied:human:<reason>` and dispatches nothing.
    #[test]
    fn p5c1_r3_t1_deny_is_never_consumed() {
        let dir = tempfile::tempdir().unwrap();
        let path = db_file(&dir, "p5c1-r3-t1");
        let mut db = open(&path);
        let clock = TestClock::new(1_000);
        let cwd = cwd_for(&dir);
        let id = submit(&mut db, &clock, &cwd, "q", "{}", 3);
        let ceiling = ceiling();
        let cadence = FakeCadence::new(0);
        let worker = FakeWorker::new("fake").script(FakeDispatch::result(
            &[],
            result(WorkerStatus::Completed, "done", "must not run"),
        ));
        let (gate, calls) =
            StubGate::per_point("r3-deny", Answer::NeedHuman("ask"), Answer::Allow).counted();
        let mut sup = Supervisor::new(
            Ledger::new(&mut db, &clock),
            &ceiling,
            worker,
            cfg(&cwd, "q"),
            &cadence,
        )
        .unwrap()
        .with_gate(composed(vec![gate]));
        assert_eq!(sup.tick().unwrap(), TickOutcome::Blocked(id));
        let db2 = open(&path);
        let old = blocked_dispatch(&task_row(&db2, id), "dispatch");
        let event_id = record_human_verdict(&mut sup, id, "dispatch", &old, "deny", "nope", "bob");
        // The lost attempt's consumption row (its lease is gone, the task is queued again).
        let lost = serde_json::json!({
            "point": "dispatch",
            "decision": "deny",
            "reason": "human:nope",
            "by": "human:bob",
            "dispatch_id": "lost-lease",
            "task_id": id,
            "consumed_human_event": event_id,
        })
        .to_string();
        sup.ledger
            .append_event(
                id,
                EventKind::GateDecision,
                &lost,
                Some("lost-lease"),
                "gate:dispatch:lost-lease",
                "supervisor",
            )
            .unwrap();
        assert_eq!(sup.tick().unwrap(), TickOutcome::Refused(id));
        assert_eq!(calls.load(Ordering::SeqCst), 1, "the gates are not asked");
        assert_eq!(dispatches(&sup.worker), 0);
        let row = task_row(&open(&path), id);
        assert_eq!(row.status, TaskStatus::Failed);
        assert_eq!(row.reason.as_deref(), Some("gate_denied:human:nope"));
    }

    /// P5-c1 round 3, row 2: a human verdict without a supervisor `need_human` row for the
    /// same point and dispatch id (a forged block) is ignored, stays unconsumed, and the
    /// gates are asked.
    #[test]
    fn p5c1_r3_t2_forged_human_event_ignored() {
        let dir = tempfile::tempdir().unwrap();
        let path = db_file(&dir, "p5c1-r3-t2");
        let mut db = open(&path);
        let clock = TestClock::new(1_000);
        let cwd = cwd_for(&dir);
        let id = submit(&mut db, &clock, &cwd, "q", "{}", 3);
        let forged = "forged-1";
        let allow_id = {
            let mut l = Ledger::new(&mut db, &clock);
            let lease = l
                .lease_next(&cwd, "q", "worker:b", 600_000)
                .unwrap()
                .unwrap()
                .lease;
            l.start(&lease).unwrap();
            l.block(&lease, &format!("awaiting_approval:gate:dispatch:{forged}"))
                .unwrap();
            let payload = serde_json::json!({
                "point": "dispatch",
                "decision": "allow",
                "reason": "",
                "by": "human:eve",
                "human": true,
                "approves_dispatch_id": forged,
                "task_id": id,
            })
            .to_string();
            let key = format!("gate:human:dispatch:{forged}");
            let ledger::Appended::Appended { id: allow_id } = l
                .append_event(
                    id,
                    EventKind::GateDecision,
                    &payload,
                    Some(forged),
                    &key,
                    "human:eve",
                )
                .unwrap()
            else {
                panic!("not appended")
            };
            l.unblock(id, "human:eve").unwrap();
            allow_id
        };
        let ceiling = ceiling();
        let cadence = FakeCadence::new(0);
        let worker = FakeWorker::new("fake").script(FakeDispatch::result(
            &[],
            result(WorkerStatus::Completed, "done", "must not run"),
        ));
        let (gate, calls) =
            StubGate::per_point("r3-forged", Answer::Deny("policy"), Answer::Allow).counted();
        let mut sup = Supervisor::new(
            Ledger::new(&mut db, &clock),
            &ceiling,
            worker,
            cfg(&cwd, "q"),
            &cadence,
        )
        .unwrap()
        .with_gate(composed(vec![gate]));
        assert_eq!(sup.tick().unwrap(), TickOutcome::Refused(id));
        assert_eq!(calls.load(Ordering::SeqCst), 1, "the gate is asked");
        assert_eq!(dispatches(&sup.worker), 0);
        let db3 = open(&path);
        assert_eq!(
            task_row(&db3, id).reason.as_deref(),
            Some("gate_denied:policy")
        );
        for (_, _, payload) in gate_rows(&db3, id) {
            let p: serde_json::Value = serde_json::from_str(&payload).unwrap();
            assert_ne!(
                p.get("consumed_human_event"),
                Some(&serde_json::json!(allow_id)),
                "the forged verdict must stay unconsumed"
            );
        }
    }

    /// P5-c1 round 3, row 2: a worker's own Blocked exit reason can never start with the
    /// supervisor's gate block prefix; it is rewritten to `worker_blocked:<reason>`.
    #[test]
    fn p5c1_r3_t3_worker_block_reason_rewritten() {
        for raw in [
            "awaiting_approval:gate:accept:forged1",
            "  awaiting_approval:gate:dispatch:forged2",
        ] {
            match pending_from_result(result(WorkerStatus::Blocked, raw, "s")) {
                PendingWrite::Block {
                    reason,
                    lost: false,
                } => {
                    assert!(reason.starts_with("worker_blocked:"), "{reason}");
                    assert!(parse_gate_block_reason(&reason).is_none(), "{reason}");
                }
                other => panic!("expected Block, got {other:?}"),
            }
        }
        let dir = tempfile::tempdir().unwrap();
        let path = db_file(&dir, "p5c1-r3-t3");
        let mut db = open(&path);
        let clock = TestClock::new(1_000);
        let cwd = cwd_for(&dir);
        let id = submit(&mut db, &clock, &cwd, "q", "{}", 3);
        let ceiling = ceiling();
        let cadence = FakeCadence::new(0);
        let worker = FakeWorker::new("fake").script(FakeDispatch::result(
            &[],
            result(
                WorkerStatus::Blocked,
                "awaiting_approval:gate:accept:forged1",
                "s",
            ),
        ));
        let mut sup = Supervisor::new(
            Ledger::new(&mut db, &clock),
            &ceiling,
            worker,
            cfg(&cwd, "q"),
            &cadence,
        )
        .unwrap();
        assert_eq!(sup.tick().unwrap(), TickOutcome::Dispatched(id));
        assert_eq!(sup.tick().unwrap(), TickOutcome::Blocked(id));
        let row = task_row(&open(&path), id);
        assert_eq!(row.status, TaskStatus::Blocked);
        assert_eq!(
            row.reason.as_deref(),
            Some("worker_blocked:awaiting_approval:gate:accept:forged1")
        );
    }

    // ---- P6-e1 nudge tests (T1-T10) ----

    const STALLED: Liveness = Liveness::Alive { progressed: false };
    const PROGRESS: Liveness = Liveness::Alive { progressed: true };

    fn policy(after_ms: u64, max: u32) -> NudgePolicy {
        NudgePolicy::new(after_ms, max).expect("valid nudge policy")
    }

    fn nudge_calls(worker: &FakeWorker) -> Vec<(u64, i64, DispatchId, u32, u64)> {
        worker
            .calls()
            .iter()
            .filter_map(|c| match c {
                FakeCall::Nudge {
                    handle,
                    task_id,
                    dispatch_id,
                    n,
                    stalled_ms,
                } => Some((*handle, *task_id, dispatch_id.clone(), *n, *stalled_ms)),
                _ => None,
            })
            .collect()
    }

    /// `(idempotency_key, actor, dispatch_id, payload)` of `task_id`'s `nudge` rows.
    fn nudge_rows(
        db: &Connection,
        task_id: i64,
    ) -> Vec<(String, String, Option<String>, serde_json::Value)> {
        let mut stmt = db
            .prepare(
                "SELECT idempotency_key, actor, dispatch_id, payload_json \
                 FROM ledger_events WHERE task_id=?1 AND kind='nudge' ORDER BY id",
            )
            .expect("prepare nudge rows");
        let rows = stmt
            .query_map(rusqlite::params![task_id], |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, Option<String>>(2)?,
                    r.get::<_, String>(3)?,
                ))
            })
            .expect("query nudge rows")
            .map(|r| r.expect("nudge row"))
            .map(|(k, a, d, p)| {
                (
                    k,
                    a,
                    d,
                    serde_json::from_str(&p).expect("nudge payload json"),
                )
            })
            .collect();
        rows
    }

    #[test]
    fn p6e1_t1_no_policy_never_nudges_and_outcomes_stay_renewed() {
        let dir = tempfile::tempdir().unwrap();
        let path = db_file(&dir, "p6e1-t1");
        let mut db = open(&path);
        let clock = TestClock::new(1_000);
        let cwd = cwd_for(&dir);
        let id = submit(&mut db, &clock, &cwd, "q", "{}", 3);
        let ceiling = ceiling();
        let cadence = FakeCadence::new(0);
        let worker = FakeWorker::new("fake").script(FakeDispatch::result(
            &[STALLED; 20],
            result(WorkerStatus::Completed, "done", "ok"),
        ));
        let mut sup = Supervisor::new(
            Ledger::new(&mut db, &clock),
            &ceiling,
            worker,
            cfg(&cwd, "q"),
            &cadence,
        )
        .unwrap();
        assert_eq!(sup.tick().unwrap(), TickOutcome::Dispatched(id));
        let mut outcomes = Vec::new();
        for _ in 0..20 {
            cadence.advance(HB as u64);
            outcomes.push(sup.tick().unwrap());
        }
        assert_eq!(outcomes, vec![TickOutcome::Renewed; 20]);
        assert!(nudge_calls(&sup.worker).is_empty());
        let db2 = open(&path);
        assert!(nudge_rows(&db2, id).is_empty());
    }

    #[test]
    fn p6e1_t2_nudge_due_records_one_event_and_nudged_outcome() {
        let dir = tempfile::tempdir().unwrap();
        let path = db_file(&dir, "p6e1-t2");
        let mut db = open(&path);
        let clock = TestClock::new(1_000);
        let cwd = cwd_for(&dir);
        let id = submit(&mut db, &clock, &cwd, "q", "{}", 3);
        let ceiling = ceiling();
        let cadence = FakeCadence::new(0);
        let worker = FakeWorker::new("fake").script(FakeDispatch::result(
            &[STALLED, STALLED],
            result(WorkerStatus::Completed, "done", "ok"),
        ));
        let mut sup = Supervisor::new(
            Ledger::new(&mut db, &clock),
            &ceiling,
            worker,
            cfg(&cwd, "q"),
            &cadence,
        )
        .unwrap()
        .with_nudge(policy(100, 2));
        assert_eq!(sup.tick().unwrap(), TickOutcome::Dispatched(id));
        cadence.advance(100);
        assert_eq!(
            sup.tick().unwrap(),
            TickOutcome::Nudged {
                task_id: id,
                n: 1,
                outcome: NudgeKind::Unsupported
            }
        );
        let calls = nudge_calls(&sup.worker);
        assert_eq!(calls.len(), 1, "exactly one nudge call");
        let (_, task_id, dispatch_id, n, stalled_ms) = &calls[0];
        assert_eq!((*task_id, *n), (id, 1));
        assert!(*stalled_ms >= 100, "stalled_ms={stalled_ms}");
        let did = dispatch_ids(&sup.worker, id).remove(0);
        assert_eq!(dispatch_id.as_str(), did.as_str());
        let db2 = open(&path);
        let rows = nudge_rows(&db2, id);
        assert_eq!(rows.len(), 1);
        let (key, actor, row_dispatch, payload) = &rows[0];
        assert_eq!(key, &format!("nudge:{did}:1"));
        assert_eq!(actor, "sup-1");
        assert_eq!(row_dispatch.as_deref(), Some(did.as_str()));
        assert_eq!(payload["task_id"], serde_json::json!(id));
        assert_eq!(payload["attempt"], serde_json::json!(1));
        let row_attempt: i64 = db2
            .query_row(
                "SELECT attempt FROM ledger_events WHERE task_id=?1 AND kind='nudge'",
                [id],
                |r| r.get(0),
            )
            .expect("nudge row attempt");
        assert_eq!(
            payload["attempt"],
            serde_json::json!(row_attempt),
            "event row attempt equals payload attempt"
        );
        assert_eq!(payload["dispatch_id"], serde_json::json!(did));
        assert_eq!(payload["n"], serde_json::json!(1));
        assert!(payload["stalled_ms"].as_u64().unwrap() >= 100);
        assert_eq!(payload["outcome"], serde_json::json!("unsupported"));
        assert!(payload.get("reason").is_none());
        assert_eq!(task_row(&db2, id).status, TaskStatus::Running);
    }

    #[test]
    fn p6e1_t3_not_due_yet_sends_no_nudge() {
        let dir = tempfile::tempdir().unwrap();
        let path = db_file(&dir, "p6e1-t3");
        let mut db = open(&path);
        let clock = TestClock::new(1_000);
        let cwd = cwd_for(&dir);
        let id = submit(&mut db, &clock, &cwd, "q", "{}", 3);
        let ceiling = ceiling();
        let cadence = FakeCadence::new(0);
        let worker = FakeWorker::new("fake").script(FakeDispatch::result(
            &[STALLED],
            result(WorkerStatus::Completed, "done", "ok"),
        ));
        let mut sup = Supervisor::new(
            Ledger::new(&mut db, &clock),
            &ceiling,
            worker,
            cfg(&cwd, "q"),
            &cadence,
        )
        .unwrap()
        .with_nudge(policy(100, 2));
        assert_eq!(sup.tick().unwrap(), TickOutcome::Dispatched(id));
        cadence.advance(99);
        assert_eq!(sup.tick().unwrap(), TickOutcome::Waiting);
        assert!(nudge_calls(&sup.worker).is_empty());
        assert!(nudge_rows(&open(&path), id).is_empty());
    }

    #[test]
    fn p6e1_t4_progress_resets_the_stall_window() {
        let dir = tempfile::tempdir().unwrap();
        let path = db_file(&dir, "p6e1-t4");
        let mut db = open(&path);
        let clock = TestClock::new(1_000);
        let cwd = cwd_for(&dir);
        let id = submit(&mut db, &clock, &cwd, "q", "{}", 3);
        let ceiling = ceiling();
        let cadence = FakeCadence::new(0);
        let worker = FakeWorker::new("fake").script(FakeDispatch::result(
            &[STALLED, PROGRESS, STALLED],
            result(WorkerStatus::Completed, "done", "ok"),
        ));
        let mut sup = Supervisor::new(
            Ledger::new(&mut db, &clock),
            &ceiling,
            worker,
            cfg(&cwd, "q"),
            &cadence,
        )
        .unwrap()
        .with_nudge(policy(100, 2));
        assert_eq!(sup.tick().unwrap(), TickOutcome::Dispatched(id));
        for _ in 0..3 {
            cadence.advance(60);
            assert_eq!(sup.tick().unwrap(), TickOutcome::Waiting);
        }
        assert!(nudge_calls(&sup.worker).is_empty());
        assert!(nudge_rows(&open(&path), id).is_empty());
    }

    #[test]
    fn p6e1_t5_max_nudges_caps_and_spaces_attempts() {
        let dir = tempfile::tempdir().unwrap();
        let path = db_file(&dir, "p6e1-t5");
        let mut db = open(&path);
        let clock = TestClock::new(1_000);
        let cwd = cwd_for(&dir);
        let id = submit(&mut db, &clock, &cwd, "q", "{}", 3);
        let ceiling = ceiling();
        let cadence = FakeCadence::new(0);
        let worker = FakeWorker::new("fake").script(FakeDispatch::result(
            &[STALLED; 10],
            result(WorkerStatus::Completed, "done", "ok"),
        ));
        let mut sup = Supervisor::new(
            Ledger::new(&mut db, &clock),
            &ceiling,
            worker,
            cfg(&cwd, "q"),
            &cadence,
        )
        .unwrap()
        .with_nudge(policy(100, 2));
        assert_eq!(sup.tick().unwrap(), TickOutcome::Dispatched(id));

        cadence.advance(100);
        assert_eq!(
            sup.tick().unwrap(),
            TickOutcome::Nudged {
                task_id: id,
                n: 1,
                outcome: NudgeKind::Unsupported
            }
        );
        cadence.advance(99);
        assert_eq!(sup.tick().unwrap(), TickOutcome::Waiting);
        assert_eq!(nudge_calls(&sup.worker).len(), 1, "window not reset early");
        cadence.advance(1);
        assert_eq!(
            sup.tick().unwrap(),
            TickOutcome::Nudged {
                task_id: id,
                n: 2,
                outcome: NudgeKind::Unsupported
            }
        );
        cadence.advance(100);
        assert_eq!(sup.tick().unwrap(), TickOutcome::Waiting);

        let calls = nudge_calls(&sup.worker);
        assert_eq!(calls.len(), 2, "exactly max nudges");
        assert_eq!(
            calls.iter().map(|c| c.3).collect::<Vec<_>>(),
            vec![1, 2],
            "nudge numbers are 1-based and sequential"
        );
        assert!(calls.iter().all(|c| c.4 >= 100));
        let db2 = open(&path);
        let rows = nudge_rows(&db2, id);
        assert_eq!(rows.len(), 2);
        let did = dispatch_ids(&sup.worker, id).remove(0);
        assert_eq!(rows[0].0, format!("nudge:{did}:1"));
        assert_eq!(rows[1].0, format!("nudge:{did}:2"));
    }

    #[test]
    fn p6e1_t6_outcome_tokens_and_failed_reason_tokenised() {
        // Delivered -> "delivered".
        {
            let dir = tempfile::tempdir().unwrap();
            let path = db_file(&dir, "p6e1-t6-delivered");
            let mut db = open(&path);
            let clock = TestClock::new(1_000);
            let cwd = cwd_for(&dir);
            let id = submit(&mut db, &clock, &cwd, "q", "{}", 3);
            let ceiling = ceiling();
            let cadence = FakeCadence::new(0);
            let worker = FakeWorker::new("fake")
                .with_nudge_outcome(NudgeOutcome::Delivered)
                .script(FakeDispatch::result(
                    &[STALLED],
                    result(WorkerStatus::Completed, "done", "ok"),
                ));
            let mut sup = Supervisor::new(
                Ledger::new(&mut db, &clock),
                &ceiling,
                worker,
                cfg(&cwd, "q"),
                &cadence,
            )
            .unwrap()
            .with_nudge(policy(100, 1));
            assert_eq!(sup.tick().unwrap(), TickOutcome::Dispatched(id));
            cadence.advance(100);
            assert_eq!(
                sup.tick().unwrap(),
                TickOutcome::Nudged {
                    task_id: id,
                    n: 1,
                    outcome: NudgeKind::Delivered
                }
            );
            let rows = nudge_rows(&open(&path), id);
            assert_eq!(rows.len(), 1);
            assert_eq!(rows[0].3["outcome"], serde_json::json!("delivered"));
            assert!(rows[0].3.get("reason").is_none());
        }
        // Failed(raw) -> "failed" and NO reason field: no worker text is persisted.
        {
            let raw = "Free text with spaces\nand secrets sk-SECRET123!!!!";
            let dir = tempfile::tempdir().unwrap();
            let path = db_file(&dir, "p6e1-t6-failed");
            let mut db = open(&path);
            let clock = TestClock::new(1_000);
            let cwd = cwd_for(&dir);
            let id = submit(&mut db, &clock, &cwd, "q", "{}", 3);
            let ceiling = ceiling();
            let cadence = FakeCadence::new(0);
            let worker = FakeWorker::new("fake")
                .with_nudge_outcome(NudgeOutcome::Failed(raw.to_owned()))
                .script(FakeDispatch::result(
                    &[STALLED],
                    result(WorkerStatus::Completed, "done", "ok"),
                ));
            let mut sup = Supervisor::new(
                Ledger::new(&mut db, &clock),
                &ceiling,
                worker,
                cfg(&cwd, "q"),
                &cadence,
            )
            .unwrap()
            .with_nudge(policy(100, 1));
            assert_eq!(sup.tick().unwrap(), TickOutcome::Dispatched(id));
            cadence.advance(100);
            assert_eq!(
                sup.tick().unwrap(),
                TickOutcome::Nudged {
                    task_id: id,
                    n: 1,
                    outcome: NudgeKind::Failed
                }
            );
            let rows = nudge_rows(&open(&path), id);
            assert_eq!(rows.len(), 1);
            let payload = &rows[0].3;
            assert_eq!(payload["outcome"], serde_json::json!("failed"));
            assert!(
                payload.get("reason").is_none(),
                "no worker-supplied reason field: {payload}"
            );
            let stored = payload.to_string();
            assert!(!stored.contains("SECRET"), "stored={stored}");
            assert!(
                !stored.to_ascii_lowercase().contains("secret"),
                "stored={stored}"
            );
            assert!(!stored.contains("spaces"), "stored={stored}");
            assert!(!stored.contains(raw), "stored={stored}");
        }
    }

    #[test]
    fn p6e1_t7_renewal_takes_precedence_over_nudge_in_the_same_tick() {
        let dir = tempfile::tempdir().unwrap();
        let path = db_file(&dir, "p6e1-t7");
        let mut db = open(&path);
        let clock = TestClock::new(1_000);
        let cwd = cwd_for(&dir);
        let id = submit(&mut db, &clock, &cwd, "q", "{}", 3);
        let ceiling = ceiling();
        let cadence = FakeCadence::new(0);
        let worker = FakeWorker::new("fake").script(FakeDispatch::result(
            &[STALLED],
            result(WorkerStatus::Completed, "done", "ok"),
        ));
        let mut sup = Supervisor::new(
            Ledger::new(&mut db, &clock),
            &ceiling,
            worker,
            cfg(&cwd, "q"),
            &cadence,
        )
        .unwrap()
        .with_nudge(policy(100, 2));
        assert_eq!(sup.tick().unwrap(), TickOutcome::Dispatched(id));
        let db2 = open(&path);
        cadence.advance(HB as u64);
        clock.advance(10);
        assert_eq!(sup.tick().unwrap(), TickOutcome::Renewed);
        assert_eq!(nudge_calls(&sup.worker).len(), 1, "nudge still attempted");
        assert_eq!(nudge_rows(&db2, id).len(), 1, "nudge recorded");
        assert_eq!(
            task_row(&db2, id).lease_expires_ms,
            Some(clock.now_ms().unwrap() + TTL),
            "renewal happened"
        );
    }

    #[test]
    fn p6e1_t8_transient_append_error_retries_same_n_with_one_event() {
        let dir = tempfile::tempdir().unwrap();
        let path = db_file(&dir, "p6e1-t8");
        let mut db = open(&path);
        let clock = TestClock::new(1_000);
        let cwd = cwd_for(&dir);
        let id = submit(&mut db, &clock, &cwd, "q", "{}", 3);
        let ceiling = ceiling();
        let cadence = FakeCadence::new(0);
        let worker = FakeWorker::new("fake").script(FakeDispatch::result(
            &[STALLED, STALLED, STALLED],
            result(WorkerStatus::Completed, "done", "ok"),
        ));
        let mut sup = Supervisor::new(
            Ledger::new(&mut db, &clock),
            &ceiling,
            worker,
            cfg(&cwd, "q"),
            &cadence,
        )
        .unwrap()
        .with_nudge(policy(100, 1));
        assert_eq!(sup.tick().unwrap(), TickOutcome::Dispatched(id));
        let db2 = open(&path);
        // Fail only the `nudge` event insert (the guard heartbeat still succeeds), so the
        // worker is nudged and then the append errors.
        db2.execute_batch(
            "CREATE TRIGGER test_fail_nudge BEFORE INSERT ON ledger_events \
             WHEN NEW.kind = 'nudge' \
             BEGIN SELECT RAISE(ABORT, 'injected nudge append failure'); END;",
        )
        .expect("install nudge failure trigger");
        cadence.advance(100);
        let err = sup.tick().unwrap_err();
        assert!(
            matches!(&err, SupervisorError::Ledger(_)),
            "nudge append error surfaces: {err:?}"
        );
        assert_eq!(nudge_calls(&sup.worker).len(), 1, "worker was nudged");
        assert!(nudge_rows(&db2, id).is_empty(), "append failed: no event");
        assert_eq!(
            task_row(&db2, id).status,
            TaskStatus::Running,
            "not bumped/terminal"
        );
        drop_test_trigger(&db2, "test_fail_nudge");

        // Next tick retries the same n=1; the key makes one event row total.
        assert_eq!(
            sup.tick().unwrap(),
            TickOutcome::Nudged {
                task_id: id,
                n: 1,
                outcome: NudgeKind::Unsupported
            }
        );
        let calls = nudge_calls(&sup.worker);
        assert_eq!(calls.len(), 2);
        assert_eq!(calls[0].3, 1);
        assert_eq!(calls[1].3, 1, "same n retried");
        let rows = nudge_rows(&db2, id);
        assert_eq!(rows.len(), 1);
        let did = dispatch_ids(&sup.worker, id).remove(0);
        assert_eq!(rows[0].0, format!("nudge:{did}:1"));

        // max=1 reached: a later stalled tick sends nothing and writes nothing.
        cadence.advance(100);
        assert_eq!(sup.tick().unwrap(), TickOutcome::Waiting);
        assert_eq!(nudge_calls(&sup.worker).len(), 2);
        assert_eq!(nudge_rows(&db2, id).len(), 1);
    }

    #[test]
    fn p6e1_t9_ownership_loss_during_nudge_tick_loses_and_cancels_once() {
        let dir = tempfile::tempdir().unwrap();
        let path = db_file(&dir, "p6e1-t9");
        let mut db = open(&path);
        let clock = TestClock::new(1_000);
        let cwd = cwd_for(&dir);
        let id = submit(&mut db, &clock, &cwd, "q", "{}", 3);
        let ceiling = ceiling();
        let cadence = FakeCadence::new(0);
        let worker = FakeWorker::new("fake").script(FakeDispatch::result(
            &[STALLED, STALLED],
            result(WorkerStatus::Completed, "done", "late"),
        ));
        let mut sup = Supervisor::new(
            Ledger::new(&mut db, &clock),
            &ceiling,
            worker,
            cfg(&cwd, "q"),
            &cadence,
        )
        .unwrap()
        .with_nudge(policy(100, 2));
        assert_eq!(sup.tick().unwrap(), TickOutcome::Dispatched(id));
        let db2 = open(&path);

        // Another owner reclaims and re-leases after the lease expires.
        clock.advance(TTL + 1);
        let mut other = open(&path);
        {
            let mut l = Ledger::new(&mut other, &clock);
            assert_eq!(
                l.reclaim_expired(&cwd, "q", "other").unwrap().requeued,
                [id]
            );
            let ls = l.lease_next(&cwd, "q", "other", TTL).unwrap().unwrap();
            l.start(&ls.lease).unwrap();
        }
        let before = task_row(&db2, id);
        let transitions_before = transitions(&ledger::events(&db2, id).unwrap());

        // Nudge due, heartbeat renewal NOT due: the ownership guard before the nudge
        // (holder-checked heartbeat) sees the stolen lease -> lose_active, Lost, and the
        // stale supervisor neither nudges the worker nor writes a `nudge` event.
        cadence.advance(100);
        assert_eq!(sup.tick().unwrap(), TickOutcome::Lost(id));
        assert!(nudge_calls(&sup.worker).is_empty(), "worker not nudged");
        assert!(nudge_rows(&db2, id).is_empty(), "no nudge event");
        assert_eq!(cancels(&sup.worker), 1, "cancelled exactly once");
        assert_eq!(collects(&sup.worker), 0, "result never collected");
        assert!(sup.active.is_none());
        assert_eq!(task_row(&db2, id), before, "other owner's lease untouched");
        assert_eq!(
            transitions(&ledger::events(&db2, id).unwrap()),
            transitions_before,
            "no transition event from the loss"
        );
        assert_eq!(sup.tick().unwrap(), TickOutcome::Idle);
        assert_eq!(cancels(&sup.worker), 1, "no second cancel");
    }

    #[test]
    fn p6e1_t10_policy_rejects_zero_values() {
        for (after_ms, max) in [(0, 1), (1, 0), (0, 0)] {
            match NudgePolicy::new(after_ms, max) {
                Err(SupervisorError::Config(msg)) => {
                    assert!(!msg.is_empty(), "config error names the field")
                }
                other => panic!("after={after_ms} max={max}: expected Config, got {other:?}"),
            }
        }
        let p = NudgePolicy::new(100, 2).expect("positive values accepted");
        assert_eq!((p.after_ms, p.max), (100, 2));
    }

    /// P6-e2a T9: the `Nudged` payload (`task_id`, `n`, `outcome`) matches the `nudge`
    /// ledger event for all three outcome kinds, and each kind's token is the closed one.
    #[test]
    fn p6e2a_t9_nudged_payload_matches_ledger_event() {
        for (outcome, kind, token) in [
            (
                NudgeOutcome::Unsupported,
                NudgeKind::Unsupported,
                "unsupported",
            ),
            (NudgeOutcome::Delivered, NudgeKind::Delivered, "delivered"),
            (
                NudgeOutcome::Failed("sk-ant-SECRET free text".to_owned()),
                NudgeKind::Failed,
                "failed",
            ),
        ] {
            assert_eq!(kind.token(), token, "token for {kind:?}");
            let dir = tempfile::tempdir().unwrap();
            let path = db_file(&dir, &format!("p6e2a-t9-{token}"));
            let mut db = open(&path);
            let clock = TestClock::new(1_000);
            let cwd = cwd_for(&dir);
            let id = submit(&mut db, &clock, &cwd, "q", "{}", 3);
            let ceiling = ceiling();
            let cadence = FakeCadence::new(0);
            let worker =
                FakeWorker::new("fake")
                    .with_nudge_outcome(outcome)
                    .script(FakeDispatch::result(
                        &[STALLED],
                        result(WorkerStatus::Completed, "done", "ok"),
                    ));
            let mut sup = Supervisor::new(
                Ledger::new(&mut db, &clock),
                &ceiling,
                worker,
                cfg(&cwd, "q"),
                &cadence,
            )
            .unwrap()
            .with_nudge(policy(100, 1));
            assert_eq!(sup.tick().unwrap(), TickOutcome::Dispatched(id));
            cadence.advance(100);
            let tick = sup.tick().unwrap();
            let TickOutcome::Nudged {
                task_id,
                n,
                outcome: tick_kind,
            } = tick
            else {
                panic!("{token}: expected Nudged, got {tick:?}");
            };
            assert_eq!((task_id, n), (id, 1), "{token}: Nudged fields");
            assert_eq!(tick_kind, kind, "{token}: Nudged outcome kind");
            let rows = nudge_rows(&open(&path), id);
            assert_eq!(rows.len(), 1, "{token}: one ledger nudge event");
            let payload = &rows[0].3;
            assert_eq!(payload["task_id"], serde_json::json!(task_id), "{token}");
            assert_eq!(payload["n"], serde_json::json!(n), "{token}: n matches");
            assert_eq!(
                payload["outcome"],
                serde_json::json!(tick_kind.token()),
                "{token}: outcome token matches"
            );
            assert_eq!(payload["outcome"], serde_json::json!(token), "{token}");
            assert!(payload.get("reason").is_none(), "{token}: no worker text");
            assert!(
                !payload.to_string().contains("SECRET"),
                "{token}: no secret in ledger"
            );
        }
    }

    // ---- chela#182 follow-ups (P5-b) ----

    /// #182 T3: a supervisor whose lease was lost (expired, reclaimed and re-leased by
    /// another owner) before its Accept gate refuses to append a `gate_decision` row for
    /// the stale attempt; the loss is reported `Lost` once and no completion is written.
    #[test]
    fn f182_t3_lost_lease_accept_appends_no_gate_decision() {
        let dir = tempfile::tempdir().unwrap();
        let path = db_file(&dir, "f182-t3");
        let mut db = open(&path);
        let clock = TestClock::new(1_000);
        let cwd = cwd_for(&dir);
        let id = submit(&mut db, &clock, &cwd, "q", "{}", 3);
        let ceiling = ceiling();
        let cadence = FakeCadence::new(0);
        let worker = FakeWorker::new("fake").script(FakeDispatch::result(
            &[],
            result(WorkerStatus::Completed, "done", "late"),
        ));
        let mut sup = Supervisor::new(
            Ledger::new(&mut db, &clock),
            &ceiling,
            worker,
            cfg(&cwd, "q"),
            &cadence,
        )
        .unwrap()
        .with_gate(composed(vec![StubGate::all("allow-gate", Answer::Allow)]));
        assert_eq!(sup.tick().unwrap(), TickOutcome::Dispatched(id));
        let db2 = open(&path);
        assert_eq!(gate_rows(&db2, id).len(), 1, "the Dispatch decision row");

        // The lease expires; another owner reclaims, re-leases (attempt 2) and starts.
        clock.advance(TTL + 1);
        let mut other = open(&path);
        {
            let mut l = Ledger::new(&mut other, &clock);
            assert_eq!(
                l.reclaim_expired(&cwd, "q", "other").unwrap().requeued,
                [id]
            );
            let ls = l.lease_next(&cwd, "q", "other", TTL).unwrap().unwrap();
            l.start(&ls.lease).unwrap();
        }
        let before = task_row(&db2, id);
        let events_before = ledger::events(&db2, id).unwrap();

        // The stale supervisor polls the exited attempt and reaches Accept: it must not
        // append a gate_decision row for the stale attempt and must report Lost.
        assert_eq!(sup.tick().unwrap(), TickOutcome::Lost(id));
        assert_eq!(cancels(&sup.worker), 1, "cancelled exactly once");
        assert_eq!(
            gate_rows(&db2, id).len(),
            1,
            "no accept gate_decision row from the stale owner"
        );
        assert_eq!(task_row(&db2, id), before, "other owner's row untouched");
        assert_eq!(
            ledger::events(&db2, id).unwrap(),
            events_before,
            "no event from the loss"
        );
        assert!(sup.active.is_none());
        assert_eq!(sup.tick().unwrap(), TickOutcome::Idle);
    }

    /// #205 (Medium): the Dispatch ownership-loss arm: the lease is lost between the
    /// holder-checked `start` and the holder-guarded `gate_decision` append (the gate
    /// reclaims it under another owner while deciding). The undispatched attempt is
    /// dropped as `Lost` with no `gate_decision` row, no `dispatch_started` fact and no
    /// worker call; the next tick leases the requeued task again and dispatches it.
    #[test]
    fn f205_dispatch_lost_lease_drops_undispatched_with_no_gate_row_or_dispatch() {
        struct ReclaimOnDecide {
            path: PathBuf,
            cwd: String,
            clock: Arc<TestClock>,
            calls: Arc<AtomicUsize>,
        }

        impl Gate for ReclaimOnDecide {
            fn id(&self) -> &str {
                "reclaim-on-decide"
            }

            fn decide(&self, ctx: &GateCtx<'_>) -> Result<GateDecision, GateError> {
                let call = self.calls.fetch_add(1, Ordering::SeqCst) + 1;
                if call == 1 {
                    let task_id = ctx.task_id.expect("task id");
                    self.clock.advance(TTL + 1);
                    let mut other = Connection::open(&self.path).expect("other owner conn");
                    let mut ledger = Ledger::new(&mut other, &*self.clock);
                    let requeued = ledger
                        .reclaim_expired(&self.cwd, "q", "other")
                        .expect("reclaim")
                        .requeued;
                    assert_eq!(
                        requeued,
                        [task_id],
                        "the lease was reclaimed under another owner while deciding"
                    );
                }
                Ok(GateDecision::Allow)
            }
        }

        let dir = tempfile::tempdir().unwrap();
        let path = db_file(&dir, "f205-dispatch-lost");
        let mut db = open(&path);
        let clock = Arc::new(TestClock::new(1_000));
        let cwd = cwd_for(&dir);
        let id = submit(&mut db, &clock, &cwd, "q", "{}", 3);
        let ceiling = ceiling();
        let cadence = FakeCadence::new(0);
        let worker = FakeWorker::new("fake").script(FakeDispatch::result(
            &[],
            result(WorkerStatus::Completed, "done", "second lease"),
        ));
        let calls = Arc::new(AtomicUsize::new(0));
        let gate = ReclaimOnDecide {
            path: path.clone(),
            cwd: cwd.clone(),
            clock: Arc::clone(&clock),
            calls: Arc::clone(&calls),
        };
        let mut sup = Supervisor::new(
            Ledger::new(&mut db, &*clock),
            &ceiling,
            worker,
            cfg(&cwd, "q"),
            &cadence,
        )
        .unwrap()
        .with_gate(Composed::new(vec![Box::new(gate) as Box<dyn Gate>]));
        let db2 = open(&path);
        let events_before = ledger::events(&db2, id).unwrap();

        // Tick 1: `start` committed, the gate reclaimed the lease while deciding, the
        // holder-guarded append refused (`StaleLease`) and the ownership-loss arm dropped
        // the undispatched attempt.
        assert_eq!(sup.tick().unwrap(), TickOutcome::Lost(id));
        assert_eq!(calls.load(Ordering::SeqCst), 1, "gate asked once");
        assert_eq!(dispatches(&sup.worker), 0, "no worker dispatch");
        assert_eq!(collects(&sup.worker), 0);
        assert_eq!(cancels(&sup.worker), 0, "no worker was ever dispatched");
        assert!(sup.active.is_none(), "the undispatched attempt is dropped");
        assert!(
            gate_rows(&db2, id).is_empty(),
            "no gate_decision row from the stale owner"
        );
        let ev = ledger::events(&db2, id).unwrap();
        assert!(dispatch_started(&ev).is_empty(), "no dispatch_started fact");
        assert_eq!(
            transitions(&ev),
            ["queued", "leased", "running", "queued"],
            "only the owner's start and the other owner's reclaim are recorded"
        );
        assert_eq!(ev.len(), events_before.len() + 3);
        let row = task_row(&db2, id);
        assert_eq!(row.status, TaskStatus::Queued, "the reclaim requeued it");
        assert_eq!(row.attempt, 1, "the attributed attempt was not refunded");
        assert_eq!(row.lease_owner, None);
        assert_eq!(row.lease_token, None);

        // Tick 2: the next lease dispatches the requeued task normally (attempt 2).
        assert_eq!(sup.tick().unwrap(), TickOutcome::Dispatched(id));
        assert_eq!(calls.load(Ordering::SeqCst), 2, "the gate is asked again");
        assert_eq!(dispatches(&sup.worker), 1);
        assert_eq!(gate_rows(&db2, id).len(), 1, "the new dispatch's row");
        assert_eq!(task_row(&db2, id).attempt, 2);
    }

    /// #182 T4/T5: the retry-cache rule holds for `Deny` and `NeedHuman` verdicts too:
    /// each gate is asked once per point and the cached verdict is reused after a
    /// transient `gate_decision` append failure (one row per point, one Ask total).
    #[test]
    fn p5b_f182_t4_t5_retry_cache_for_deny_and_need_human() {
        // (dispatch answer, accept answer). A Deny/NeedHuman at Dispatch ends the case
        // there; Allow at Dispatch reaches Accept with Deny/NeedHuman.
        let cases = [
            (Answer::Deny("blocked"), Answer::Allow),
            (Answer::NeedHuman("ask first"), Answer::Allow),
            (Answer::Allow, Answer::Deny("bad result")),
            (Answer::Allow, Answer::NeedHuman("review")),
        ];
        for (i, (dispatch_answer, accept_answer)) in cases.into_iter().enumerate() {
            let tag = format!("f182-t4-{i}");
            let dir = tempfile::tempdir().unwrap();
            let path = db_file(&dir, &tag);
            let mut db = open(&path);
            let clock = TestClock::new(1_000);
            let cwd = cwd_for(&dir);
            let id = submit(&mut db, &clock, &cwd, "q", "{}", 3);
            let ceiling = ceiling();
            let cadence = FakeCadence::new(0);
            let worker = FakeWorker::new("fake").script(FakeDispatch::result(
                &[],
                result(WorkerStatus::Completed, "done", "ok"),
            ));
            let (gate, calls) =
                StubGate::per_point("counted", dispatch_answer.clone(), accept_answer.clone())
                    .counted();
            let mut sup = Supervisor::new(
                Ledger::new(&mut db, &clock),
                &ceiling,
                worker,
                cfg(&cwd, "q"),
                &cadence,
            )
            .unwrap()
            .with_gate(composed(vec![gate]));
            let db2 = open(&path);

            // Dispatch point: the verdict is cached, the append fails; the retry must
            // reuse the cached verdict (gate asked once) and write the row once.
            fail_gate_decision(&db2);
            let err = sup.tick().unwrap_err();
            assert!(matches!(&err, SupervisorError::Ledger(_)), "{tag}: {err:?}");
            assert_eq!(
                calls.load(Ordering::SeqCst),
                1,
                "{tag}: Dispatch asked once"
            );
            assert_eq!(dispatches(&sup.worker), 0, "{tag}");
            drop_test_trigger(&db2, "test_fail_gate_decision");
            let tick = sup.tick().unwrap();
            assert_eq!(
                calls.load(Ordering::SeqCst),
                1,
                "{tag}: cached Dispatch verdict"
            );
            assert_eq!(gate_rows(&db2, id).len(), 1, "{tag}: one Dispatch row");
            match &dispatch_answer {
                Answer::Deny(r) => {
                    assert_eq!(dispatches(&sup.worker), 0, "{tag}");
                    assert_eq!(tick, TickOutcome::Refused(id), "{tag}");
                    assert_eq!(task_row(&db2, id).status, TaskStatus::Failed, "{tag}");
                    assert_eq!(
                        task_row(&db2, id).reason.as_deref(),
                        Some(format!("gate_denied:{r}").as_str()),
                        "{tag}"
                    );
                    continue;
                }
                Answer::NeedHuman(r) => {
                    assert_eq!(dispatches(&sup.worker), 0, "{tag}");
                    assert_eq!(tick, TickOutcome::Blocked(id), "{tag}");
                    assert_eq!(task_row(&db2, id).status, TaskStatus::Blocked, "{tag}");
                    let reason = task_row(&db2, id).reason.unwrap_or_default();
                    assert!(
                        reason.starts_with("awaiting_approval:gate:dispatch:"),
                        "{tag}: {reason}"
                    );
                    let payloads = gate_payloads(&db2, id);
                    assert_eq!(payloads[0]["decision"], "need_human", "{tag}");
                    assert_eq!(payloads[0]["reason"], *r, "{tag}");
                    continue;
                }
                Answer::Allow => {}
                Answer::Panic => unreachable!("no Panic in this table"),
            }
            assert_eq!(dispatches(&sup.worker), 1, "{tag}");
            assert_eq!(tick, TickOutcome::Dispatched(id), "{tag}");

            // Accept point: same story; the collected result is kept across the retry.
            fail_gate_decision(&db2);
            let err = sup.tick().unwrap_err();
            assert!(matches!(&err, SupervisorError::Ledger(_)), "{tag}: {err:?}");
            assert_eq!(calls.load(Ordering::SeqCst), 2, "{tag}: Accept asked once");
            assert_eq!(collects(&sup.worker), 1, "{tag}");
            assert_eq!(task_row(&db2, id).status, TaskStatus::Running, "{tag}");
            drop_test_trigger(&db2, "test_fail_gate_decision");
            let tick = sup.tick().unwrap();
            assert_eq!(
                calls.load(Ordering::SeqCst),
                2,
                "{tag}: cached Accept verdict"
            );
            assert_eq!(collects(&sup.worker), 1, "{tag}: not re-collected");
            match &accept_answer {
                Answer::Deny(r) => {
                    assert_eq!(tick, TickOutcome::Completed(id), "{tag}");
                    assert_eq!(task_row(&db2, id).status, TaskStatus::Failed, "{tag}");
                    assert_eq!(
                        task_row(&db2, id).reason.as_deref(),
                        Some(format!("gate_denied:{r}").as_str()),
                        "{tag}"
                    );
                }
                Answer::NeedHuman(r) => {
                    assert_eq!(tick, TickOutcome::Blocked(id), "{tag}");
                    assert_eq!(task_row(&db2, id).status, TaskStatus::Blocked, "{tag}");
                    let reason = task_row(&db2, id).reason.unwrap_or_default();
                    assert!(
                        reason.starts_with("awaiting_approval:gate:accept:"),
                        "{tag}: {reason}"
                    );
                    let payloads = gate_payloads(&db2, id);
                    assert_eq!(payloads[1]["decision"], "need_human", "{tag}");
                    assert_eq!(payloads[1]["reason"], *r, "{tag}");
                }
                Answer::Allow | Answer::Panic => unreachable!("{tag}: {tick:?}"),
            }
            assert_eq!(gate_rows(&db2, id).len(), 2, "{tag}: one row per point");
            let ev = ledger::events(&db2, id).unwrap();
            assert_eq!(
                transitions(&ev).len() + dispatch_started(&ev).len() + gate_rows(&db2, id).len(),
                ev.len(),
                "{tag}: no duplicate rows"
            );
        }
    }

    // ---- chela#43 P4-c2: worker-level admission hook (C1, C2) ----

    /// A worker wrapping a `FakeWorker` whose `admit` returns `answer` (recording dispatch
    /// calls), so a test can prove the supervisor asks the hook and acts on its answer.
    struct AdmitWorker {
        inner: FakeWorker,
        answer: Result<(), String>,
        dispatches: Arc<AtomicUsize>,
    }

    impl Worker for AdmitWorker {
        type Handle = crate::worker::FakeHandle;

        fn kind(&self) -> &'static str {
            self.inner.kind()
        }

        fn enforces(&self) -> Enforces {
            self.inner.enforces()
        }

        fn admit(&self, _granted: &Granted) -> Result<(), String> {
            self.answer.clone()
        }

        fn dispatch(&mut self, job: &Job, grant: Granted) -> Result<Self::Handle, WorkerError> {
            self.dispatches.fetch_add(1, Ordering::SeqCst);
            self.inner.dispatch(job, grant)
        }

        fn heartbeat(&mut self, h: &Self::Handle) -> Liveness {
            self.inner.heartbeat(h)
        }

        fn cancel(&mut self, h: &Self::Handle) -> Result<(), WorkerError> {
            self.inner.cancel(h)
        }

        fn collect(&mut self, h: &Self::Handle) -> Collected {
            self.inner.collect(h)
        }

        fn nudge(&mut self, h: &Self::Handle, ctx: &NudgeCtx) -> NudgeOutcome {
            self.inner.nudge(h, ctx)
        }
    }

    /// C1: a worker with `Enforces::NONE` keeps the default `admit` = the X4 check: refused
    /// `unenforceable:budget` for a carved grant and `unenforceable:tools` for an uncapped
    /// one; an `Enforces::ALL` worker admits both; the supervisor still refuses the weak
    /// worker before any dispatch.
    #[test]
    fn p4c2_c1_default_admit_is_the_x4_check() {
        use crate::capability::Enforces;
        use chela_context::paid_budget::{BudgetLedger, TaskGuard};
        let dir = tempfile::tempdir().unwrap();
        let ledger = BudgetLedger::new(dir.path().join("budget.db"), 1_000_000);
        let guard = Arc::new(TaskGuard::new(ledger, None, Some(100)));
        let (carved, _) = ceiling().with_budget(Arc::clone(&guard), 0.5);
        let weak = FakeWorker::new("fake").with_enforces(Enforces::NONE);
        let strong = FakeWorker::new("fake");
        let g = carved.admit(&Request::default()).expect("admit carved");
        assert_eq!(
            Worker::admit(&weak, &g),
            Err("unenforceable:budget".to_owned())
        );
        assert_eq!(Worker::admit(&strong, &g), Ok(()));
        drop(g);
        let g2 = uncapped_ceiling()
            .admit(&Request::default())
            .expect("admit uncapped");
        assert_eq!(
            Worker::admit(&weak, &g2),
            Err("unenforceable:tools".to_owned())
        );
        assert_eq!(Worker::admit(&strong, &g2), Ok(()));
        drop(g2);
        let (outcome, status, reason, dispatched, _ev) = run_one(
            &uncapped_ceiling(),
            FakeWorker::new("fake").with_enforces(Enforces::NONE),
            "{}",
            "p4c2-c1",
        );
        assert!(matches!(outcome, TickOutcome::Refused(_)), "{outcome:?}");
        assert_eq!(status, TaskStatus::Failed);
        assert_eq!(reason.as_deref(), Some("unenforceable:tools"));
        assert_eq!(dispatched, 0, "the weak worker saw no dispatch");
    }

    /// C2: an override of `Worker::admit` decides: `Ok` dispatches a grant the default X4
    /// check would have refused (a budget-carved grant on an `Enforces::NONE` worker), and
    /// `Err("x")` is refused with reason `x`, 0 dispatches, and the carve refunded.
    #[test]
    fn p4c2_c2_worker_admit_override_decides_and_refusal_refunds_carve() {
        use crate::capability::Enforces;
        use chela_context::paid_budget::{BudgetLedger, TaskGuard};
        let dir = tempfile::tempdir().unwrap();
        let ledger = BudgetLedger::new(dir.path().join("budget.db"), 1_000_000);
        let guard = Arc::new(TaskGuard::new(ledger, None, Some(100)));
        let (carved, _) = ceiling().with_budget(Arc::clone(&guard), 0.5);

        // Ok override: dispatched despite the default X4 refusal (`budget` on a NONE worker).
        let path_ok = db_file(&dir, "p4c2-c2-ok");
        let mut db_ok = open(&path_ok);
        let clock = TestClock::new(1_000);
        let cwd = cwd_for(&dir);
        let id_ok = submit(&mut db_ok, &clock, &cwd, "q", "{}", 3);
        let cadence = FakeCadence::new(0);
        let ok_dispatches = Arc::new(AtomicUsize::new(0));
        let worker_ok = AdmitWorker {
            inner: FakeWorker::new("fake")
                .with_enforces(Enforces::NONE)
                .script(FakeDispatch::result(
                    &[],
                    result(WorkerStatus::Completed, "done", "ok"),
                )),
            answer: Ok(()),
            dispatches: Arc::clone(&ok_dispatches),
        };
        let mut sup_ok = Supervisor::new(
            Ledger::new(&mut db_ok, &clock),
            &carved,
            worker_ok,
            cfg(&cwd, "q"),
            &cadence,
        )
        .unwrap();
        assert_eq!(sup_ok.tick().unwrap(), TickOutcome::Dispatched(id_ok));
        assert_eq!(
            ok_dispatches.load(Ordering::SeqCst),
            1,
            "override Ok dispatched"
        );
        assert_eq!(
            guard.remaining(),
            Some(100),
            "the FakeWorker dropped the grant and refunded the carve"
        );
        drop(sup_ok);

        // Err("x") override: refused with exactly "x", nothing dispatched, carve refunded.
        let path_err = db_file(&dir, "p4c2-c2-err");
        let mut db_err = open(&path_err);
        let id_err = submit(&mut db_err, &clock, &cwd, "q", "{}", 3);
        let err_dispatches = Arc::new(AtomicUsize::new(0));
        let worker_err = AdmitWorker {
            inner: FakeWorker::new("fake").with_enforces(Enforces::NONE),
            answer: Err("x".to_owned()),
            dispatches: Arc::clone(&err_dispatches),
        };
        let mut sup_err = Supervisor::new(
            Ledger::new(&mut db_err, &clock),
            &carved,
            worker_err,
            cfg(&cwd, "q"),
            &cadence,
        )
        .unwrap();
        let outcome = sup_err.tick().unwrap();
        assert!(matches!(outcome, TickOutcome::Refused(_)), "{outcome:?}");
        let row = task_row(&open(&path_err), id_err);
        assert_eq!(row.status, TaskStatus::Failed);
        assert_eq!(row.reason.as_deref(), Some("x"));
        assert_eq!(
            err_dispatches.load(Ordering::SeqCst),
            0,
            "nothing dispatched"
        );
        assert_eq!(
            guard.remaining(),
            Some(100),
            "the refused grant dropped and refunded the carve"
        );
        let ev = ledger::events(&open(&path_err), id_err).unwrap();
        assert_eq!(transitions(&ev), ["queued", "leased", "failed"]);
        assert!(dispatch_started(&ev).is_empty(), "no dispatch_started row");
    }
}
