//! `chela orchestrate --max-parallel N` for N > 1: N kernel supervisors ticked round-robin
//! from one thread (chela#282, Refs #43).
//!
//! Invariants:
//! - a slot is a whole kernel [`Supervisor`] with its own connection, worker and owner token
//!   (`<owner>:s<k>`); the kernel is unchanged and still tracks one active dispatch per slot;
//! - slots tick one after another on this thread, so admission (and a shared task-budget
//!   carve) is serialized: N workers cannot overspend what one ceiling admits;
//! - a slot's failure (ledger backoff, worker error, a lost or failed task) is its own and
//!   never cancels or delays a sibling beyond one tick;
//! - after a terminal signal no slot leases; the active slots share one grace period.

use std::io::Write;
use std::time::{Duration, Instant};

use chela_context::ledger::{Ledger, SystemClock};
use chela_context::redactor::SecretRedactor;
use chela_context::SessionStore;
use chela_kernel::capability::Ceiling;
use chela_kernel::gate::Composed;
use chela_kernel::interrupt::CancellationToken;
use chela_kernel::supervisor::{
    NudgePolicy, Supervisor, SupervisorConfig, SupervisorError, TickOutcome,
};
use chela_kernel::worker::{CadenceClock, Worker};
use chela_transport::ExitCode;
use rusqlite::Connection;

use crate::supervisor_cli::{
    cancelled_signal, exit_for, next_backoff, say, sleep_cancellable, LoopHooks,
    SupervisorCliOptions, SupervisorExit, ACTIVE_SLICE, BACKOFF_START_MS,
};

/// The connections beyond the first one: one writer per further slot plus one for the pool's
/// own lease-expiry check (none at `parallel == 1`, which never uses the pool).
pub(crate) fn extra_conns(store: &SessionStore, parallel: u8) -> Result<Vec<Connection>, String> {
    if parallel <= 1 {
        return Ok(Vec::new());
    }
    (1..=parallel)
        .map(|_| {
            store
                .ledger_writer()
                .map_err(|e| format!("cannot open the task ledger: {e}"))
        })
        .collect()
}

/// One supervisor and its loop state.
struct Slot<'a, W: Worker> {
    sup: Supervisor<'a, W>,
    owner: String,
    /// A dispatch is in flight (or its outcome is not yet known to be terminal).
    active: bool,
    /// The last tick found nothing to lease.
    idle: bool,
    /// Not ticked before this instant (idle poll or ledger backoff).
    due: Instant,
    backoff: u64,
}

/// The pool loop: tick every due slot, log terminal outcomes, and settle through
/// `hooks.after_tick(Idle)` once every slot is idle. `workers.len()` is the slot count.
#[allow(clippy::too_many_arguments)]
pub(crate) fn run_pool<W: Worker>(
    options: &SupervisorCliOptions,
    conns: (Connection, Vec<Connection>),
    ceiling: &Ceiling,
    workers: Vec<W>,
    cfg: SupervisorConfig,
    cadence: &dyn CadenceClock,
    token: &CancellationToken,
    grace: Duration,
    redactor: &SecretRedactor,
    stderr: &mut dyn Write,
    label: Option<String>,
    hooks: &mut dyn LoopHooks,
) -> SupervisorExit {
    let mut conns: Vec<Connection> = std::iter::once(conns.0).chain(conns.1).collect();
    let watch = conns.pop().expect("the pool's own connection");
    let mut slots = Vec::with_capacity(workers.len());
    for (k, (conn, worker)) in conns.iter_mut().zip(workers).enumerate() {
        let owner = format!("{}:s{k}", cfg.owner);
        let slot_cfg = SupervisorConfig {
            owner: owner.clone(),
            ..cfg.clone()
        };
        let built = Supervisor::new(
            Ledger::new(conn, &SystemClock),
            ceiling,
            worker,
            slot_cfg,
            cadence,
        );
        let mut sup = match built {
            Ok(sup) => sup,
            Err(error) => return refuse(token, stderr, redactor, error),
        };
        if let Some(label) = &label {
            sup = sup.with_worker_label(label.clone());
        }
        if let Some(rules) = &options.gate {
            sup = sup.with_gate(Composed::new(vec![Box::new(rules.clone())]));
        }
        if let (Some(secs), Some(max)) = (options.nudge_after_secs, options.nudge_max) {
            match NudgePolicy::new(secs.saturating_mul(1000), max) {
                Ok(policy) => sup = sup.with_nudge(policy),
                Err(error) => return refuse(token, stderr, redactor, error),
            }
        }
        slots.push(Slot {
            sup,
            owner,
            active: false,
            idle: false,
            due: Instant::now(),
            backoff: BACKOFF_START_MS,
        });
    }
    let poll = Duration::from_millis(options.poll_ms);
    let mut grace_deadline = None;
    loop {
        let any_active = slots.iter().any(|s| s.active);
        if let Some(exit) = cancelled_signal(
            token,
            any_active,
            &mut grace_deadline,
            grace,
            stderr,
            redactor,
        ) {
            return exit;
        }
        let (mut ticked, mut busy, mut clean) = (false, false, true);
        // Active slots tick first, so every live lease heartbeats before an idle slot's
        // `reclaim_expired` (which sweeps the whole queue) can see it expired. An idle slot
        // ticks only when every active slot ticked cleanly this round, and never while a
        // budget refusal would come only from siblings' open carves (a transient wait), and
        // never while an active slot's lease is already expired in the ledger (its owner ticks
        // next round, finds the lease lost and cancels its worker before anyone re-leases).
        let was_active: Vec<bool> = slots.iter().map(|s| s.active).collect();
        let order = (0..slots.len())
            .filter(|&i| was_active[i])
            .chain((0..slots.len()).filter(|&i| !was_active[i]));
        for i in order {
            if !was_active[i]
                && (!clean
                    || carves_block(ceiling, &slots)
                    || (!SKIP_EXPIRY_CHECK.with(std::cell::Cell::get)
                        && live_lease_expired(&watch, &cfg, &slots, stderr, redactor)))
            {
                continue;
            }
            // The leases live siblings hold are never swept by this slot (chela#338): the
            // check above is a snapshot, a stall can expire a lease right after it.
            let owned: Vec<i64> = (0..slots.len())
                .filter(|&j| j != i)
                .filter_map(|j| slots[j].sup.active_task_id())
                .collect();
            let slot = &mut slots[i];
            slot.sup.set_reclaim_exclude(owned);
            // After a terminal signal only an active slot keeps ticking: no new lease.
            if Instant::now() < slot.due || (token.is_cancelled() && !slot.active) {
                clean &= !was_active[i];
                continue;
            }
            ticked = true;
            let tick = slot.sup.tick_with_stop(token.is_cancelled());
            if let Some((task_id, n, kind)) = slot.sup.take_last_nudge() {
                say(
                    stderr,
                    redactor,
                    &format!(
                        "[chela] supervisor: task {task_id} nudged (n={n}, outcome={})",
                        kind.token()
                    ),
                );
            }
            match tick {
                Ok(TickOutcome::Idle) => {
                    (slot.active, slot.idle, slot.backoff, slot.due) =
                        (false, true, BACKOFF_START_MS, Instant::now() + poll);
                }
                Ok(
                    TickOutcome::Dispatched(_)
                    | TickOutcome::Waiting
                    | TickOutcome::Renewed
                    | TickOutcome::Nudged { .. },
                ) => {
                    (slot.active, slot.idle, slot.backoff, busy) =
                        (true, false, BACKOFF_START_MS, true);
                }
                Ok(terminal) => {
                    let (id, word) = match terminal {
                        TickOutcome::Completed(id) => (id, "finished"),
                        TickOutcome::Requeued(id) => (id, "stopped; returned to queue"),
                        TickOutcome::Refused(id) => (id, "refused"),
                        TickOutcome::Blocked(id) => (id, "blocked"),
                        TickOutcome::Lost(id) => (id, "lost"),
                        _ => unreachable!("terminal match arm"),
                    };
                    (slot.active, slot.idle, slot.backoff, busy) =
                        (false, false, BACKOFF_START_MS, true);
                    say(
                        stderr,
                        redactor,
                        &format!("[chela] supervisor: task {id} {word}"),
                    );
                    if let Some(exit) = hooks.after_tick(&terminal, stderr) {
                        return exit_for(token, exit);
                    }
                }
                Err(SupervisorError::Ledger(error)) => {
                    // This slot backs off alone; siblings keep ticking.
                    say(
                        stderr,
                        redactor,
                        &format!("[chela] supervisor: ledger error: {error}"),
                    );
                    (slot.idle, busy, clean) = (false, true, clean && !was_active[i]);
                    slot.due = Instant::now() + Duration::from_millis(slot.backoff);
                    slot.backoff = next_backoff(slot.backoff);
                }
                Err(SupervisorError::Worker(error)) => {
                    say(
                        stderr,
                        redactor,
                        &format!("[chela] supervisor: worker error: {error}"),
                    );
                    (slot.active, slot.idle, slot.backoff, busy) =
                        (false, false, BACKOFF_START_MS, true);
                    clean &= !was_active[i];
                }
                Err(SupervisorError::Config(why)) => {
                    say(stderr, redactor, &format!("chela supervisor: {why}"));
                    return exit_for(token, SupervisorExit::Code(ExitCode::PolicyBlock));
                }
            }
        }
        if ticked && slots.iter().all(|s| s.idle) {
            if let Some(exit) = hooks.after_tick(&TickOutcome::Idle, stderr) {
                return exit_for(token, exit);
            }
        }
        if busy || slots.iter().any(|s| !s.idle) {
            std::thread::sleep(ACTIVE_SLICE);
        } else {
            let next = slots
                .iter()
                .map(|s| s.due.saturating_duration_since(Instant::now()))
                .min();
            sleep_cancellable(token, next.map_or(poll, |next| next.min(poll)));
        }
    }
}

// Test seam: pretend the expiry check above passed just before a stall expired a lease.
thread_local!(static SKIP_EXPIRY_CHECK: std::cell::Cell<bool> = const { std::cell::Cell::new(false) });

/// Whether any active slot's own lease has expired in the ledger: an idle slot's
/// `reclaim_expired` sweeps the whole queue and would requeue it while that worker still runs.
/// A failed read counts as expired (the idle slots simply wait one round).
fn live_lease_expired<W: Worker>(
    watch: &Connection,
    cfg: &SupervisorConfig,
    slots: &[Slot<'_, W>],
    stderr: &mut dyn Write,
    redactor: &SecretRedactor,
) -> bool {
    if !slots.iter().any(|s| s.active) {
        return false;
    }
    let expired = || -> Result<Vec<String>, String> {
        let now =
            chela_context::ledger::LedgerClock::now_ms(&SystemClock).map_err(|e| e.to_string())?;
        let mut stmt = watch
            .prepare(
                "SELECT lease_owner FROM ledger_tasks WHERE cwd=?1 AND queue=?2 \
                 AND lease_owner IS NOT NULL AND lease_expires_ms <= ?3",
            )
            .map_err(|e| e.to_string())?;
        let owners = stmt
            .query_map(rusqlite::params![cfg.cwd, cfg.queue, now], |row| row.get(0))
            .map_err(|e| e.to_string())?;
        owners.collect::<Result<_, _>>().map_err(|e| e.to_string())
    };
    match expired() {
        Ok(owners) => slots.iter().any(|s| s.active && owners.contains(&s.owner)),
        Err(error) => {
            say(
                stderr,
                redactor,
                &format!("[chela] supervisor: lease check failed: {error}"),
            );
            true
        }
    }
}

/// Whether admitting another task now would be refused only because active siblings hold the
/// task budget's carves (nothing remains to carve). With no active slot an empty budget is
/// genuine exhaustion and is left to fail the task as it does at N = 1.
fn carves_block<W: Worker>(ceiling: &Ceiling, slots: &[Slot<'_, W>]) -> bool {
    let empty = ceiling
        .budget_guard()
        .is_some_and(|guard| guard.remaining().is_some_and(|left| left <= 0));
    empty && slots.iter().any(|s| s.active)
}

/// A slot that cannot be built ends the run before any lease, like the single-slot loop.
fn refuse(
    token: &CancellationToken,
    stderr: &mut dyn Write,
    redactor: &SecretRedactor,
    error: SupervisorError,
) -> SupervisorExit {
    let (code, text) = match error {
        SupervisorError::Config(why) => (ExitCode::PolicyBlock, why),
        other => (ExitCode::Internal, other.to_string()),
    };
    say(stderr, redactor, &format!("chela supervisor: {text}"));
    exit_for(token, SupervisorExit::Code(code))
}

#[cfg(test)]
mod tests {
    use super::*;
    use chela_context::ledger::{self, EventKind, ListFilter, NewTask, TaskRow, TaskStatus};
    use chela_context::paid_budget::{BudgetLedger, TaskGuard};
    use chela_context::worker_result::{CostSummary, WORKER_RESULT_SCHEMA};
    use chela_context::WorkerStatus;
    use chela_kernel::capability::{Capabilities, Enforces, Granted, PolicyLevel};
    use chela_kernel::worker::{
        CadenceClock, Collected, InstantClock, Job, Liveness, WorkerError, WorkerResult,
    };
    use std::collections::{BTreeMap, BTreeSet};
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Arc;

    /// State shared by every slot's worker: counters and the release permits.
    #[derive(Default)]
    struct Shared {
        started: AtomicUsize,
        running: AtomicUsize,
        max_running: AtomicUsize,
        permits: AtomicUsize,
        /// Heartbeats asked of any slot's worker: how far the pool's rounds have run.
        beats: AtomicUsize,
        /// Workers currently holding each task, and the most any task ever had at once.
        live: std::sync::Mutex<BTreeMap<i64, usize>>,
        max_per_task: AtomicUsize,
    }

    impl Shared {
        fn hold(&self, task: i64) {
            let mut live = self.live.lock().unwrap();
            let n = live.entry(task).or_default();
            *n += 1;
            self.max_per_task.fetch_max(*n, Ordering::SeqCst);
        }

        fn drop_hold(&self, task: i64) {
            *self.live.lock().unwrap().entry(task).or_default() -= 1;
        }
    }

    /// Take one permit (a compare-exchange loop: `fetch_update` is deprecated on new toolchains).
    fn take(permits: &AtomicUsize) -> bool {
        let mut n = permits.load(Ordering::SeqCst);
        while n > 0 {
            match permits.compare_exchange(n, n - 1, Ordering::SeqCst, Ordering::SeqCst) {
                Ok(_) => return true,
                Err(now) => n = now,
            }
        }
        false
    }

    /// Always due: every read of the clock advances past the heartbeat cadence, so every
    /// active tick renews its lease.
    struct StepCadence(std::sync::atomic::AtomicU64);

    impl CadenceClock for StepCadence {
        fn now_ms(&self) -> u64 {
            self.0.fetch_add(5_000, Ordering::SeqCst)
        }
    }

    /// A worker that stays `Alive` until a permit is released, holding its grant (and so any
    /// budget carve) for the whole dispatch. `lose` makes it exit at once without a result.
    struct Held {
        shared: Arc<Shared>,
        lose: bool,
        /// Release permits for this slot only (else the shared ones).
        own: Option<Arc<AtomicUsize>>,
        jobs: BTreeMap<u64, (Option<Granted>, bool, i64, bool)>,
        next: u64,
    }

    impl Held {
        fn new(shared: &Arc<Shared>, lose: bool) -> Self {
            Self {
                shared: Arc::clone(shared),
                lose,
                own: None,
                jobs: BTreeMap::new(),
                next: 0,
            }
        }

        fn with_own(mut self, own: &Arc<AtomicUsize>) -> Self {
            self.own = Some(Arc::clone(own));
            self
        }
    }

    impl Worker for Held {
        type Handle = u64;

        fn kind(&self) -> &'static str {
            "held"
        }

        fn enforces(&self) -> Enforces {
            Enforces::ALL
        }

        fn dispatch(&mut self, job: &Job, grant: Granted) -> Result<u64, WorkerError> {
            self.shared.hold(job.task_id);
            self.shared.started.fetch_add(1, Ordering::SeqCst);
            let running = self.shared.running.fetch_add(1, Ordering::SeqCst) + 1;
            self.shared.max_running.fetch_max(running, Ordering::SeqCst);
            self.next += 1;
            self.jobs
                .insert(self.next, (Some(grant), false, job.task_id, true));
            Ok(self.next)
        }

        fn heartbeat(&mut self, handle: &u64) -> Liveness {
            self.shared.beats.fetch_add(1, Ordering::SeqCst);
            let entry = self.jobs.get_mut(handle).expect("handle");
            if entry.1 || self.lose || take(self.own.as_deref().unwrap_or(&self.shared.permits)) {
                entry.1 = true;
                Liveness::Exited
            } else {
                Liveness::Alive { progressed: true }
            }
        }

        fn cancel(&mut self, handle: &u64) -> Result<(), WorkerError> {
            if let Some(entry) = self.jobs.get_mut(handle) {
                if std::mem::take(&mut entry.3) {
                    self.shared.drop_hold(entry.2);
                }
            }
            Ok(())
        }

        fn collect(&mut self, handle: &u64) -> Collected {
            let Some((grant, exited, task, counted)) = self.jobs.get_mut(handle) else {
                return Collected::AlreadyTaken;
            };
            if !*exited {
                return Collected::NotReady;
            }
            if grant.take().is_none() {
                return Collected::AlreadyTaken;
            }
            if std::mem::take(counted) {
                self.shared.drop_hold(*task);
            }
            self.shared.running.fetch_sub(1, Ordering::SeqCst);
            if self.lose {
                return Collected::Lost {
                    reason: "crashed".into(),
                };
            }
            Collected::Result(WorkerResult {
                schema: WORKER_RESULT_SCHEMA,
                task_id: "task".into(),
                session_id: None,
                status: WorkerStatus::Completed,
                exit_reason: "done".into(),
                exit_code: 0,
                summary: "ok".into(),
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
            })
        }
    }

    /// Settles (exit 0) once `expect` tasks are terminal, on the first all-idle callback.
    struct Settle {
        path: std::path::PathBuf,
        expect: usize,
        /// When task `.0` completes, expire the lease of task `.1` (a driver stall).
        expire: Option<(i64, i64)>,
    }

    impl LoopHooks for Settle {
        fn after_tick(&mut self, tick: &TickOutcome, _: &mut dyn Write) -> Option<SupervisorExit> {
            if let (TickOutcome::Completed(done), Some((trigger, target))) = (tick, self.expire) {
                if *done == trigger {
                    open(&self.path)
                        .execute(
                            "UPDATE ledger_tasks SET lease_expires_ms=1 WHERE id=?1",
                            [target],
                        )
                        .unwrap();
                }
            }
            // Terminal, blocked, or queued with every attempt spent (the batch observer's stuck).
            let terminal = rows(&self.path)
                .iter()
                .filter(|r| match r.status {
                    TaskStatus::Done
                    | TaskStatus::Failed
                    | TaskStatus::Cancelled
                    | TaskStatus::Blocked => true,
                    TaskStatus::Queued => r.attempt >= r.max_attempts,
                    _ => false,
                })
                .count();
            (matches!(tick, TickOutcome::Idle) && terminal >= self.expect)
                .then_some(SupervisorExit::Code(ExitCode::Clean))
        }
    }

    fn rows(path: &std::path::Path) -> Vec<TaskRow> {
        let db = Connection::open(path).unwrap();
        ledger::list(&db, &ListFilter::default()).unwrap()
    }

    fn open(path: &std::path::Path) -> Connection {
        let conn = Connection::open(path).unwrap();
        chela_context::store::ensure_schema(&conn).unwrap();
        conn
    }

    struct Env {
        _dir: tempfile::TempDir,
        path: std::path::PathBuf,
        cwd: String,
    }

    /// A fresh ledger with `tasks` queued single-attempt tasks in queue `pool`.
    fn env(tasks: usize) -> Env {
        env_with(tasks, 1)
    }

    fn env_with(tasks: usize, max_attempts: u32) -> Env {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("pool.db");
        let work = dir.path().join("work");
        std::fs::create_dir_all(&work).unwrap();
        let cwd = ledger::canonical_cwd(&work).unwrap().as_str().to_owned();
        let mut conn = open(&path);
        for n in 0..tasks {
            Ledger::new(&mut conn, &SystemClock)
                .submit(
                    &NewTask {
                        cwd: cwd.clone(),
                        queue: "pool".into(),
                        batch_id: None,
                        dedupe_key: Some(format!("t{n}")),
                        spec_json: "{}".into(),
                        max_attempts,
                    },
                    "test",
                )
                .unwrap();
        }
        Env {
            _dir: dir,
            path,
            cwd,
        }
    }

    fn ceiling(guard: Option<&Arc<TaskGuard>>) -> Ceiling {
        let caps = Capabilities {
            tools: BTreeSet::from(["bash".to_owned()]),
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
        };
        let ceiling = Ceiling::new(caps, |s| s.to_owned());
        match guard {
            Some(guard) => ceiling.with_budget(Arc::clone(guard), 0.5).0,
            None => ceiling,
        }
    }

    struct Tune<'a> {
        cadence: &'a dyn CadenceClock,
        poll_ms: u64,
        expire: Option<(i64, i64)>,
    }

    fn pool(
        env: &Env,
        workers: Vec<Held>,
        ceiling: &Ceiling,
        token: &CancellationToken,
        grace: Duration,
        expect: usize,
    ) -> (SupervisorExit, String) {
        let clock = InstantClock::new();
        let tune = Tune {
            cadence: &clock,
            poll_ms: 500,
            expire: None,
        };
        pool_with(env, workers, ceiling, token, grace, expect, tune)
    }

    fn pool_with(
        env: &Env,
        workers: Vec<Held>,
        ceiling: &Ceiling,
        token: &CancellationToken,
        grace: Duration,
        expect: usize,
        tune: Tune<'_>,
    ) -> (SupervisorExit, String) {
        let slots = u8::try_from(workers.len()).unwrap();
        let conns = (
            open(&env.path),
            (1..=slots).map(|_| open(&env.path)).collect(),
        );
        let cfg = SupervisorConfig {
            cwd: env.cwd.clone(),
            queue: "pool".into(),
            owner: "pool-test".into(),
            lease_ttl_ms: 30_000,
            heartbeat_every_ms: 5_000,
        };
        let options = SupervisorCliOptions::for_batch(
            "pool",
            crate::supervisor_cli::WorkerChoice::InProcess,
            None,
        )
        .with_parallel(slots);
        let mut options = options;
        options.poll_ms = tune.poll_ms;
        let redactor = SecretRedactor::new(&std::collections::HashMap::new());
        let (mut err, mut hooks) = (
            Vec::new(),
            Settle {
                path: env.path.clone(),
                expect,
                expire: tune.expire,
            },
        );
        // A hung pool must not hang the suite: cancel after 30 s.
        let (watchdog, stop) = (
            token.clone(),
            Arc::new(std::sync::atomic::AtomicBool::new(false)),
        );
        let stopped = Arc::clone(&stop);
        let guard = std::thread::spawn(move || {
            let until = Instant::now() + Duration::from_secs(30);
            while !stopped.load(Ordering::SeqCst) && Instant::now() < until {
                std::thread::sleep(Duration::from_millis(20));
            }
            if !stopped.load(Ordering::SeqCst) {
                watchdog.cancel();
            }
        });
        let exit = run_pool(
            &options,
            conns,
            ceiling,
            workers,
            cfg,
            tune.cadence,
            token,
            grace,
            &redactor,
            &mut err,
            None,
            &mut hooks,
        );
        stop.store(true, Ordering::SeqCst);
        guard.join().unwrap();
        (exit, String::from_utf8(err).unwrap())
    }

    fn wait_until(what: &str, mut ready: impl FnMut() -> bool) {
        let until = Instant::now() + Duration::from_secs(10);
        while !ready() {
            assert!(Instant::now() < until, "timed out waiting for {what}");
            std::thread::sleep(Duration::from_millis(2));
        }
    }

    fn statuses(env: &Env) -> Vec<TaskStatus> {
        rows(&env.path).iter().map(|r| r.status).collect()
    }

    /// T2: N = 3 with five tasks that stay alive until released: exactly three are leased and
    /// dispatched while nothing is released, concurrency never exceeds 3, and every task
    /// reaches exactly one terminal state with one `dispatch_started`.
    #[test]
    fn t2_n3_runs_exactly_three_at_once_and_all_five_finish_once() {
        let env = env(5);
        let shared = Arc::new(Shared::default());
        let observer = {
            let shared = Arc::clone(&shared);
            std::thread::spawn(move || {
                wait_until("three dispatches", || {
                    shared.started.load(Ordering::SeqCst) >= 3
                });
                std::thread::sleep(Duration::from_millis(400));
                let held = (
                    shared.started.load(Ordering::SeqCst),
                    shared.max_running.load(Ordering::SeqCst),
                );
                shared.permits.store(1000, Ordering::SeqCst);
                held
            })
        };
        let workers = (0..3).map(|_| Held::new(&shared, false)).collect();
        let (exit, err) = pool(
            &env,
            workers,
            &ceiling(None),
            &CancellationToken::new(),
            Duration::from_secs(1),
            5,
        );
        assert_eq!(exit, SupervisorExit::Code(ExitCode::Clean), "{err}");
        assert_eq!(
            observer.join().unwrap(),
            (3, 3),
            "three in flight, never a fourth: {err}"
        );
        assert_eq!(shared.max_running.load(Ordering::SeqCst), 3);
        assert_eq!(statuses(&env), vec![TaskStatus::Done; 5], "{err}");
        let db = open(&env.path);
        for row in rows(&env.path) {
            let started = ledger::events_of_kind(&db, row.id, EventKind::DispatchStarted).unwrap();
            assert_eq!(started.len(), 1, "task {} one dispatch", row.id);
            let events = ledger::events(&db, row.id).unwrap();
            let terminal = events
                .iter()
                .filter(|e| {
                    e.kind.is_none()
                        && matches!(
                            e.to_status,
                            TaskStatus::Done | TaskStatus::Failed | TaskStatus::Cancelled
                        )
                })
                .count();
            assert_eq!(terminal, 1, "task {} one terminal transition", row.id);
        }
        assert_eq!(err.matches("finished").count(), 5, "{err}");
    }

    /// T3: one slot's worker is lost; its task is left stuck (blocked, attempts spent) alone and the siblings still complete.
    #[test]
    fn t3_a_lost_worker_fails_only_its_own_task() {
        let env = env(3);
        let shared = Arc::new(Shared::default());
        shared.permits.store(1000, Ordering::SeqCst);
        let workers = vec![
            Held::new(&shared, false),
            Held::new(&shared, true),
            Held::new(&shared, false),
        ];
        let (exit, err) = pool(
            &env,
            workers,
            &ceiling(None),
            &CancellationToken::new(),
            Duration::from_secs(1),
            3,
        );
        assert_eq!(exit, SupervisorExit::Code(ExitCode::Clean), "{err}");
        let got = statuses(&env);
        assert_eq!(
            got.iter().filter(|s| **s == TaskStatus::Done).count(),
            2,
            "{err}"
        );
        assert_eq!(
            got.iter().filter(|s| **s == TaskStatus::Blocked).count(),
            1,
            "the lost task is left stuck, not retried: {err}"
        );
        assert_eq!(err.matches("lost").count(), 1, "{err}");
        assert_eq!(err.matches("finished").count(), 2, "{err}");
    }

    fn capped(dir: &tempfile::TempDir, name: &str, cap: i64) -> Arc<TaskGuard> {
        let guard = Arc::new(TaskGuard::new(
            BudgetLedger::new(dir.path().join(name), 1_000_000),
            None,
            Some(cap),
        ));
        guard.reset();
        guard
    }

    /// Samples the guard until `stop`, returning the highest open carve total and live count.
    fn sample(guard: Arc<TaskGuard>, stop: Arc<std::sync::atomic::AtomicBool>) -> (i64, usize) {
        let (mut max_carved, mut max_live) = (0, 0);
        while !stop.load(Ordering::SeqCst) {
            let b = guard.balance();
            (max_carved, max_live) = (b.carved.max(max_carved), b.live.max(max_live));
            std::thread::sleep(Duration::from_millis(1));
        }
        (max_carved, max_live)
    }

    /// Run `tasks` tasks on `slots` held workers under a budget of `cap` carves; after the
    /// first `held` dispatches and a pause, release everything. Returns the dispatch count
    /// seen during the pause, the statuses seen then, and the peak open carves and live count.
    fn budget_run(
        cap: i64,
        tasks: usize,
        slots: usize,
        held: usize,
    ) -> (
        usize,
        Vec<TaskStatus>,
        (i64, usize),
        Vec<TaskStatus>,
        String,
    ) {
        let dir = tempfile::tempdir().unwrap();
        let env = env(tasks);
        let guard = capped(&dir, "budget", cap);
        let ceiling = ceiling(Some(&guard));
        let shared = Arc::new(Shared::default());
        let stop = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let sampler = {
            let (guard, stop) = (Arc::clone(&guard), Arc::clone(&stop));
            std::thread::spawn(move || sample(guard, stop))
        };
        let releaser = {
            let (shared, path) = (Arc::clone(&shared), env.path.clone());
            std::thread::spawn(move || {
                wait_until("held dispatches", || {
                    shared.started.load(Ordering::SeqCst) >= held
                });
                std::thread::sleep(Duration::from_millis(400));
                let seen = (
                    shared.started.load(Ordering::SeqCst),
                    rows(&path).iter().map(|r| r.status).collect::<Vec<_>>(),
                );
                shared.permits.store(1000, Ordering::SeqCst);
                seen
            })
        };
        let workers = (0..slots).map(|_| Held::new(&shared, false)).collect();
        let (exit, err) = pool(
            &env,
            workers,
            &ceiling,
            &CancellationToken::new(),
            Duration::from_secs(1),
            tasks,
        );
        stop.store(true, Ordering::SeqCst);
        let peak = sampler.join().unwrap();
        assert_eq!(exit, SupervisorExit::Code(ExitCode::Clean), "{err}");
        let (started, mid) = releaser.join().unwrap();
        let b = guard.balance();
        assert_eq!((b.carved, b.live), (0, 0), "{err}");
        (started, mid, peak, statuses(&env), err)
    }

    /// T5: a task budget that fits two carves, N = 3: the third task waits for a carve to be
    /// released (a transient refusal, never a Failed task); open carves never exceed the cap.
    #[test]
    fn t5_shared_budget_is_reserved_at_admission_and_never_overspent() {
        let (started, mid, (max_carved, max_live), end, err) = budget_run(2, 3, 3, 2);
        assert_eq!(started, 2, "the third task must wait, not dispatch: {err}");
        assert_eq!(
            mid.iter().filter(|s| **s == TaskStatus::Queued).count(),
            1,
            "{mid:?}"
        );
        assert!(max_carved <= 2 && max_live <= 2, "{max_carved} {max_live}");
        assert_eq!(end, vec![TaskStatus::Done; 3], "{err}");
    }

    /// T5b: N = 2 with a budget that fits one task at a time completes both tasks, as
    /// `--max-parallel 1` would, instead of failing the second one.
    #[test]
    fn t5b_budget_fitting_one_task_at_a_time_completes_both() {
        let (started, mid, (max_carved, max_live), end, err) = budget_run(1, 2, 2, 1);
        assert_eq!(started, 1, "{err}");
        assert!(!mid.contains(&TaskStatus::Failed), "{mid:?}: {err}");
        assert!(max_carved <= 1 && max_live <= 1, "{max_carved} {max_live}");
        assert_eq!(end, vec![TaskStatus::Done; 2], "{err}");
    }

    /// T5c: a budget that is genuinely exhausted (no sibling holds a carve) still fails the
    /// task with the exhausted-budget reason, exactly as at N = 1.
    #[test]
    fn t5c_genuine_exhaustion_still_fails_the_task() {
        let dir = tempfile::tempdir().unwrap();
        let reference = capped(&dir, "reference", 0);
        let refusal = ceiling(Some(&reference))
            .admit(&chela_kernel::capability::Request::default())
            .unwrap_err();
        let wanted = format!("capability_ceiling: {refusal}");
        let env = env(1);
        let ceiling = ceiling(Some(&capped(&dir, "pooled", 0)));
        let shared = Arc::new(Shared::default());
        let workers = (0..2).map(|_| Held::new(&shared, false)).collect();
        let (exit, err) = pool(
            &env,
            workers,
            &ceiling,
            &CancellationToken::new(),
            Duration::from_secs(1),
            1,
        );
        assert_eq!(exit, SupervisorExit::Code(ExitCode::Clean), "{err}");
        let all = rows(&env.path);
        assert_eq!(all[0].status, TaskStatus::Failed, "{err}");
        assert!(all[0].reason.clone().unwrap_or_default().contains(&wanted));
        assert_eq!(shared.started.load(Ordering::SeqCst), 0);
    }

    /// Drives T11 and T13 by what has happened, never by sleeps: task 1 ends, so slot 0 is
    /// idle below the still-active slot 1; then task 3 ends, which makes the pool thread
    /// expire task 2's lease. The rest are released only after the fourth dispatch, the run
    /// that follows that expiry.
    fn stall_driver(
        shared: &Arc<Shared>,
        permits: &[Arc<AtomicUsize>],
    ) -> std::thread::JoinHandle<()> {
        let (shared, permits) = (Arc::clone(shared), permits.to_vec());
        std::thread::spawn(move || {
            wait_until("three dispatches", || {
                shared.started.load(Ordering::SeqCst) >= 3
            });
            permits[0].store(1, Ordering::SeqCst);
            wait_until("task 1 collected", || {
                shared.running.load(Ordering::SeqCst) == 2
            });
            // Two slots beat once a round, so six more beats hold a whole round that began
            // after task 1 ended: slot 0 has ticked as an idle slot.
            let seen = shared.beats.load(Ordering::SeqCst);
            wait_until("a round with slot 0 idle", || {
                shared.beats.load(Ordering::SeqCst) >= seen + 6
            });
            permits[2].store(1, Ordering::SeqCst);
            wait_until("the dispatch after the expiry", || {
                shared.started.load(Ordering::SeqCst) >= 4
            });
            permits.iter().for_each(|p| p.store(1000, Ordering::SeqCst));
        })
    }

    /// T11: a driver stall expires an active slot's lease while a lower-index slot is idle.
    /// The expired owner must tick first (heartbeat refused, worker cancelled) before the idle
    /// slot's sweep re-leases the task, so no task ever has two live workers; it then runs
    /// again, one worker at a time.
    #[test]
    fn t11_an_idle_slot_never_reclaims_a_live_siblings_lease() {
        let env = env_with(3, 3);
        let shared = Arc::new(Shared::default());
        let permits: Vec<_> = (0..3).map(|_| Arc::new(AtomicUsize::new(0))).collect();
        let workers = permits
            .iter()
            .map(|p| Held::new(&shared, false).with_own(p))
            .collect();
        let driver = stall_driver(&shared, &permits);
        let clock = StepCadence(std::sync::atomic::AtomicU64::new(0));
        let tune = Tune {
            cadence: &clock,
            // Every round: the idle slot is due in the round the lease expires.
            poll_ms: 0,
            expire: Some((3, 2)),
        };
        let (exit, err) = pool_with(
            &env,
            workers,
            &ceiling(None),
            &CancellationToken::new(),
            Duration::from_secs(1),
            3,
            tune,
        );
        driver.join().unwrap();
        assert_eq!(exit, SupervisorExit::Code(ExitCode::Clean), "{err}");
        assert_eq!(
            shared.max_per_task.load(Ordering::SeqCst),
            1,
            "a task ran on two workers at once: {err}"
        );
        assert_eq!(shared.started.load(Ordering::SeqCst), 4, "{err}");
        assert_eq!(statuses(&env), vec![TaskStatus::Done; 3], "{err}");
        let db = open(&env.path);
        let starts = ledger::events_of_kind(&db, 2, EventKind::DispatchStarted).unwrap();
        assert_eq!(starts.len(), 2, "expired once, then run again: {err}");
    }

    /// T13 (chela#338): the pool's expiry check passed, then a stall expired slot 1's lease
    /// before idle slot 0 swept. The sweep must leave that lease to its owner: the task never
    /// has two workers, and slot 1 (refused on heartbeat) cancels before it runs again.
    #[test]
    fn t13_a_sweep_after_the_check_never_reclaims_a_stalled_siblings_lease() {
        SKIP_EXPIRY_CHECK.with(|f| f.set(true));
        let env = env_with(3, 3);
        let shared = Arc::new(Shared::default());
        let permits: Vec<_> = (0..3).map(|_| Arc::new(AtomicUsize::new(0))).collect();
        let workers = permits
            .iter()
            .map(|p| Held::new(&shared, false).with_own(p))
            .collect();
        let driver = stall_driver(&shared, &permits);
        let clock = StepCadence(std::sync::atomic::AtomicU64::new(0));
        let tune = Tune {
            cadence: &clock,
            // Every round: the idle slot is due in the round the lease expires.
            poll_ms: 0,
            expire: Some((3, 2)),
        };
        let (exit, err) = pool_with(
            &env,
            workers,
            &ceiling(None),
            &CancellationToken::new(),
            Duration::from_secs(1),
            3,
            tune,
        );
        SKIP_EXPIRY_CHECK.with(|f| f.set(false));
        driver.join().unwrap();
        assert_eq!(exit, SupervisorExit::Code(ExitCode::Clean), "{err}");
        assert_eq!(
            shared.max_per_task.load(Ordering::SeqCst),
            1,
            "a task ran on two workers at once: {err}"
        );
        assert_eq!(statuses(&env), vec![TaskStatus::Done; 3], "{err}");
    }

    /// T12: grace expiry with two slots still active returns the signal exit (130) and drops
    /// every worker; neither task is completed.
    #[test]
    fn t12_grace_expiry_with_two_active_slots_signals_and_drops_workers() {
        let env = env(2);
        let shared = Arc::new(Shared::default());
        let token = CancellationToken::new();
        let signaller = {
            let (shared, token) = (Arc::clone(&shared), token.clone());
            std::thread::spawn(move || {
                wait_until("two dispatches", || {
                    shared.started.load(Ordering::SeqCst) >= 2
                });
                token.cancel();
            })
        };
        let workers = (0..2).map(|_| Held::new(&shared, false)).collect();
        let (exit, err) = pool(
            &env,
            workers,
            &ceiling(None),
            &token,
            Duration::from_millis(200),
            2,
        );
        signaller.join().unwrap();
        assert_eq!(exit, SupervisorExit::Signal, "{err}");
        assert!(err.contains("grace period expired"), "{err}");
        assert_eq!(shared.started.load(Ordering::SeqCst), 2);
        assert!(!statuses(&env).contains(&TaskStatus::Done), "{err}");
    }

    /// T9: a terminal signal with three dispatches active takes no new lease, and all three
    /// get the grace to finish.
    #[test]
    fn t9_signal_with_three_active_takes_no_new_lease_and_gives_grace() {
        let env = env(5);
        let shared = Arc::new(Shared::default());
        let token = CancellationToken::new();
        let signaller = {
            let (shared, token) = (Arc::clone(&shared), token.clone());
            std::thread::spawn(move || {
                wait_until("three dispatches", || {
                    shared.started.load(Ordering::SeqCst) >= 3
                });
                token.cancel();
                // One dispatch finishes while two are still active: its slot must not lease.
                shared.permits.store(1, Ordering::SeqCst);
                std::thread::sleep(Duration::from_millis(300));
                shared.permits.store(1000, Ordering::SeqCst);
            })
        };
        let workers = (0..3).map(|_| Held::new(&shared, false)).collect();
        let (exit, err) = pool(
            &env,
            workers,
            &ceiling(None),
            &token,
            Duration::from_secs(10),
            5,
        );
        signaller.join().unwrap();
        assert_eq!(exit, SupervisorExit::Signal, "{err}");
        assert_eq!(
            shared.started.load(Ordering::SeqCst),
            3,
            "no lease after the signal: {err}"
        );
        let got = statuses(&env);
        assert_eq!(
            got.iter().filter(|s| **s == TaskStatus::Done).count(),
            3,
            "{err}"
        );
        assert_eq!(
            got.iter().filter(|s| **s == TaskStatus::Queued).count(),
            2,
            "{err}"
        );
        assert!(!err.contains("grace period expired"), "{err}");
    }

    /// T10: one slot keeps hitting a ledger error and backs off alone; the siblings complete
    /// every task.
    #[test]
    fn t10_a_slot_ledger_error_backs_off_alone() {
        let env = env(3);
        open(&env.path)
            .execute_batch(
                "CREATE TRIGGER slot0_busy BEFORE UPDATE ON ledger_tasks WHEN NEW.lease_owner LIKE '%:s0' \
                 BEGIN SELECT RAISE(ABORT, 'slot 0 busy'); END;",
            )
            .unwrap();
        let shared = Arc::new(Shared::default());
        shared.permits.store(1000, Ordering::SeqCst);
        let workers = (0..3).map(|_| Held::new(&shared, false)).collect();
        let (exit, err) = pool(
            &env,
            workers,
            &ceiling(None),
            &CancellationToken::new(),
            Duration::from_secs(1),
            3,
        );
        assert_eq!(exit, SupervisorExit::Code(ExitCode::Clean), "{err}");
        assert_eq!(statuses(&env), vec![TaskStatus::Done; 3], "{err}");
        assert!(
            err.contains("ledger error"),
            "slot 0 must have failed: {err}"
        );
        let owners: BTreeSet<_> = rows(&env.path)
            .iter()
            .filter_map(|r| r.lease_owner.clone())
            .collect();
        assert!(owners.iter().all(|o| !o.ends_with(":s0")), "{owners:?}");
    }
}
