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

/// The `parallel - 1` connections beyond the first one (each slot owns its own writer).
pub(crate) fn extra_conns(store: &SessionStore, parallel: u8) -> Result<Vec<Connection>, String> {
    (1..parallel)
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
    let mut slots = Vec::with_capacity(workers.len());
    for (k, (conn, worker)) in conns.iter_mut().zip(workers).enumerate() {
        let slot_cfg = SupervisorConfig {
            owner: format!("{}:s{k}", cfg.owner),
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
        let (mut ticked, mut busy) = (false, false);
        for slot in &mut slots {
            // After a terminal signal only an active slot keeps ticking: no new lease.
            if Instant::now() < slot.due || (token.is_cancelled() && !slot.active) {
                continue;
            }
            ticked = true;
            let tick = slot.sup.tick();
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
                    (slot.idle, busy) = (false, true);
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
    use chela_kernel::worker::{Collected, InstantClock, Job, Liveness, WorkerError, WorkerResult};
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
    }

    impl Shared {
        fn take_permit(&self) -> bool {
            self.permits
                .fetch_update(Ordering::SeqCst, Ordering::SeqCst, |n| n.checked_sub(1))
                .is_ok()
        }
    }

    /// A worker that stays `Alive` until a permit is released, holding its grant (and so any
    /// budget carve) for the whole dispatch. `lose` makes it exit at once without a result.
    struct Held {
        shared: Arc<Shared>,
        lose: bool,
        jobs: BTreeMap<u64, (Option<Granted>, bool)>,
        next: u64,
    }

    impl Held {
        fn new(shared: &Arc<Shared>, lose: bool) -> Self {
            Self {
                shared: Arc::clone(shared),
                lose,
                jobs: BTreeMap::new(),
                next: 0,
            }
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

        fn dispatch(&mut self, _: &Job, grant: Granted) -> Result<u64, WorkerError> {
            self.shared.started.fetch_add(1, Ordering::SeqCst);
            let running = self.shared.running.fetch_add(1, Ordering::SeqCst) + 1;
            self.shared.max_running.fetch_max(running, Ordering::SeqCst);
            self.next += 1;
            self.jobs.insert(self.next, (Some(grant), false));
            Ok(self.next)
        }

        fn heartbeat(&mut self, handle: &u64) -> Liveness {
            let entry = self.jobs.get_mut(handle).expect("handle");
            if entry.1 || self.lose || self.shared.take_permit() {
                entry.1 = true;
                Liveness::Exited
            } else {
                Liveness::Alive { progressed: true }
            }
        }

        fn cancel(&mut self, _: &u64) -> Result<(), WorkerError> {
            Ok(())
        }

        fn collect(&mut self, handle: &u64) -> Collected {
            let Some((grant, exited)) = self.jobs.get_mut(handle) else {
                return Collected::AlreadyTaken;
            };
            if !*exited {
                return Collected::NotReady;
            }
            if grant.take().is_none() {
                return Collected::AlreadyTaken;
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
    }

    impl LoopHooks for Settle {
        fn after_tick(&mut self, tick: &TickOutcome, _: &mut dyn Write) -> Option<SupervisorExit> {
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
                        max_attempts: 1,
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

    fn pool(
        env: &Env,
        workers: Vec<Held>,
        ceiling: &Ceiling,
        token: &CancellationToken,
        grace: Duration,
        expect: usize,
    ) -> (SupervisorExit, String) {
        let slots = u8::try_from(workers.len()).unwrap();
        let conns = (
            open(&env.path),
            (1..slots).map(|_| open(&env.path)).collect(),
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
        let redactor = SecretRedactor::new(&std::collections::HashMap::new());
        let (mut err, mut hooks) = (
            Vec::new(),
            Settle {
                path: env.path.clone(),
                expect,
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
        let clock = InstantClock::new();
        let exit = run_pool(
            &options, conns, ceiling, workers, cfg, &clock, token, grace, &redactor, &mut err,
            None, &mut hooks,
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

    /// T5: a task budget that fits two carves, N = 3: the third admission is refused with the
    /// exhausted-budget reason, and the open carves never exceed the cap while all run.
    #[test]
    fn t5_shared_budget_is_reserved_at_admission_and_never_overspent() {
        let dir = tempfile::tempdir().unwrap();
        let guard = |name: &str| {
            let guard = Arc::new(TaskGuard::new(
                BudgetLedger::new(dir.path().join(name), 1_000_000),
                None,
                Some(2),
            ));
            guard.reset();
            guard
        };
        // The N = 1 reference: two held grants exhaust the cap; the third admit's refusal.
        let reference = guard("reference");
        let ceiling_ref = ceiling(Some(&reference));
        let held: Vec<_> = (0..2)
            .map(|_| {
                ceiling_ref
                    .admit(&chela_kernel::capability::Request::default())
                    .unwrap()
            })
            .collect();
        let refusal = ceiling_ref
            .admit(&chela_kernel::capability::Request::default())
            .unwrap_err();
        let wanted = format!("capability_ceiling: {refusal}");
        drop(held);

        let env = env(3);
        let guard = guard("pooled");
        let ceiling = ceiling(Some(&guard));
        let shared = Arc::new(Shared::default());
        let watcher = {
            let (shared, guard) = (Arc::clone(&shared), Arc::clone(&guard));
            std::thread::spawn(move || {
                let (mut max_carved, mut max_live) = (0, 0);
                wait_until("two dispatches", || {
                    let b = guard.balance();
                    (max_carved, max_live) = (b.carved.max(max_carved), b.live.max(max_live));
                    shared.started.load(Ordering::SeqCst) >= 2
                });
                for _ in 0..100 {
                    let b = guard.balance();
                    (max_carved, max_live) = (b.carved.max(max_carved), b.live.max(max_live));
                    std::thread::sleep(Duration::from_millis(2));
                }
                let started = shared.started.load(Ordering::SeqCst);
                shared.permits.store(1000, Ordering::SeqCst);
                (started, max_carved, max_live)
            })
        };
        let workers = (0..3).map(|_| Held::new(&shared, false)).collect();
        let (exit, err) = pool(
            &env,
            workers,
            &ceiling,
            &CancellationToken::new(),
            Duration::from_secs(1),
            3,
        );
        assert_eq!(exit, SupervisorExit::Code(ExitCode::Clean), "{err}");
        let (started, max_carved, max_live) = watcher.join().unwrap();
        assert_eq!(
            (started, max_live),
            (2, 2),
            "the third admission must not dispatch: {err}"
        );
        assert!(
            max_carved <= 2,
            "open carves {max_carved} exceed the cap of 2"
        );
        let all = rows(&env.path);
        assert_eq!(
            all.iter().filter(|r| r.status == TaskStatus::Done).count(),
            2,
            "{err}"
        );
        let failed: Vec<_> = all
            .iter()
            .filter(|r| r.status == TaskStatus::Failed)
            .collect();
        assert_eq!(failed.len(), 1, "{err}");
        let reason = failed[0].reason.clone().unwrap_or_default();
        assert!(reason.contains(&wanted), "{reason:?} vs {wanted:?}");
        let b = guard.balance();
        assert_eq!(
            (b.carved, b.live),
            (0, 0),
            "every carve refunded or charged: {err}"
        );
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
