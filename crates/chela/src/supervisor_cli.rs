//! `chela supervisor run` — the production loop driving [`Supervisor::tick`] with
//! [`InProcessWorker`] (chela#43 P4-w).
//!
//! Invariant P4w:
//! - only `Supervisor::tick` dispatches, under the same `Ceiling` the subagent path computes;
//! - after a terminal signal no new lease is taken;
//! - every exit path drops the worker, so no child outlives the command beyond the grace
//!   period;
//! - the existing interactive/one-shot subagent context is unchanged.

use std::io::Write;
use std::sync::Arc;
use std::time::{Duration, Instant};

use chela_context::ledger::{Ledger, SystemClock};
use chela_kernel::capability::Ceiling;
use chela_kernel::interrupt::CancellationToken;
use chela_kernel::supervisor::{Supervisor, SupervisorConfig, SupervisorError, TickOutcome};
use chela_kernel::worker::{CadenceClock, InstantClock, Worker};
use chela_tools::worker_inproc::InProcessWorker;
use chela_transport::ExitCode;

/// `--queue` default.
const DEFAULT_QUEUE: &str = "default";
/// `--poll-ms` default.
const DEFAULT_POLL_MS: u64 = 500;
/// The active tick cadence while a dispatch is running.
const ACTIVE_SLICE: Duration = Duration::from_millis(50);
/// The idle poll is sliced so a terminal signal is noticed within 50 ms.
const IDLE_SLICE: Duration = Duration::from_millis(50);
/// The grace period a cancelled loop gives an active dispatch to stop and commit.
const ACTIVE_GRACE: Duration = Duration::from_secs(30);
/// The supervisor's lease TTL and heartbeat cadence (L12: ttl >= 3 x heartbeat).
const LEASE_TTL_MS: i64 = 30_000;
const HEARTBEAT_EVERY_MS: i64 = 5_000;
/// Exponential backoff on a transient ledger error: 100 ms doubling to 5 s.
const BACKOFF_START_MS: u64 = 100;
const BACKOFF_MAX_MS: u64 = 5_000;

/// The exit of one `supervisor run` loop: a normal [`ExitCode`], or [`Self::Signal`] for a
/// terminal signal (process exit 130).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum SupervisorExit {
    Code(ExitCode),
    Signal,
}

impl SupervisorExit {
    /// The process exit code (130 after a terminal signal).
    pub(crate) fn process_exit(self) -> std::process::ExitCode {
        match self {
            Self::Signal => std::process::ExitCode::from(130u8),
            Self::Code(code) => crate::exit(code),
        }
    }
}

/// The parsed `chela supervisor run` flags.
#[derive(Debug, PartialEq, Clone)]
pub(crate) struct SupervisorCliOptions {
    cwd: Option<String>,
    queue: String,
    once: bool,
    max_tasks: Option<u32>,
    idle_exit_secs: Option<u64>,
    poll_ms: u64,
}

impl SupervisorCliOptions {
    /// Parse argv after the literal `supervisor` (`run [flags]`).
    pub(crate) fn parse(args: &[String]) -> Result<Self, String> {
        match args.first().map(String::as_str) {
            Some("run") => {}
            Some(_) => return Err("unknown supervisor command".to_string()),
            None => return Err("supervisor requires `run`".to_string()),
        }
        let (mut cwd, mut queue, mut once, mut poll_ms) =
            (None, DEFAULT_QUEUE.to_string(), false, DEFAULT_POLL_MS);
        let (mut max_tasks, mut idle_exit_secs) = (None, None);
        let mut seen: Vec<&str> = Vec::new();
        let mut rest = args[1..].iter();
        while let Some(arg) = rest.next() {
            let flag = arg.as_str();
            if !flag.starts_with('-') {
                return Err("unexpected argument".to_string());
            }
            let takes_value = matches!(
                flag,
                "--cwd" | "--queue" | "--max-tasks" | "--idle-exit-secs" | "--poll-ms"
            );
            if !takes_value && flag != "--once" {
                return Err("unknown supervisor flag".to_string());
            }
            if seen.contains(&flag) {
                return Err(format!("duplicate flag {flag}"));
            }
            seen.push(flag);
            if flag == "--once" {
                once = true;
                continue;
            }
            let value = rest
                .next()
                .filter(|v| !v.is_empty() && !v.starts_with("--"))
                .ok_or_else(|| format!("{flag} requires a value"))?;
            match flag {
                "--cwd" => cwd = Some(value.clone()),
                "--queue" => {
                    if value.len() > 256 {
                        return Err("queue must be 1..=256 bytes".to_string());
                    }
                    queue = value.clone();
                }
                "--max-tasks" => {
                    max_tasks = Some(
                        value
                            .parse::<u32>()
                            .ok()
                            .filter(|n| (1..=10_000).contains(n))
                            .ok_or("max-tasks must be an integer 1..=10000")?,
                    )
                }
                "--idle-exit-secs" => {
                    idle_exit_secs = Some(
                        value
                            .parse::<u64>()
                            .ok()
                            .filter(|n| (1..=86_400).contains(n))
                            .ok_or("idle-exit-secs must be an integer 1..=86400")?,
                    )
                }
                "--poll-ms" => {
                    poll_ms = value
                        .parse::<u64>()
                        .ok()
                        .filter(|n| (50..=60_000).contains(n))
                        .ok_or("poll-ms must be an integer 50..=60000")?
                }
                _ => unreachable!(),
            }
        }
        Ok(Self {
            cwd,
            queue,
            once,
            max_tasks,
            idle_exit_secs,
            poll_ms,
        })
    }
}

/// A monotonic millisecond clock for the idle-exit timer (`run_with` takes one so tests
/// need no real time).
pub(crate) trait IdleClock {
    fn now_ms(&self) -> u64;
}

/// The production idle clock.
pub(crate) struct ProcessClock(Instant);

impl ProcessClock {
    pub(crate) fn new() -> Self {
        Self(Instant::now())
    }
}

impl IdleClock for ProcessClock {
    fn now_ms(&self) -> u64 {
        u64::try_from(self.0.elapsed().as_millis()).unwrap_or(u64::MAX)
    }
}

/// The host name for the owner token, or `fallback` when unset/empty.
fn hostname_or(fallback: &str) -> String {
    std::env::var("HOSTNAME")
        .ok()
        .filter(|host| !host.is_empty())
        .unwrap_or_else(|| fallback.to_string())
}

/// The next ledger-error backoff: double up to 5 s.
fn next_backoff(current_ms: u64) -> u64 {
    current_ms
        .saturating_mul(2)
        .clamp(BACKOFF_START_MS, BACKOFF_MAX_MS)
}

/// Sleep up to `duration` (sliced at 50 ms), returning early when `token` is cancelled.
fn sleep_cancellable(token: &CancellationToken, duration: Duration) {
    let deadline = Instant::now() + duration;
    loop {
        if token.is_cancelled() {
            return;
        }
        let now = Instant::now();
        if now >= deadline {
            return;
        }
        std::thread::sleep((deadline - now).min(IDLE_SLICE));
    }
}

/// The signal thread handle, absent off unix.
struct SignalHandle {
    #[cfg(unix)]
    thread: Option<crate::interactive_signals::SignalThread>,
}

impl SignalHandle {
    /// Block and collect the terminal signals, cancel `token` on the first, and make the
    /// token the process-wide session token so children see it.
    fn install(token: &CancellationToken) -> Result<Self, String> {
        #[cfg(unix)]
        {
            crate::interactive_signals::prepare_process_signals()?;
            if !chela_kernel::interrupt::install_session_token(token) {
                return Err(
                    "interrupt pre-emption unavailable (another token is installed)".into(),
                );
            }
            let thread = crate::interactive_signals::SignalThread::spawn(token.clone())?;
            Ok(Self {
                thread: Some(thread),
            })
        }
        #[cfg(not(unix))]
        {
            let _ = token;
            Ok(Self {})
        }
    }

    /// The exit the signal thread decided (`SignalThread::outcome()`), when it ended.
    fn signal_exit(&self) -> Option<SupervisorExit> {
        #[cfg(unix)]
        if let Some(thread) = &self.thread {
            if let Some((code, _reason)) = thread.outcome() {
                return Some(match code {
                    ExitCode::Internal => SupervisorExit::Code(ExitCode::Internal),
                    _ => SupervisorExit::Signal,
                });
            }
        }
        None
    }
}

/// Operator entry: the default store, the config-resolved subagent context (the same
/// ceiling the interactive/one-shot path computes), `InProcessWorker`, and the loop.
pub(crate) fn run(options: SupervisorCliOptions) -> SupervisorExit {
    let cwd_path = match &options.cwd {
        Some(dir) => std::path::PathBuf::from(dir),
        None => match std::env::current_dir() {
            Ok(dir) => dir,
            Err(error) => {
                eprintln!("chela supervisor: cannot read the current directory: {error}");
                return SupervisorExit::Code(ExitCode::TaskFailed);
            }
        },
    };
    let cwd = match chela_context::ledger::canonical_cwd(&cwd_path) {
        Ok(canonical) => canonical.as_str().to_owned(),
        Err(error) => {
            eprintln!("chela supervisor: cannot resolve the working directory: {error}");
            return SupervisorExit::Code(ExitCode::TaskFailed);
        }
    };
    let (ctx, store) = match crate::supervisor_subagent_context(std::path::Path::new(&cwd)) {
        Ok(pair) => pair,
        Err(error) => {
            eprintln!("chela supervisor: {error}");
            return SupervisorExit::Code(ExitCode::TaskFailed);
        }
    };
    let conn = match store.ledger_writer() {
        Ok(conn) => conn,
        Err(error) => {
            eprintln!("chela supervisor: cannot open the task ledger: {error}");
            return SupervisorExit::Code(ExitCode::TaskFailed);
        }
    };
    let ctx = Arc::new(ctx);
    let worker = InProcessWorker::new(Arc::clone(&ctx));
    let cfg = SupervisorConfig {
        cwd,
        queue: options.queue.clone(),
        owner: format!(
            "chela-supervisor:{}:{}",
            hostname_or("host"),
            std::process::id()
        ),
        lease_ttl_ms: LEASE_TTL_MS,
        heartbeat_every_ms: HEARTBEAT_EVERY_MS,
    };
    let token = CancellationToken::new();
    let signals = match SignalHandle::install(&token) {
        Ok(signals) => signals,
        Err(message) => {
            eprintln!("chela supervisor: {message}");
            return SupervisorExit::Code(ExitCode::Internal);
        }
    };
    let cadence = InstantClock::new();
    let clock = ProcessClock::new();
    let mut err = std::io::stderr();
    let exit = run_with(
        &options,
        conn,
        &ctx.ceiling,
        worker,
        cfg,
        &cadence,
        &token,
        &clock,
        ACTIVE_GRACE,
        &mut err,
    );
    if exit == SupervisorExit::Signal {
        if let Some(code) = signals.signal_exit() {
            return code;
        }
    }
    exit
}

/// The supervisor loop: ticks `Supervisor::tick` until a terminal outcome (`--once`), the
/// `--max-tasks` count, the `--idle-exit-secs` idle timeout, or a terminal signal.
///
/// - `Idle` sleeps `--poll-ms` (checking the token every <= 50 ms);
/// - `Dispatched`/`Waiting`/`Renewed` sleep 50 ms;
/// - `Completed`/`Refused`/`Blocked`/`Lost` log one stderr line; `Completed` and `Refused`
///   count toward `--max-tasks`;
/// - a ledger error logs and backs off 100 ms doubling to 5 s; a worker error logs and
///   continues;
/// - on a cancelled token no new lease is taken; a dispatch that is still active gets up to
///   `grace` to stop and commit its outcome, then the loop returns [`SupervisorExit::Signal`].
#[allow(clippy::too_many_arguments)]
pub(crate) fn run_with<W: Worker>(
    options: &SupervisorCliOptions,
    mut conn: rusqlite::Connection,
    ceiling: &Ceiling,
    worker: W,
    cfg: SupervisorConfig,
    cadence: &dyn CadenceClock,
    token: &CancellationToken,
    idle_clock: &dyn IdleClock,
    grace: Duration,
    stderr: &mut dyn Write,
) -> SupervisorExit {
    let mut supervisor = match Supervisor::new(
        Ledger::new(&mut conn, &SystemClock),
        ceiling,
        worker,
        cfg,
        cadence,
    ) {
        Ok(supervisor) => supervisor,
        Err(SupervisorError::Config(why)) => {
            let _ = writeln!(stderr, "chela supervisor: {why}");
            return SupervisorExit::Code(ExitCode::PolicyBlock);
        }
        Err(error) => {
            let _ = writeln!(stderr, "chela supervisor: {error}");
            return SupervisorExit::Code(ExitCode::Internal);
        }
    };
    let poll = Duration::from_millis(options.poll_ms);
    let mut active = false;
    let mut ever_dispatched = false;
    let mut counted = 0u32;
    let mut idle_since: Option<u64> = None;
    let mut backoff = BACKOFF_START_MS;
    let mut grace_deadline: Option<Instant> = None;
    loop {
        if token.is_cancelled() {
            if !active {
                return SupervisorExit::Signal;
            }
            let deadline = *grace_deadline.get_or_insert_with(|| Instant::now() + grace);
            if Instant::now() >= deadline {
                let _ = writeln!(stderr, "[chela] supervisor: grace period expired; stopping");
                return SupervisorExit::Signal;
            }
        }
        match supervisor.tick() {
            Ok(TickOutcome::Idle) => {
                active = false;
                backoff = BACKOFF_START_MS;
                if options.once && !ever_dispatched {
                    return SupervisorExit::Code(ExitCode::Clean);
                }
                let now = idle_clock.now_ms();
                let since = *idle_since.get_or_insert(now);
                if options
                    .idle_exit_secs
                    .is_some_and(|secs| now.saturating_sub(since) >= secs.saturating_mul(1000))
                {
                    return SupervisorExit::Code(ExitCode::Clean);
                }
                sleep_cancellable(token, poll);
            }
            Ok(
                outcome
                @ (TickOutcome::Dispatched(_) | TickOutcome::Waiting | TickOutcome::Renewed),
            ) => {
                if matches!(outcome, TickOutcome::Dispatched(_)) {
                    ever_dispatched = true;
                }
                active = true;
                idle_since = None;
                backoff = BACKOFF_START_MS;
                std::thread::sleep(ACTIVE_SLICE);
            }
            Ok(terminal) => {
                let (id, label) = match terminal {
                    TickOutcome::Completed(id) => (id, "completed"),
                    TickOutcome::Refused(id) => (id, "refused"),
                    TickOutcome::Blocked(id) => (id, "blocked"),
                    TickOutcome::Lost(id) => (id, "lost"),
                    _ => unreachable!("terminal match arm"),
                };
                active = false;
                idle_since = None;
                backoff = BACKOFF_START_MS;
                let _ = writeln!(stderr, "[chela] supervisor: task {id} {label}");
                if matches!(
                    terminal,
                    TickOutcome::Completed(_) | TickOutcome::Refused(_)
                ) {
                    counted = counted.saturating_add(1);
                    if options.max_tasks.is_some_and(|max| counted >= max) {
                        return SupervisorExit::Code(ExitCode::Clean);
                    }
                }
                if options.once {
                    return SupervisorExit::Code(ExitCode::Clean);
                }
            }
            Err(SupervisorError::Ledger(error)) => {
                let _ = writeln!(stderr, "[chela] supervisor: ledger error: {error}");
                idle_since = None;
                sleep_cancellable(token, Duration::from_millis(backoff));
                backoff = next_backoff(backoff);
            }
            Err(SupervisorError::Worker(error)) => {
                let _ = writeln!(stderr, "[chela] supervisor: worker error: {error}");
                active = false;
                idle_since = None;
                backoff = BACKOFF_START_MS;
                std::thread::sleep(ACTIVE_SLICE);
            }
            Err(SupervisorError::Config(why)) => {
                let _ = writeln!(stderr, "chela supervisor: {why}");
                return SupervisorExit::Code(ExitCode::PolicyBlock);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use chela_context::ledger::{get, NewTask, SystemClock, TaskStatus};
    use chela_context::store::ensure_schema;
    use chela_context::worker_result::{CostSummary, WORKER_RESULT_SCHEMA};
    use chela_context::WorkerStatus;
    use chela_kernel::capability::{Capabilities, Ceiling, Enforces, Granted, PolicyLevel};
    use chela_kernel::supervisor::SupervisorConfig;
    use chela_kernel::worker::{
        Collected, FakeCadence, FakeDispatch, FakeWorker, Job, Liveness, Worker, WorkerError,
        WorkerResult,
    };
    use rusqlite::Connection;
    use std::collections::BTreeSet;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
    use std::sync::Arc;
    use std::time::{Duration, Instant};

    const TTL: i64 = 30_000;
    const HB: i64 = 5_000;
    const GRACE: Duration = Duration::from_millis(200);

    fn parse_line(line: &str) -> Result<SupervisorCliOptions, String> {
        let args: Vec<String> = line.split_whitespace().map(String::from).collect();
        SupervisorCliOptions::parse(&args)
    }

    /// A clock for the idle-exit timer that jumps 400 ms on every read.
    struct StepClock(AtomicU64);

    impl IdleClock for StepClock {
        fn now_ms(&self) -> u64 {
            self.0.fetch_add(400, Ordering::SeqCst)
        }
    }

    fn cwd_for(dir: &tempfile::TempDir) -> String {
        let sub = dir.path().join("work");
        std::fs::create_dir_all(&sub).expect("work dir");
        chela_context::ledger::canonical_cwd(&sub)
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

    fn cfg(cwd: &str, queue: &str) -> SupervisorConfig {
        SupervisorConfig {
            cwd: cwd.to_owned(),
            queue: queue.to_owned(),
            owner: "sup-test".to_owned(),
            lease_ttl_ms: TTL,
            heartbeat_every_ms: HB,
        }
    }

    fn db_path(dir: &tempfile::TempDir, name: &str) -> PathBuf {
        dir.path().join(format!("{name}.db"))
    }

    fn open(path: &PathBuf) -> Connection {
        let conn = Connection::open(path).expect("open db");
        ensure_schema(&conn).expect("schema");
        conn
    }

    fn submit(conn: &mut Connection, cwd: &str, queue: &str, spec: &str, max_attempts: u32) -> i64 {
        chela_context::ledger::Ledger::new(conn, &SystemClock)
            .submit(
                &NewTask {
                    cwd: cwd.to_owned(),
                    queue: queue.to_owned(),
                    dedupe_key: None,
                    batch_id: None,
                    spec_json: spec.to_owned(),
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

    fn completed() -> WorkerResult {
        result(WorkerStatus::Completed, "done", "ok")
    }

    fn alive_liveness() -> Vec<Liveness> {
        vec![Liveness::Alive { progressed: true }; 64]
    }

    /// A `FakeWorker` wrapper that counts dispatches/cancels and records its drop.
    struct Recorder<W: Worker> {
        inner: W,
        dispatches: Arc<AtomicUsize>,
        dropped: Arc<AtomicBool>,
    }

    impl<W: Worker> Worker for Recorder<W> {
        type Handle = W::Handle;

        fn kind(&self) -> &'static str {
            self.inner.kind()
        }

        fn enforces(&self) -> Enforces {
            self.inner.enforces()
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
    }

    impl<W: Worker> Drop for Recorder<W> {
        fn drop(&mut self) {
            self.dropped.store(true, Ordering::SeqCst);
        }
    }

    struct Counts {
        dispatches: Arc<AtomicUsize>,
        dropped: Arc<AtomicBool>,
    }

    fn recorder(worker: FakeWorker) -> (Recorder<FakeWorker>, Counts) {
        let dispatches = Arc::new(AtomicUsize::new(0));
        let dropped = Arc::new(AtomicBool::new(false));
        (
            Recorder {
                inner: worker,
                dispatches: Arc::clone(&dispatches),
                dropped: Arc::clone(&dropped),
            },
            Counts {
                dispatches,
                dropped,
            },
        )
    }

    /// Cancels the token inside its first dispatch (an active dispatch at cancel time).
    struct CancelOnDispatch<W: Worker> {
        inner: W,
        token: CancellationToken,
    }

    impl<W: Worker> Worker for CancelOnDispatch<W> {
        type Handle = W::Handle;

        fn kind(&self) -> &'static str {
            self.inner.kind()
        }

        fn enforces(&self) -> Enforces {
            self.inner.enforces()
        }

        fn dispatch(&mut self, job: &Job, grant: Granted) -> Result<Self::Handle, WorkerError> {
            let out = self.inner.dispatch(job, grant);
            self.token.cancel();
            out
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
    }

    /// Behaves like a child that sees the cancelled session token: the next heartbeat
    /// exits and the collection is `Failed "stopped"`.
    struct StopsOnCancel<W: Worker> {
        inner: W,
        token: CancellationToken,
        triggered: bool,
        taken: bool,
    }

    impl<W: Worker> Worker for StopsOnCancel<W> {
        type Handle = W::Handle;

        fn kind(&self) -> &'static str {
            self.inner.kind()
        }

        fn enforces(&self) -> Enforces {
            self.inner.enforces()
        }

        fn dispatch(&mut self, job: &Job, grant: Granted) -> Result<Self::Handle, WorkerError> {
            self.inner.dispatch(job, grant)
        }

        fn heartbeat(&mut self, _h: &Self::Handle) -> Liveness {
            if self.triggered {
                Liveness::Exited
            } else {
                self.triggered = true;
                self.token.cancel();
                Liveness::Alive { progressed: true }
            }
        }

        fn cancel(&mut self, h: &Self::Handle) -> Result<(), WorkerError> {
            self.inner.cancel(h)
        }

        fn collect(&mut self, _h: &Self::Handle) -> Collected {
            if self.taken {
                Collected::AlreadyTaken
            } else {
                self.taken = true;
                Collected::Result(result(WorkerStatus::Failed, "stopped", ""))
            }
        }
    }

    fn ledger_events(db: &Connection, id: i64) -> Vec<chela_context::ledger::EventRow> {
        chela_context::ledger::events(db, id).expect("events")
    }

    #[allow(clippy::too_many_arguments)]
    fn call(
        options: &SupervisorCliOptions,
        path: &PathBuf,
        cwd: &str,
        ceiling: &Ceiling,
        worker: impl Worker,
        token: &CancellationToken,
        idle_clock: &dyn IdleClock,
        grace: Duration,
    ) -> (SupervisorExit, Vec<u8>) {
        let conn = Connection::open(path).expect("open db");
        let cadence = FakeCadence::new(0);
        let mut err: Vec<u8> = Vec::new();
        let exit = run_with(
            options,
            conn,
            ceiling,
            worker,
            cfg(cwd, "q"),
            &cadence,
            token,
            idle_clock,
            grace,
            &mut err,
        );
        (exit, err)
    }

    // ---- T1 ----

    #[test]
    fn p4w_t1_parse_defaults_and_flags() {
        let d = parse_line("run").unwrap();
        assert_eq!(
            d,
            SupervisorCliOptions {
                cwd: None,
                queue: "default".into(),
                once: false,
                max_tasks: None,
                idle_exit_secs: None,
                poll_ms: 500,
            }
        );
        let o = parse_line(
            "run --cwd /tmp --queue q --once --max-tasks 10 --idle-exit-secs 30 --poll-ms 250",
        )
        .unwrap();
        assert_eq!(
            o,
            SupervisorCliOptions {
                cwd: Some("/tmp".into()),
                queue: "q".into(),
                once: true,
                max_tasks: Some(10),
                idle_exit_secs: Some(30),
                poll_ms: 250,
            }
        );
        assert_eq!(parse_line("run --queue q1").unwrap().queue, "q1");
        for line in [
            "run --max-tasks 0",
            "run --max-tasks 10001",
            "run --max-tasks x",
            "run --idle-exit-secs 0",
            "run --idle-exit-secs 86401",
            "run --idle-exit-secs x",
            "run --poll-ms 49",
            "run --poll-ms 60001",
            "run --poll-ms x",
        ] {
            assert!(parse_line(line).is_err(), "{line}");
        }
        for line in [
            "run --max-tasks 1",
            "run --max-tasks 10000",
            "run --idle-exit-secs 1",
            "run --idle-exit-secs 86400",
            "run --poll-ms 50",
            "run --poll-ms 60000",
        ] {
            assert!(parse_line(line).is_ok(), "{line}");
        }
        for (line, want) in [
            ("", "supervisor requires `run`"),
            ("add", "unknown supervisor command"),
            ("run --bogus", "unknown supervisor flag"),
            ("run stray", "unexpected argument"),
            ("run --queue", "--queue requires a value"),
            ("run --cwd", "--cwd requires a value"),
            ("run --once --once", "duplicate flag --once"),
            ("run --poll-ms 50 --poll-ms 60", "duplicate flag --poll-ms"),
        ] {
            let err = parse_line(line).unwrap_err();
            assert!(err.contains(want), "{line}: {err}");
        }
        let long = format!("run --queue {}", "q".repeat(257));
        assert!(parse_line(&long)
            .unwrap_err()
            .contains("queue must be 1..=256 bytes"));
        assert!(parse_line(&format!("run --queue {}", "q".repeat(256))).is_ok());
        assert_eq!(
            SupervisorCliOptions::parse(&["run".into(), "--queue".into(), String::new()])
                .unwrap_err(),
            "--queue requires a value"
        );
    }

    // ---- T2 ----

    #[test]
    fn p4w_t2_once_empty_queue_exits_0() {
        let dir = tempfile::tempdir().unwrap();
        let path = db_path(&dir, "t2");
        let cwd = cwd_for(&dir);
        drop(open(&path));
        let ceiling = ceiling();
        let (worker, counts) = recorder(FakeWorker::new("fake"));
        let token = CancellationToken::new();
        let clock = StepClock(AtomicU64::new(0));
        let started = Instant::now();
        let (exit, err) = call(
            &parse_line("run --once").unwrap(),
            &path,
            &cwd,
            &ceiling,
            worker,
            &token,
            &clock,
            GRACE,
        );
        assert_eq!(
            exit,
            SupervisorExit::Code(ExitCode::Clean),
            "{}",
            String::from_utf8_lossy(&err)
        );
        assert!(
            started.elapsed() < Duration::from_secs(5),
            "exited promptly"
        );
        assert_eq!(counts.dispatches.load(Ordering::SeqCst), 0);
        let db = Connection::open(&path).unwrap();
        let events: i64 = db
            .query_row("SELECT COUNT(*) FROM ledger_events", [], |r| r.get(0))
            .unwrap();
        assert_eq!(events, 0);
        assert!(err.is_empty(), "{}", String::from_utf8_lossy(&err));
    }

    // ---- T3 ----

    #[test]
    fn p4w_t3_once_one_task_completes() {
        let dir = tempfile::tempdir().unwrap();
        let path = db_path(&dir, "t3");
        let cwd = cwd_for(&dir);
        let id = {
            let mut conn = open(&path);
            submit(&mut conn, &cwd, "q", "{}", 3)
        };
        let ceiling = ceiling();
        let worker = FakeWorker::new("fake").script(FakeDispatch::result(&[], completed()));
        let (worker, counts) = recorder(worker);
        let token = CancellationToken::new();
        let clock = StepClock(AtomicU64::new(0));
        let (exit, err) = call(
            &parse_line("run --once").unwrap(),
            &path,
            &cwd,
            &ceiling,
            worker,
            &token,
            &clock,
            GRACE,
        );
        let text = String::from_utf8(err).unwrap();
        assert_eq!(exit, SupervisorExit::Code(ExitCode::Clean), "{text}");
        assert_eq!(
            counts.dispatches.load(Ordering::SeqCst),
            1,
            "FakeWorker saw one dispatch"
        );
        let db = Connection::open(&path).unwrap();
        let row = get(&db, id).unwrap().unwrap();
        assert_eq!(row.status, TaskStatus::Done);
        assert!(text.contains(&format!("task {id} completed")), "{text}");
    }

    // ---- T4 ----

    #[test]
    fn p4w_t4_max_tasks_stops() {
        let dir = tempfile::tempdir().unwrap();
        let path = db_path(&dir, "t4");
        let cwd = cwd_for(&dir);
        let ids: Vec<i64> = {
            let mut conn = open(&path);
            (0..3)
                .map(|_| submit(&mut conn, &cwd, "q", "{}", 3))
                .collect()
        };
        let ceiling = ceiling();
        let worker = FakeWorker::new("fake")
            .script(FakeDispatch::result(&[], completed()))
            .script(FakeDispatch::result(&[], completed()))
            .script(FakeDispatch::result(&[], completed()));
        let (worker, counts) = recorder(worker);
        let token = CancellationToken::new();
        let clock = StepClock(AtomicU64::new(0));
        let (exit, err) = call(
            &parse_line("run --max-tasks 2").unwrap(),
            &path,
            &cwd,
            &ceiling,
            worker,
            &token,
            &clock,
            GRACE,
        );
        let text = String::from_utf8(err).unwrap();
        assert_eq!(exit, SupervisorExit::Code(ExitCode::Clean), "{text}");
        assert_eq!(counts.dispatches.load(Ordering::SeqCst), 2, "exactly two");
        let db = Connection::open(&path).unwrap();
        assert_eq!(get(&db, ids[0]).unwrap().unwrap().status, TaskStatus::Done);
        assert_eq!(get(&db, ids[1]).unwrap().unwrap().status, TaskStatus::Done);
        assert_eq!(
            get(&db, ids[2]).unwrap().unwrap().status,
            TaskStatus::Queued,
            "the third task is left queued"
        );
    }

    // ---- T5 ----

    #[test]
    fn p4w_t5_idle_exit() {
        let dir = tempfile::tempdir().unwrap();
        let path = db_path(&dir, "t5");
        let cwd = cwd_for(&dir);
        drop(open(&path));
        let ceiling = ceiling();
        let (worker, counts) = recorder(FakeWorker::new("fake"));
        let token = CancellationToken::new();
        let clock = StepClock(AtomicU64::new(0));
        let started = Instant::now();
        let (exit, err) = call(
            &parse_line("run --idle-exit-secs 1 --poll-ms 50").unwrap(),
            &path,
            &cwd,
            &ceiling,
            worker,
            &token,
            &clock,
            GRACE,
        );
        assert_eq!(
            exit,
            SupervisorExit::Code(ExitCode::Clean),
            "{}",
            String::from_utf8_lossy(&err)
        );
        assert!(
            started.elapsed() < Duration::from_secs(5),
            "idle exit fired: {:?}",
            started.elapsed()
        );
        assert_eq!(counts.dispatches.load(Ordering::SeqCst), 0);
    }

    // ---- T6 ----

    #[test]
    fn p4w_t6_cancel_idle_no_new_lease() {
        let dir = tempfile::tempdir().unwrap();
        let path = db_path(&dir, "t6");
        let cwd = cwd_for(&dir);
        let id = {
            let mut conn = open(&path);
            submit(&mut conn, &cwd, "q", "{}", 3)
        };
        let ceiling = ceiling();
        let (worker, counts) = recorder(FakeWorker::new("fake"));
        let token = CancellationToken::new();
        token.cancel();
        let clock = StepClock(AtomicU64::new(0));
        let (exit, err) = call(
            &parse_line("run").unwrap(),
            &path,
            &cwd,
            &ceiling,
            worker,
            &token,
            &clock,
            GRACE,
        );
        assert_eq!(
            exit,
            SupervisorExit::Signal,
            "{}",
            String::from_utf8_lossy(&err)
        );
        assert_eq!(counts.dispatches.load(Ordering::SeqCst), 0);
        let db = Connection::open(&path).unwrap();
        assert_eq!(get(&db, id).unwrap().unwrap().status, TaskStatus::Queued);
        assert!(ledger_events(&db, id)
            .iter()
            .all(|e| e.kind.as_deref() != Some("dispatch_started")));
        assert!(counts.dropped.load(Ordering::SeqCst), "worker dropped");
    }

    // ---- T7 ----

    #[test]
    fn p4w_t7_cancel_active_grace() {
        // A: an alive worker gets the grace period, then the loop returns 130 and drops it.
        let dir = tempfile::tempdir().unwrap();
        let path = db_path(&dir, "t7a");
        let cwd = cwd_for(&dir);
        let id = {
            let mut conn = open(&path);
            submit(&mut conn, &cwd, "q", "{}", 3)
        };
        let ceiling = ceiling();
        let token = CancellationToken::new();
        let (worker, counts) = recorder(
            FakeWorker::new("fake").script(FakeDispatch::result(&alive_liveness(), completed())),
        );
        let worker = CancelOnDispatch {
            inner: worker,
            token: token.clone(),
        };
        let clock = StepClock(AtomicU64::new(0));
        let started = Instant::now();
        let (exit, err) = call(
            &parse_line("run").unwrap(),
            &path,
            &cwd,
            &ceiling,
            worker,
            &token,
            &clock,
            GRACE,
        );
        let elapsed = started.elapsed();
        assert_eq!(
            exit,
            SupervisorExit::Signal,
            "{}",
            String::from_utf8_lossy(&err)
        );
        assert!(
            elapsed < Duration::from_secs(5),
            "returned within the grace: {elapsed:?}"
        );
        assert_eq!(counts.dispatches.load(Ordering::SeqCst), 1);
        assert!(counts.dropped.load(Ordering::SeqCst), "worker dropped");
        let db = Connection::open(&path).unwrap();
        let row = get(&db, id).unwrap().unwrap();
        assert_eq!(
            row.status,
            TaskStatus::Running,
            "the outcome is reclaimable, no new lease taken"
        );

        // B: a worker that sees the session token stops, commits its outcome, then the loop
        // returns 130 without leasing again.
        let path = db_path(&dir, "t7b");
        let id = {
            let mut conn = open(&path);
            submit(&mut conn, &cwd, "q", "{}", 3)
        };
        let token = CancellationToken::new();
        let worker = StopsOnCancel {
            inner: FakeWorker::new("fake").script(FakeDispatch::result(&[], completed())),
            token: token.clone(),
            triggered: false,
            taken: false,
        };
        let clock = StepClock(AtomicU64::new(0));
        let (exit, err) = call(
            &parse_line("run").unwrap(),
            &path,
            &cwd,
            &ceiling,
            worker,
            &token,
            &clock,
            Duration::from_secs(5),
        );
        let text = String::from_utf8(err).unwrap();
        assert_eq!(exit, SupervisorExit::Signal, "{text}");
        let db = Connection::open(&path).unwrap();
        let row = get(&db, id).unwrap().unwrap();
        assert_eq!(row.status, TaskStatus::Failed);
        assert_eq!(row.reason.as_deref(), Some("stopped"));
        assert!(text.contains(&format!("task {id} completed")), "{text}");
    }

    // ---- T8 ----

    #[test]
    fn p4w_t8_refused_counted_and_continues() {
        let dir = tempfile::tempdir().unwrap();
        let path = db_path(&dir, "t8");
        let cwd = cwd_for(&dir);
        let (bad, good) = {
            let mut conn = open(&path);
            (
                submit(
                    &mut conn,
                    &cwd,
                    "q",
                    r#"{"caps":{"tools":["write_file"]}}"#,
                    3,
                ),
                submit(&mut conn, &cwd, "q", "{}", 3),
            )
        };
        let ceiling = ceiling();
        let worker = FakeWorker::new("fake").script(FakeDispatch::result(&[], completed()));
        let (worker, counts) = recorder(worker);
        let token = CancellationToken::new();
        let clock = StepClock(AtomicU64::new(0));
        let (exit, err) = call(
            &parse_line("run --max-tasks 2").unwrap(),
            &path,
            &cwd,
            &ceiling,
            worker,
            &token,
            &clock,
            GRACE,
        );
        let text = String::from_utf8(err).unwrap();
        assert_eq!(exit, SupervisorExit::Code(ExitCode::Clean), "{text}");
        assert_eq!(counts.dispatches.load(Ordering::SeqCst), 1);
        let db = Connection::open(&path).unwrap();
        assert_eq!(get(&db, bad).unwrap().unwrap().status, TaskStatus::Failed);
        assert_eq!(get(&db, good).unwrap().unwrap().status, TaskStatus::Done);
        assert!(text.contains(&format!("task {bad} refused")), "{text}");
        assert!(text.contains(&format!("task {good} completed")), "{text}");
    }

    // ---- T9 ----

    #[test]
    fn p4w_t9_ledger_error_backoff() {
        assert_eq!(next_backoff(100), 200);
        assert_eq!(next_backoff(200), 400);
        assert_eq!(next_backoff(3_200), 5_000);
        assert_eq!(next_backoff(5_000), 5_000);

        let dir = tempfile::tempdir().unwrap();
        let path = db_path(&dir, "t9");
        let cwd = cwd_for(&dir);
        drop(open(&path));
        let conn = Connection::open(&path).unwrap();
        conn.busy_timeout(Duration::from_millis(50)).unwrap();
        let ceiling = ceiling();
        let (worker, counts) = recorder(FakeWorker::new("fake"));
        let token = CancellationToken::new();
        let clock = StepClock(AtomicU64::new(0));

        let locker = Connection::open(&path).unwrap();
        locker.execute_batch("BEGIN IMMEDIATE").unwrap();
        let releaser = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(120));
            locker.execute_batch("ROLLBACK").unwrap();
        });
        let cadence = FakeCadence::new(0);
        let mut err: Vec<u8> = Vec::new();
        let started = Instant::now();
        let exit = run_with(
            &parse_line("run --once --poll-ms 50").unwrap(),
            conn,
            &ceiling,
            worker,
            cfg(&cwd, "q"),
            &cadence,
            &token,
            &clock,
            GRACE,
            &mut err,
        );
        let elapsed = started.elapsed();
        releaser.join().unwrap();
        let text = String::from_utf8(err).unwrap();
        assert_eq!(exit, SupervisorExit::Code(ExitCode::Clean), "{text}");
        assert_eq!(counts.dispatches.load(Ordering::SeqCst), 0);
        assert!(text.contains("ledger error"), "{text}");
        assert!(
            elapsed >= Duration::from_millis(100),
            "backoff applied: {elapsed:?}"
        );
    }
}
