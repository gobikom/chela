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
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant};

use chela_context::ledger::{Ledger, SystemClock};
use chela_context::redactor::SecretRedactor;
use chela_context::SessionStore;
use chela_kernel::capability::{Ceiling, Enforces, Granted, Request};
use chela_kernel::config::SandboxPreset;
use chela_kernel::gate::Composed;
use chela_kernel::interrupt::CancellationToken;
use chela_kernel::supervisor::{
    NudgePolicy, Supervisor, SupervisorConfig, SupervisorError, TickOutcome,
};
use chela_kernel::worker::{
    CadenceClock, Collected, InstantClock, Job, Liveness, NudgeCtx, NudgeOutcome, Worker,
    WorkerError,
};
use chela_tools::exec_kind::ClaudeStream;
use chela_tools::worker_exec::ExecWorker;
use chela_tools::worker_inproc::InProcessWorker;
use chela_transport::ExitCode;

use crate::orchestrate_cli::{parse_mail_to, MailBridge};

/// `--queue` default.
const DEFAULT_QUEUE: &str = "default";
/// `--poll-ms` default.
const DEFAULT_POLL_MS: u64 = 500;
/// The active tick cadence while a dispatch is running.
pub(crate) const ACTIVE_SLICE: Duration = Duration::from_millis(50);
/// The idle poll is sliced so a terminal signal is noticed within 50 ms.
const IDLE_SLICE: Duration = Duration::from_millis(50);
/// The grace period a cancelled loop gives an active dispatch to stop and commit.
const ACTIVE_GRACE: Duration = Duration::from_secs(30);
/// The supervisor's lease TTL and heartbeat cadence (L12: ttl >= 3 x heartbeat).
const LEASE_TTL_MS: i64 = 30_000;
const HEARTBEAT_EVERY_MS: i64 = 5_000;
/// Exponential backoff on a transient ledger error: 100 ms doubling to 5 s.
pub(crate) const BACKOFF_START_MS: u64 = 100;
const BACKOFF_MAX_MS: u64 = 5_000;

/// The exit of one `supervisor run` loop: a normal [`ExitCode`], or [`Self::Signal`] for a
/// terminal signal (process exit 130).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[rustfmt::skip] // compact: chela crate LOC budget
pub(crate) enum SupervisorExit { Code(ExitCode), Signal, ProtectedFolder }

#[rustfmt::skip] // compact: chela crate LOC budget
impl SupervisorExit {
    /// The process exit code (130 after a terminal signal).
    pub(crate) fn process_exit(self) -> std::process::ExitCode {
        match self { Self::ProtectedFolder => crate::protected_folder::EXIT.into(), Self::Signal => std::process::ExitCode::from(130u8), Self::Code(code) => crate::exit(code) }
    }
}

/// chela#43 P4-c3 (#196): which worker `chela supervisor run` drives.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub(crate) enum WorkerChoice {
    /// The in-process `-p` subagent context — the default (P4-w, unchanged).
    #[default]
    InProcess,
    /// A foreign `claude -p` child (`ExecWorker<ClaudeStream>`) under the dedicated ceiling.
    ExecClaude,
    /// An operator-defined entry to resolve before starting the supervisor.
    Named(String),
}

/// The parsed `chela supervisor run` flags.
#[derive(Debug, PartialEq, Clone)]
#[rustfmt::skip] // compact: chela crate LOC budget
pub(crate) struct SupervisorCliOptions { cwd: Option<String>, queue: String, worker: WorkerChoice, claude_bin: Option<PathBuf>, once: bool, max_tasks: Option<u32>, idle_exit_secs: Option<u64>, pub(crate) poll_ms: u64, pub(crate) nudge_after_secs: Option<u64>, pub(crate) nudge_max: Option<u32>, pub(crate) gate: Option<chela_kernel::gate_rules::RuleGate>, parallel: u8, mail_to: Option<Box<str>>, sandbox: Option<SandboxPreset> }

#[rustfmt::skip] // compact: chela crate LOC budget
impl SupervisorCliOptions {
    /// Parse argv after the literal `supervisor` (`run [flags]`).
    pub(crate) fn parse(args: &[String]) -> Result<Self, String> {
        match args.first().map(String::as_str) {
            Some("run") => {}
            Some(_) => return Err("unknown supervisor command".to_string()),
            None => return Err("supervisor requires `run`".to_string()),
        }
        let (mut cwd, mut queue, mut once, mut poll_ms) = (None, DEFAULT_QUEUE.to_string(), false, DEFAULT_POLL_MS);
        let (mut max_tasks, mut idle_exit_secs) = (None, None);
        let (mut nudge_after_secs, mut nudge_max) = (None, None);
        let (mut worker, mut claude_bin) = (WorkerChoice::InProcess, None::<PathBuf>);
        let mut mail_to = None;
        let mut seen: Vec<&str> = Vec::new();
        let mut rest = args[1..].iter();
        while let Some(arg) = rest.next() {
            let flag = arg.as_str();
            if !flag.starts_with('-') { return Err("unexpected argument".to_string()); }
            let takes_value = matches!(flag, "--cwd" | "--queue" | "--worker" | "--claude-bin" | "--max-tasks" | "--idle-exit-secs" | "--poll-ms" | "--nudge-after-secs" | "--nudge-max" | "--mail-to");
            if !takes_value && flag != "--once" { return Err("unknown supervisor flag".to_string()); }
            if seen.contains(&flag) { return Err(format!("duplicate flag {flag}")); }
            seen.push(flag);
            if flag == "--once" { once = true; continue; }
            let value = rest.next().filter(|v| !v.is_empty() && !v.starts_with("--")).ok_or_else(|| format!("{flag} requires a value"))?;
            match flag {
                "--cwd" => cwd = Some(value.clone()),
                "--queue" => { if value.len() > 256 { return Err("queue must be 1..=256 bytes".to_string()); } queue = value.clone(); }
                "--max-tasks" => { max_tasks = Some(value.parse::<u32>().ok().filter(|n| (1..=10_000).contains(n)).ok_or("max-tasks must be an integer 1..=10000")?); }
                "--idle-exit-secs" => { idle_exit_secs = Some(value.parse::<u64>().ok().filter(|n| (1..=86_400).contains(n)).ok_or("idle-exit-secs must be an integer 1..=86400")?); }
                "--poll-ms" => { poll_ms = value.parse::<u64>().ok().filter(|n| (50..=60_000).contains(n)).ok_or("poll-ms must be an integer 50..=60000")?; }
                "--nudge-after-secs" => { nudge_after_secs = Some(value.parse::<u64>().ok().filter(|n| (1..=86_400).contains(n)).ok_or("nudge-after-secs must be an integer 1..=86400")?); }
                "--nudge-max" => { nudge_max = Some(value.parse::<u32>().ok().filter(|n| (1..=100).contains(n)).ok_or("nudge-max must be an integer 1..=100")?); }
                "--mail-to" => mail_to = Some(parse_mail_to(value)?),
                "--worker" => worker = WorkerChoice::from_name(value),
                "--claude-bin" => claude_bin = Some(WorkerChoice::parse_bin(value)?),
                _ => unreachable!(),
            }
        }
        if nudge_after_secs.is_some() != nudge_max.is_some() { return Err("--nudge-after-secs and --nudge-max must be given together".to_string()); }
        if queue.starts_with(ORCHESTRATE_PREFIX) { return Err("chela supervisor: queue prefix orchestrate: is reserved for chela orchestrate".into()); }
        worker.validate_bin(claude_bin.is_some())?;
        Ok(Self { cwd, queue, worker, claude_bin, once, max_tasks, idle_exit_secs, poll_ms, nudge_after_secs, nudge_max, gate: None, parallel: 1, mail_to, sandbox: None })
    }

    pub(crate) fn with_gate(mut self, rules: chela_kernel::gate_rules::RuleGate) -> Self { self.gate = Some(rules); self }

    /// chela#282: `chela orchestrate --max-parallel N` (1 keeps the single-supervisor loop).
    pub(crate) fn with_parallel(mut self, parallel: u8) -> Self { self.parallel = parallel; self }

    /// chela#652: the level asked for the in-process workers; the config may be stricter.
    pub(crate) fn with_sandbox(mut self, sandbox: Option<SandboxPreset>) -> Self { self.sandbox = sandbox; self }

    pub(crate) fn for_batch(id: &str, worker: WorkerChoice, claude_bin: Option<PathBuf>) -> Self {
        Self { cwd: None, queue: format!("{ORCHESTRATE_PREFIX}{id}"), worker, claude_bin, once: false, max_tasks: None, idle_exit_secs: None, poll_ms: DEFAULT_POLL_MS, nudge_after_secs: None, nudge_max: None, gate: None, parallel: 1, mail_to: None, sandbox: None }
    }
}

/// Marks a `--claude-bin` trust refusal (every `trusted_worker_bin` error); main prints only
/// these through the redactor, as one line, with the operator-given path appended.
pub(crate) const BIN_REFUSED: &str = "--claude-bin: ";

pub(crate) const ORCHESTRATE_PREFIX: &str = "orchestrate:";

#[rustfmt::skip]
impl WorkerChoice {
    pub(crate) fn from_name(name: &str) -> Self {
        match name { "in-process" => Self::InProcess, "exec-claude" => Self::ExecClaude, _ => Self::Named(name.into()) }
    }

    pub(crate) fn parse_bin(value: &str) -> Result<PathBuf, String> {
        let path = PathBuf::from(value);
        if !path.is_absolute() { return Err("--claude-bin must be an absolute path".into()); }
        if !path.is_file() { return Err("--claude-bin must be an existing file".into()); }
        chela_kernel::config::trusted_worker_bin(&path, "the binary").map_err(|e| format!("{BIN_REFUSED}{e}: {value}"))
    }

    pub(crate) fn validate_bin(&self, has_bin: bool) -> Result<(), String> {
        if *self == Self::ExecClaude && !has_bin { return Err("--worker exec-claude requires --claude-bin".into()); }
        if has_bin && *self != Self::ExecClaude { return Err("--claude-bin requires --worker exec-claude".into()); }
        Ok(())
    }

    fn label(&self) -> String {
        match self { Self::InProcess => "in-process".into(), Self::ExecClaude => "exec-claude".into(), Self::Named(name) => format!("exec-claude:{name}") }
    }
}

/// The host name for the owner token, or `fallback` when unset/empty.
#[rustfmt::skip] // compact: chela crate LOC budget
fn hostname_or(fallback: &str) -> String {
    std::env::var("HOSTNAME").ok().filter(|host| !host.is_empty()).unwrap_or_else(|| fallback.to_string())
}

/// The next ledger-error backoff: double up to 5 s.
pub(crate) fn next_backoff(current_ms: u64) -> u64 {
    current_ms
        .saturating_mul(2)
        .clamp(BACKOFF_START_MS, BACKOFF_MAX_MS)
}

/// One supervisor stderr line, through the same display redactor as the sibling subcommands.
pub(crate) fn say(stderr: &mut dyn Write, redactor: &SecretRedactor, message: &str) {
    let _ = writeln!(stderr, "{}", redactor.one_line_safe(message));
}

/// Registered secrets when loadable; else one fixed warning and the pattern-only redactor.
#[rustfmt::skip] // compact: chela crate LOC budget
fn load_redactor(stderr: &mut dyn Write) -> SecretRedactor {
    match chela_kernel::secrets::load_secrets(None) {
        Ok(loaded) => loaded.redactor,
        Err(_) => { let _ = writeln!(stderr, "chela supervisor: could not load registered secrets; continuing with pattern scrub"); chela_kernel::secrets::redactor_with_env(&<_>::default(), std::env::vars_os()) }
    }
}

/// A terminal signal wins over every other exit condition (130).
#[rustfmt::skip] // compact: chela crate LOC budget
pub(crate) fn exit_for(token: &CancellationToken, exit: SupervisorExit) -> SupervisorExit {
    if token.is_cancelled() { SupervisorExit::Signal } else { exit }
}

/// Check cancellation before each tick: idle exits immediately with 130;
/// an active dispatch gets the grace period before the worker is dropped and the loop exits.
#[rustfmt::skip] // compact: chela crate LOC budget
pub(crate) fn cancelled_signal(token: &CancellationToken, active: bool, grace_deadline: &mut Option<Instant>, grace: Duration, stderr: &mut dyn Write, redactor: &SecretRedactor) -> Option<SupervisorExit> {
    if !token.is_cancelled() { return None; }
    if !active { return Some(SupervisorExit::Signal); }
    let deadline = *grace_deadline.get_or_insert_with(|| Instant::now() + grace);
    if Instant::now() >= deadline {
        say(stderr, redactor, "[chela] supervisor: grace period expired; stopping");
        return Some(SupervisorExit::Signal);
    }
    None
}

/// Canonicalize `--cwd` (or the process cwd), then enter it and pin the session root before
/// the subagent context is built, so children, the sandbox and the ledger share one dir.
#[rustfmt::skip] // compact: chela crate LOC budget
fn resolve_run_cwd_with(requested: Option<&str>, current_dir: impl FnOnce() -> std::io::Result<std::path::PathBuf>, chdir: impl FnOnce(&str) -> std::io::Result<()>, pin: impl FnOnce() -> std::io::Result<bool>) -> Result<String, String> {
    let path = match requested {
        Some(dir) => std::path::PathBuf::from(dir),
        None => current_dir().map_err(|e| format!("cannot read the current directory: {e}"))?,
    };
    let canonical = chela_context::ledger::canonical_cwd(&path).map_err(|error| format!("cannot resolve the working directory: {error}"))?;
    let cwd = canonical.as_str().to_owned();
    crate::apply_cwd_and_pin(requested.map(|_| cwd.as_str()), chdir, pin).map_err(|error| format!("cannot enter the working directory: {error}"))?;
    Ok(cwd)
}

fn resolve_run_cwd(requested: Option<&str>) -> Result<String, String> {
    resolve_run_cwd_with(
        requested,
        std::env::current_dir,
        |dir| std::env::set_current_dir(dir),
        chela_tools::install_session_root,
    )
}

/// Sleep up to `duration` (sliced at 50 ms), returning early when `token` is cancelled.
pub(crate) fn sleep_cancellable(token: &CancellationToken, duration: Duration) {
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

/// Block and collect terminal signals and install `token` as the session token.
/// `prepare_process_signals` must already have run as `run()`'s first statement.
#[rustfmt::skip] // compact: chela crate LOC budget
impl SignalHandle {
    fn install(token: &CancellationToken) -> Result<Self, String> {
        #[cfg(unix)]
        {
            if !chela_kernel::interrupt::install_session_token(token) { return Err("interrupt pre-emption unavailable (another token is installed)".into()); }
            Ok(Self { thread: Some(crate::interactive_signals::SignalThread::spawn(token.clone())?) })
        }
        #[cfg(not(unix))]
        { let _ = token; Ok(Self {}) }
    }

    /// chela#355: the loop has ended (the run is winding down in order), so a pending
    /// stalled-stderr watchdog stands down, then a signal exit becomes its code. Never called
    /// while the loop runs: a loop stuck in a turn stays forceable (same rule as the framed
    /// session loop). `mark` is `mark_orderly_shutdown` in production.
    fn finish_with(&self, exit: SupervisorExit, mark: impl FnOnce()) -> SupervisorExit {
        mark();
        if exit == SupervisorExit::Signal { if let Some(code) = self.signal_exit() { return code; } }
        exit
    }

    fn finish(&self, exit: SupervisorExit) -> SupervisorExit {
        #[cfg(unix)]
        return self.finish_with(exit, crate::interactive_signals::mark_orderly_shutdown);
        #[cfg(not(unix))]
        self.finish_with(exit, || {})
    }

    fn signal_exit(&self) -> Option<SupervisorExit> {
        #[cfg(unix)]
        if let Some(thread) = &self.thread {
            if let Some((code, _)) = thread.outcome() {
                return Some(match code { ExitCode::Internal => SupervisorExit::Code(ExitCode::Internal), _ => SupervisorExit::Signal });
            }
        }
        None
    }
}

/// One supervisor stderr line through `redactor`, then a normal exit code.
#[rustfmt::skip] // compact: chela crate LOC budget
fn terminate(stderr: &mut dyn Write, redactor: &SecretRedactor, code: ExitCode, message: String) -> SupervisorExit {
    say(stderr, redactor, &message);
    SupervisorExit::Code(code)
}

/// Operator entry: the default store, the config-resolved subagent context (the same
/// ceiling the interactive/one-shot path computes), `InProcessWorker`, and the loop.
#[rustfmt::skip] // compact: chela crate LOC budget
pub(crate) fn run(mut options: SupervisorCliOptions) -> SupervisorExit {
    match options.mail_to.take() {
        None => run_hooked(options, &mut NoHooks),
        Some(to) => run_hooked(options, &mut MailHook { bridge: MailBridge::new(to), store: None, redactor: None }),
    }
}

pub(crate) trait LoopHooks {
    fn before_loop(
        &mut self,
        _: &mut rusqlite::Connection,
        _: &str,
        _: &str,
        _: &SecretRedactor,
        _: &mut dyn Write,
        _: Option<SandboxPreset>,
    ) -> Result<(), SupervisorExit> {
        Ok(())
    }
    fn after_tick(&mut self, _: &TickOutcome, _: &mut dyn Write) -> Option<SupervisorExit> {
        None
    }
}

struct NoHooks;
impl LoopHooks for NoHooks {}

/// chela#266 `--mail-to`: the `chela orchestrate` bridge on the plain supervisor loop.
/// - The addressee is checked before any lease; a bad one refuses the run (exit 2).
/// - A result is mailed after its completion commits, at most once: a done task is terminal, so
///   no restart completes it again, and the mail row is deduped by dispatch id. A crash between
///   the commit and the mail, or a refused mail, is not retried; the result stays in the ledger.
/// - A refused mail is one fixed-token stderr line and never ends the loop.
struct MailHook {
    bridge: MailBridge,
    /// The ledger's own database, set by `before_loop`: a read-only handle and its path.
    store: Option<(rusqlite::Connection, PathBuf)>,
    redactor: Option<SecretRedactor>,
}

#[rustfmt::skip] // compact: chela crate LOC budget
impl LoopHooks for MailHook {
    fn before_loop(&mut self, writer: &mut rusqlite::Connection, cwd: &str, _: &str, r: &SecretRedactor, err: &mut dyn Write, _: Option<SandboxPreset>) -> Result<(), SupervisorExit> {
        self.bridge.check(writer, cwd).map_err(|e| terminate(err, r, ExitCode::PolicyBlock, format!("chela supervisor: {e}")))?;
        // The writer's own path, so status reads and mail use the database that holds the ledger.
        let path = writer.path().filter(|p| !p.is_empty()).map_or_else(SessionStore::default_path, PathBuf::from);
        let db = rusqlite::Connection::open_with_flags(&path, rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY)
            .map_err(|e| terminate(err, r, ExitCode::TaskFailed, format!("chela supervisor: --mail-to: {e}")))?;
        self.store = Some((db, path));
        self.redactor = Some(r.clone());
        Ok(())
    }

    fn after_tick(&mut self, outcome: &TickOutcome, err: &mut dyn Write) -> Option<SupervisorExit> {
        let (TickOutcome::Completed(task), Some((db, path)), Some(r)) = (outcome, &self.store, &self.redactor) else { return None };
        if let Err(token) = self.bridge.on_completed(db, path, *task) {
            say(err, r, &format!("[chela] supervisor: task {task} output not mailed ({token})"));
        }
        None
    }
}

#[rustfmt::skip]
pub(crate) fn run_hooked(mut options: SupervisorCliOptions, hooks: &mut dyn LoopHooks) -> SupervisorExit {
    let label = options.worker.label();
    // Resolve operator config before signal setup, cwd changes, or opening the ledger.
    let default_model = if let WorkerChoice::Named(name) = &options.worker {
        match chela_kernel::config::load_host_workers().map(|mut workers| workers.remove(name)) {
            Ok(Some(worker)) => { options.claude_bin = Some(worker.bin); options.worker = WorkerChoice::ExecClaude; worker.model }
            Ok(None) => { chela_transport::feprintln!("chela supervisor: unknown worker"); return SupervisorExit::Code(ExitCode::PolicyBlock); }
            Err(error) => { chela_transport::feprintln!("chela supervisor: workers: {error}"); return SupervisorExit::Code(ExitCode::TaskFailed); }
        }
    } else { None };
    // Block terminal signals before any thread (heartbeat, signal collector) or child
    // process exists, so they inherit the mask.
    #[cfg(unix)]
    if let Err(message) = crate::interactive_signals::prepare_process_signals() { chela_transport::feprintln!("chela supervisor: {message}"); return SupervisorExit::Code(ExitCode::Internal); }
    let mut err = chela_transport::scrub::FinalMaskWriter::new(std::io::stderr());
    let foreign = options.worker == WorkerChoice::ExecClaude;
    let mut redactor_note = Vec::new();
    let redactor = load_redactor(&mut redactor_note);
    let cwd = match if foreign {
        resolve_run_cwd_with(options.cwd.as_deref(), std::env::current_dir, |dir| std::env::set_current_dir(dir), || Ok(false))
    } else {
        let _ = err.write_all(&redactor_note);
        resolve_run_cwd(options.cwd.as_deref())
    } {
        Ok(cwd) => cwd,
        Err(error) => {
            // A cwd error is not a refusal: the secrets note still prints (the in-process arm printed it above).
            if foreign { let _ = err.write_all(&redactor_note); }
            return terminate(&mut err, &redactor, ExitCode::TaskFailed, format!("chela supervisor: {error}"));
        }
    };
    // chela#43 P4-c3 (#196): `--worker exec-claude` takes the dedicated foreign path; the
    // default in-process arm below is unchanged (P4-w). Config-load warnings are deferred with the note (#222).
    if foreign {
        let (config, warnings) = chela_kernel::ChelaConfig::load_deferred();
        for warning in warnings { let _ = writeln!(redactor_note, "{warning}"); }
        return run_exec_claude(&options, &cwd, config, &redactor, &redactor_note, &mut err, default_model, label, hooks);
    }
    let (ctx, store, sandbox) = match crate::supervisor_subagent_context(std::path::Path::new(&cwd), &redactor, options.sandbox) {
        Ok(pair) => pair,
        Err(error) => return terminate(&mut err, &redactor, ExitCode::TaskFailed, format!("chela supervisor: {error}")),
    };
    let mut conn = match store.ledger_writer() {
        Ok(conn) => conn,
        Err(error) => return terminate(&mut err, &redactor, ExitCode::TaskFailed, format!("chela supervisor: cannot open the task ledger: {error}")),
    };
    if let Err(exit) = hooks.before_loop(&mut conn, &cwd, &label, &redactor, &mut err, sandbox) { return exit; }
    let ctx = Arc::new(ctx);
    let extra = match crate::supervisor_pool::extra_conns(&store, options.parallel) {
        Ok(extra) => extra,
        Err(error) => return terminate(&mut err, &redactor, ExitCode::TaskFailed, format!("chela supervisor: {error}")),
    };
    let cfg = SupervisorConfig { cwd, queue: options.queue.clone(), owner: format!("chela-supervisor:{}:{}", hostname_or("host"), std::process::id()), lease_ttl_ms: LEASE_TTL_MS, heartbeat_every_ms: HEARTBEAT_EVERY_MS };
    let token = CancellationToken::new();
    let signals = match SignalHandle::install(&token) {
        Ok(signals) => signals,
        Err(message) => return terminate(&mut err, &redactor, ExitCode::Internal, format!("chela supervisor: {message}")),
    };
    let cadence = InstantClock::new();
    let exit = if options.parallel > 1 {
        let workers = (0..options.parallel).map(|_| InProcessWorker::new(Arc::clone(&ctx))).collect();
        crate::supervisor_pool::run_pool(&options, (conn, extra), &ctx.ceiling, workers, cfg, &cadence, &token, ACTIVE_GRACE, &redactor, &mut err, Some(label), hooks)
    } else {
        run_loop(&options, conn, &ctx.ceiling, InProcessWorker::new(Arc::clone(&ctx)), cfg, &cadence, &token, &cadence, ACTIVE_GRACE, &redactor, &mut err, Some(label), hooks)
    };
    signals.finish(exit)
}

/// Return the first fixed diagnostic key requiring confinement: the rendered subagent
/// marker, a filesystem-confining sandbox preset, or `CHELA_REQUIRE_CONFINEMENT`.
/// The env switch uses the canonical fail-closed parser. The foreign child is unconfined
/// by design (I6), so any matching key rules it out.
fn confinement_key(config: &chela_kernel::ChelaConfig) -> Option<&'static str> {
    use chela_kernel::config::SandboxPreset;
    if std::env::var_os(chela_kernel::capability::SUBAGENT_ENV).is_some() {
        Some(chela_kernel::capability::SUBAGENT_ENV)
    } else if matches!(
        config.sandbox_preset(),
        Some(SandboxPreset::ReadOnly | SandboxPreset::WorkspaceWrite)
    ) {
        Some("sandbox")
    } else if chela_tools::sandbox::confinement_required_by_env() {
        Some("CHELA_REQUIRE_CONFINEMENT")
    } else {
        None
    }
}

fn ignored_loop_limits(config: &chela_kernel::ChelaConfig) -> Vec<&'static str> {
    // The shared loader validates values first but does not retain file-key presence.
    // This second read is diagnostic only; it cannot influence admission.
    let file: Option<serde_json::Value> =
        std::fs::read_to_string(config.home().join("config.json"))
            .ok()
            .and_then(|text| serde_json::from_str(&text).ok());
    [
        "max_iterations",
        "max_output_tokens",
        "provider_call_budget_secs",
    ]
    .into_iter()
    .filter(|key| file.as_ref().is_some_and(|file| file.get(key).is_some()))
    .chain(
        ["CHELA_MAX_ITERATIONS", "CHELA_MAX_OUTPUT_TOKENS"]
            .into_iter()
            .filter(|key| std::env::var(key).is_ok_and(|value| !value.trim().is_empty())),
    )
    .collect()
}

fn foreign_cap_key(config: &chela_kernel::ChelaConfig) -> Option<&'static str> {
    if !matches!(config.paid_budget_ledger(), Ok(None)) {
        Some("paid_budget_usd_per_period")
    } else if config.paid_budget().task_cap_micros.is_some() {
        Some("task_budget_usd")
    } else if config.budget_max_output_tokens().is_some() {
        Some("budget_max_output_tokens")
    } else {
        None
    }
}

/// Supply a default only to dispatch; all grant and lifecycle decisions stay with ExecWorker.
struct ClaudeWorker {
    inner: ExecWorker<ClaudeStream>,
    default_model: Option<String>,
}

impl Worker for ClaudeWorker {
    type Handle = <ExecWorker<ClaudeStream> as Worker>::Handle;

    fn kind(&self) -> &'static str {
        self.inner.kind()
    }
    fn enforces(&self) -> Enforces {
        self.inner.enforces()
    }
    fn admit(&self, grant: &Granted) -> Result<(), String> {
        self.inner.admit(grant)
    }
    fn dispatch(&mut self, job: &Job, grant: Granted) -> Result<Self::Handle, WorkerError> {
        if let Some(default) = &self.default_model {
            // Deserialize with the worker's strict schema before rewriting; do not normalize
            // malformed input or erase duplicate or unknown fields with a generic JSON map.
            if let Ok(spec) =
                serde_json::from_str::<chela_tools::exec_kind::ExecSpec>(&job.spec_json)
            {
                if spec.model.is_none() {
                    let mut job = job.clone();
                    job.spec_json = serde_json::json!({"caps": spec.caps, "prompt": spec.prompt, "model": default}).to_string();
                    return self.inner.dispatch(&job, grant);
                }
            }
        }
        self.inner.dispatch(job, grant)
    }
    fn heartbeat(&mut self, handle: &Self::Handle) -> Liveness {
        self.inner.heartbeat(handle)
    }
    fn cancel(&mut self, handle: &Self::Handle) -> Result<(), WorkerError> {
        self.inner.cancel(handle)
    }
    fn collect(&mut self, handle: &Self::Handle) -> Collected {
        self.inner.collect(handle)
    }
    fn nudge(&mut self, handle: &Self::Handle, ctx: &NudgeCtx) -> NudgeOutcome {
        self.inner.nudge(handle, ctx)
    }
}

/// chela#43 P4-c3 (#196): the `--worker exec-claude` arm. `claude -p` is gate-only and
/// unconfined by design (I6), so it starts only when confinement is not required, no
/// budget or run cap is configured (config, host policy or env), and the dedicated foreign
/// ceiling admits the default request. Every refusal prints one `chela supervisor:` line
/// naming fixed tokens only (never a config or env value) and returns `TaskFailed` before
/// the loop. A refusal drops config-load warnings and the secrets note (`deferred`); both
/// print after admission, or before a config error. Config and host policy are read once at startup (`paid_budget_usd_per_period`,
/// `task_budget_usd`, `budget_max_output_tokens`); the `PINNED_BUDGET_ENV` keys are also
/// re-checked per dispatch by `Worker::admit`.
#[allow(clippy::too_many_arguments)]
fn run_exec_claude(
    options: &SupervisorCliOptions,
    cwd: &str,
    config: Result<chela_kernel::ChelaConfig, chela_kernel::config::ConfigError>,
    redactor: &SecretRedactor,
    deferred: &[u8],
    err: &mut dyn Write,
    default_model: Option<String>,
    label: String,
    hooks: &mut dyn LoopHooks,
) -> SupervisorExit {
    let refuse = |err: &mut dyn Write, what: &str, key: Option<&'static str>| {
        let suffix = key.map_or_else(String::new, |key| format!(" ({key})"));
        terminate(
            err,
            redactor,
            ExitCode::TaskFailed,
            format!("chela supervisor: exec-claude refused: {what}{suffix}"),
        )
    };
    let Some(bin) = options.claude_bin.clone() else {
        return refuse(err, "missing --claude-bin", None);
    };
    let defaults = crate::supervisor_default_options();
    let config = match config {
        Ok(config) => config,
        Err(error) => {
            let _ = err.write_all(deferred);
            return terminate(
                err,
                redactor,
                ExitCode::TaskFailed,
                format!("chela supervisor: config: {error}"),
            );
        }
    };
    if let Some(key) = confinement_key(&config) {
        return refuse(err, "confinement", Some(key));
    }
    let cap_key = foreign_cap_key(&config);
    let ceiling = match crate::foreign_supervisor_ceiling(&bin, cap_key.is_some()) {
        Ok(ceiling) => ceiling,
        Err(_) => return refuse(err, "claude-bin", None),
    };
    let grant = match ceiling.admit(&Request::default()) {
        Ok(grant) => grant,
        Err(_) => return refuse(err, "capability_ceiling", None),
    };
    if let Err(what) = grant.foreign_admissible() {
        let key = if what == "run-budget" {
            chela_kernel::capability::pinned_budget_env()
                .find(|key| std::env::var_os(key).is_some())
                .or(cap_key)
        } else {
            None
        };
        return refuse(err, &format!("unenforceable:foreign:{what}"), key);
    }
    drop(grant);
    // Resolve confinement only after admission, without granting legacy roots.
    if crate::resolve_startup_confinement(&defaults, &config, crate::LegacyRoots::Exclude, redactor)
        .is_err()
    {
        return refuse(err, "confinement", None);
    }
    let _ = err.write_all(deferred);
    if let Err(error) = chela_tools::install_session_root() {
        say(
            err,
            redactor,
            &format!(
                "chela: the session root could not be pinned ({error}); read_file will refuse"
            ),
        );
    }
    let keys = ignored_loop_limits(&config);
    if !keys.is_empty() {
        say(
            err,
            redactor,
            &format!(
                "chela supervisor: exec-claude ignores in-process limits: {}",
                keys.join(", ")
            ),
        );
    }
    let (model, _) = crate::resolve_model_and_mode(&defaults, &config);
    let store = match SessionStore::open_or_create(&SessionStore::default_path(), &model, cwd) {
        Ok(store) => store,
        Err(error) => {
            return terminate(
                err,
                redactor,
                ExitCode::TaskFailed,
                format!("chela supervisor: session store: {error}"),
            )
        }
    };
    let mut conn = match store.ledger_writer() {
        Ok(conn) => conn,
        Err(error) => {
            return terminate(
                err,
                redactor,
                ExitCode::TaskFailed,
                format!("chela supervisor: cannot open the task ledger: {error}"),
            )
        }
    };
    if let Err(exit) = hooks.before_loop(&mut conn, cwd, &label, redactor, err, options.sandbox) {
        return exit;
    }
    let extra = match crate::supervisor_pool::extra_conns(&store, options.parallel) {
        Ok(extra) => extra,
        Err(error) => {
            return terminate(
                err,
                redactor,
                ExitCode::TaskFailed,
                format!("chela supervisor: {error}"),
            )
        }
    };
    let worker = || ClaudeWorker {
        inner: ExecWorker::new(ClaudeStream::new(bin.clone())),
        default_model: default_model.clone(),
    };
    let cfg = SupervisorConfig {
        cwd: cwd.to_owned(),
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
            return terminate(
                err,
                redactor,
                ExitCode::Internal,
                format!("chela supervisor: {message}"),
            )
        }
    };
    let cadence = InstantClock::new();
    let exit = if options.parallel > 1 {
        let workers = (0..options.parallel).map(|_| worker()).collect();
        crate::supervisor_pool::run_pool(
            options,
            (conn, extra),
            &ceiling,
            workers,
            cfg,
            &cadence,
            &token,
            ACTIVE_GRACE,
            redactor,
            err,
            Some(label),
            hooks,
        )
    } else {
        run_loop(
            options,
            conn,
            &ceiling,
            worker(),
            cfg,
            &cadence,
            &token,
            &cadence,
            ACTIVE_GRACE,
            redactor,
            err,
            Some(label),
            hooks,
        )
    };
    signals.finish(exit)
}

/// The supervisor loop: ticks `Supervisor::tick` until a terminal outcome (`--once`), the
/// `--max-tasks` count, the `--idle-exit-secs` idle timeout, or a terminal signal.
/// - `Idle` sleeps `--poll-ms` (checking the token every <= 50 ms); `Dispatched`/`Waiting`/`Renewed`/`Nudged { .. }` 50 ms;
/// - a committed nudge is logged once after every tick via `Supervisor::take_last_nudge`, whatever the tick outcome;
/// - `Completed`/`Refused`/`Blocked`/`Lost` log one line; `Completed` and `Refused` count toward `--max-tasks`;
/// - a ledger error logs and backs off 100 ms doubling to 5 s; a worker error logs and continues;
/// - on a cancelled token no new lease is taken; an active dispatch gets up to `grace`, then 130.
#[cfg(test)]
#[allow(clippy::too_many_arguments)]
#[rustfmt::skip]
pub(crate) fn run_with<W: Worker>(options: &SupervisorCliOptions, conn: rusqlite::Connection, ceiling: &Ceiling, worker: W, cfg: SupervisorConfig, cadence: &dyn CadenceClock, token: &CancellationToken, idle_clock: &dyn CadenceClock, grace: Duration, redactor: &SecretRedactor, stderr: &mut dyn Write) -> SupervisorExit {
    run_loop(options, conn, ceiling, worker, cfg, cadence, token, idle_clock, grace, redactor, stderr, None, &mut NoHooks)
}

#[allow(clippy::too_many_arguments)]
#[rustfmt::skip] // compact: chela crate LOC budget
pub(crate) fn run_loop<W: Worker>(options: &SupervisorCliOptions, mut conn: rusqlite::Connection, ceiling: &Ceiling, worker: W, cfg: SupervisorConfig, cadence: &dyn CadenceClock, token: &CancellationToken, idle_clock: &dyn CadenceClock, grace: Duration, redactor: &SecretRedactor, stderr: &mut dyn Write, label: Option<String>, hooks: &mut dyn LoopHooks) -> SupervisorExit {
    let mut supervisor = match Supervisor::new(Ledger::new(&mut conn, &SystemClock), ceiling, worker, cfg, cadence) {
        Ok(supervisor) => supervisor,
        Err(SupervisorError::Config(why)) => { say(stderr, redactor, &format!("chela supervisor: {why}")); return exit_for(token, SupervisorExit::Code(ExitCode::PolicyBlock)); }
        Err(error) => { say(stderr, redactor, &format!("chela supervisor: {error}")); return exit_for(token, SupervisorExit::Code(ExitCode::Internal)); }
    };
    if let Some(label) = label { supervisor = supervisor.with_worker_label(label); }
    if let Some(rules) = &options.gate { supervisor = supervisor.with_gate(Composed::new(vec![Box::new(rules.clone())])); }
    if let (Some(secs), Some(max)) = (options.nudge_after_secs, options.nudge_max) {
        match NudgePolicy::new(secs.saturating_mul(1000), max) {
            Ok(policy) => supervisor = supervisor.with_nudge(policy),
            Err(SupervisorError::Config(why)) => { say(stderr, redactor, &format!("chela supervisor: {why}")); return exit_for(token, SupervisorExit::Code(ExitCode::PolicyBlock)); }
            Err(error) => { say(stderr, redactor, &format!("chela supervisor: {error}")); return exit_for(token, SupervisorExit::Code(ExitCode::Internal)); }
        }
    }
    let poll = Duration::from_millis(options.poll_ms);
    let (mut active, mut ever_dispatched, mut counted, mut backoff) = (false, false, 0u32, BACKOFF_START_MS);
    let (mut idle_since, mut grace_deadline): (Option<u64>, Option<Instant>) = (None, None);
    loop {
        // A cancellation arriving in tick may still leave an active lease; give it grace.
        if let Some(exit) = cancelled_signal(token, active, &mut grace_deadline, grace, stderr, redactor) { return exit; }
        let tick = supervisor.tick_with_stop(token.is_cancelled());
        if let Some((task_id, n, kind)) = supervisor.take_last_nudge() {
            say(stderr, redactor, &format!("[chela] supervisor: task {task_id} nudged (n={n}, outcome={})", kind.token()));
        }
        match tick {
            Ok(TickOutcome::Idle) => {
                active = false; backoff = BACKOFF_START_MS;
                if options.once && !ever_dispatched { return exit_for(token, SupervisorExit::Code(ExitCode::Clean)); }
                let now = idle_clock.now_ms();
                let since = *idle_since.get_or_insert(now);
                if options.idle_exit_secs.is_some_and(|secs| now.saturating_sub(since) >= secs.saturating_mul(1000)) { return exit_for(token, SupervisorExit::Code(ExitCode::Clean)); }
                if let Some(exit) = hooks.after_tick(&TickOutcome::Idle, stderr) { return exit_for(token, exit); }
                sleep_cancellable(token, poll);
            }
            Ok(outcome @ (TickOutcome::Dispatched(_) | TickOutcome::Waiting | TickOutcome::Renewed | TickOutcome::Nudged { .. })) => {
                if matches!(outcome, TickOutcome::Dispatched(_)) { ever_dispatched = true; }
                active = true; idle_since = None; backoff = BACKOFF_START_MS;
                std::thread::sleep(ACTIVE_SLICE);
            }
            Ok(terminal) => {
                let (id, label) = match terminal {
                    TickOutcome::Completed(id) => (id, "finished"),
                    TickOutcome::Requeued(id) => (id, "stopped; returned to queue"),
                    TickOutcome::Refused(id) => (id, "refused"),
                    TickOutcome::Blocked(id) => (id, "blocked"),
                    TickOutcome::Lost(id) => (id, "lost"),
                    _ => unreachable!("terminal match arm"),
                };
                active = false; idle_since = None; backoff = BACKOFF_START_MS;
                say(stderr, redactor, &format!("[chela] supervisor: task {id} {label}"));
                if let Some(exit) = hooks.after_tick(&terminal, stderr) { return exit_for(token, exit); }
                if matches!(terminal, TickOutcome::Completed(_) | TickOutcome::Refused(_)) {
                    counted = counted.saturating_add(1);
                    if options.max_tasks.is_some_and(|max| counted >= max) { return exit_for(token, SupervisorExit::Code(ExitCode::Clean)); }
                }
                if options.once { return exit_for(token, SupervisorExit::Code(ExitCode::Clean)); }
            }
            Err(SupervisorError::Ledger(error)) => {
                say(stderr, redactor, &format!("[chela] supervisor: ledger error: {error}"));
                let wait = Duration::from_millis(backoff);
                if token.is_cancelled() {
                    if !active { return SupervisorExit::Signal; }
                    // A cancelled token must not skip the backoff during the grace window.
                    let deadline = *grace_deadline.get_or_insert_with(|| Instant::now() + grace);
                    std::thread::sleep(wait.min(deadline.saturating_duration_since(Instant::now())));
                } else { sleep_cancellable(token, wait); }
                idle_since = None; backoff = next_backoff(backoff);
            }
            Err(SupervisorError::Worker(error)) => {
                say(stderr, redactor, &format!("[chela] supervisor: worker error: {error}"));
                active = false; idle_since = None; backoff = BACKOFF_START_MS;
                std::thread::sleep(ACTIVE_SLICE);
            }
            Err(SupervisorError::Config(why)) => { say(stderr, redactor, &format!("chela supervisor: {why}")); return exit_for(token, SupervisorExit::Code(ExitCode::PolicyBlock)); }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use chela_context::ledger::{get, EventKind, NewTask, SystemClock, TaskStatus};
    use chela_context::store::ensure_schema;
    use chela_context::worker_result::{CostSummary, WORKER_RESULT_SCHEMA};
    use chela_context::WorkerStatus;
    use chela_kernel::capability::{Capabilities, Ceiling, Enforces, Granted, PolicyLevel};
    use chela_kernel::supervisor::SupervisorConfig;
    use chela_kernel::worker::{
        CadenceClock, Collected, FakeCadence, FakeDispatch, FakeWorker, Job, Liveness,
        NudgeOutcome, Worker, WorkerError, WorkerResult,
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

    impl CadenceClock for StepClock {
        fn now_ms(&self) -> u64 {
            self.0.fetch_add(400, Ordering::SeqCst)
        }
    }

    /// A cadence that advances 5 s on every read, so every active tick renews the lease.
    struct StepCadence(AtomicU64);

    impl CadenceClock for StepCadence {
        fn now_ms(&self) -> u64 {
            self.0.fetch_add(HB as u64, Ordering::SeqCst)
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

    /// Returns the scripted result on the first heartbeat after cancelling the run token.
    struct StopsOnCancel<W: Worker> {
        inner: W,
        token: CancellationToken,
        triggered: bool,
        result: Option<WorkerResult>,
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
            self.result
                .take()
                .map_or(Collected::AlreadyTaken, Collected::Result)
        }
    }

    /// A worker that locks the ledger (BEGIN IMMEDIATE) and cancels the token during its
    /// first dispatch, so the following ticks hit a persistent ledger error inside grace.
    struct LockAndCancel<W: Worker> {
        inner: W,
        path: PathBuf,
        token: CancellationToken,
        lock: Option<Connection>,
    }

    impl<W: Worker> Worker for LockAndCancel<W> {
        type Handle = W::Handle;

        fn kind(&self) -> &'static str {
            self.inner.kind()
        }

        fn enforces(&self) -> Enforces {
            self.inner.enforces()
        }

        fn dispatch(&mut self, job: &Job, grant: Granted) -> Result<Self::Handle, WorkerError> {
            let out = self.inner.dispatch(job, grant);
            let conn = Connection::open(&self.path).expect("lock connection");
            conn.busy_timeout(Duration::ZERO).expect("busy timeout");
            conn.execute_batch("BEGIN IMMEDIATE").expect("lock ledger");
            self.lock = Some(conn);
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

    fn ledger_events(db: &Connection, id: i64) -> Vec<chela_context::ledger::EventRow> {
        chela_context::ledger::events(db, id).expect("events")
    }

    fn no_secrets() -> SecretRedactor {
        SecretRedactor::new(&std::collections::HashMap::new())
    }

    #[allow(clippy::too_many_arguments)]
    fn call(
        options: &SupervisorCliOptions,
        path: &PathBuf,
        cwd: &str,
        ceiling: &Ceiling,
        worker: impl Worker,
        token: &CancellationToken,
        idle_clock: &dyn CadenceClock,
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
            &no_secrets(),
            &mut err,
        );
        (exit, err)
    }

    // ---- chela#266 --mail-to ----

    #[test]
    fn mail_to_parses_one_session_id() {
        let to = |line: &str| parse_line(line).map(|o| o.mail_to);
        assert_eq!(to("run"), Ok(None));
        assert_eq!(to("run --mail-to s-1:a.b_C"), Ok(Some("s-1:a.b_C".into())));
        let long = "a".repeat(128);
        assert_eq!(to(&format!("run --mail-to {long}")), Ok(Some(long.into())));
        for (line, want) in [
            ("run --mail-to", "--mail-to requires a value"),
            ("run --mail-to --once", "--mail-to requires a value"),
            ("run --mail-to a --mail-to b", "duplicate flag --mail-to"),
            (
                "run --mail-to a/b",
                "--mail-to must match [A-Za-z0-9._:-]{1,128}",
            ),
        ] {
            assert_eq!(to(line).unwrap_err(), want, "{line}");
        }
        assert!(to(&format!("run --mail-to {}", "a".repeat(129))).is_err());
    }

    /// The parser takes any argument, and the hook any stored result, on a 256 KiB stack: deep,
    /// short and random UTF-8 text neither panics nor ends the loop.
    #[test]
    fn mail_to_never_panics_on_a_small_stack() {
        let run = || {
            let mut seed = 0x2545_f491_4f6c_dd1du64;
            let mut next = || {
                seed ^= seed << 13;
                seed ^= seed >> 7;
                seed ^= seed << 17;
                seed
            };
            let mut texts = vec![
                String::new(),
                "{".into(),
                "[".repeat(100_000),
                r#"{"summary":"#.repeat(20_000),
                format!(
                    r#"{{"summary":"ok","x":{}1{}}}"#,
                    "[".repeat(50_000),
                    "]".repeat(50_000)
                ),
            ];
            let pick = b"{}[]\":,\\ summary-";
            for _ in 0..60 {
                let len = next() % 64;
                let text = (0..len).map(|_| match next() % 3 {
                    0 => char::from_u32((next() % 0x11_0000) as u32).unwrap_or('x'),
                    _ => char::from(pick[next() as usize % pick.len()]),
                });
                texts.push(text.collect());
            }
            let dir = tempfile::tempdir().unwrap();
            let (path, cwd) = (db_path(&dir, "small"), cwd_for(&dir));
            let mut db = open(&path);
            let q = "INSERT INTO sessions (id, created_at, updated_at, model, cwd) \
                     VALUES ('parent', 't', 't', 'm', ?1)";
            db.execute(q, [&cwd]).unwrap();
            let mut hook = MailHook {
                bridge: MailBridge::new("parent".into()),
                store: None,
                redactor: None,
            };
            let mut err = Vec::new();
            hook.before_loop(&mut db, &cwd, "w", &no_secrets(), &mut err, None)
                .unwrap();
            for (n, text) in texts.iter().enumerate() {
                let args = ["run", "--mail-to", text].map(String::from);
                let _ = SupervisorCliOptions::parse(&args);
                let q = "INSERT INTO ledger_tasks (cwd, queue, spec_json, status, created_ms, \
                         updated_ms) VALUES (?1, 'q', '{}', 'queued', 1, 1)";
                db.execute(q, [&cwd]).unwrap();
                let id = db.last_insert_rowid();
                let q = "INSERT INTO ledger_events (task_id, from_status, to_status, attempt, \
                         actor, at_ms, kind, dispatch_id, idempotency_key) VALUES (?1, 'queued', \
                         'queued', 0, 's', 1, 'dispatch_started', ?2, ?2)";
                db.execute(q, rusqlite::params![id, format!("d-{n}")])
                    .unwrap();
                let q = "UPDATE ledger_tasks SET status='done', attempt=1, result_json=?2 \
                         WHERE id=?1";
                db.execute(q, rusqlite::params![id, text]).unwrap();
                assert_eq!(hook.after_tick(&TickOutcome::Completed(id), &mut err), None);
            }
            let count = |db: &Connection| -> usize {
                let q = "SELECT COUNT(*) FROM mail_messages";
                db.query_row(q, [], |r| r.get::<_, i64>(0)).unwrap() as usize
            };
            assert_eq!(count(&db), texts.len());
            assert_eq!(String::from_utf8(err).unwrap(), "");
        };
        let thread = std::thread::Builder::new().stack_size(256 * 1024);
        thread.spawn(run).unwrap().join().unwrap();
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
                worker: WorkerChoice::InProcess,
                claude_bin: None,
                once: false,
                max_tasks: None,
                idle_exit_secs: None,
                poll_ms: 500,
                nudge_after_secs: None,
                nudge_max: None,
                gate: None,
                parallel: 1,
                mail_to: None,
                sandbox: None,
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
                worker: WorkerChoice::InProcess,
                claude_bin: None,
                once: true,
                max_tasks: Some(10),
                idle_exit_secs: Some(30),
                poll_ms: 250,
                nudge_after_secs: None,
                nudge_max: None,
                gate: None,
                parallel: 1,
                mail_to: None,
                sandbox: None,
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
        assert!(text.contains(&format!("task {id} finished")), "{text}");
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
            result: Some(result(WorkerStatus::Stopped, "interrupted", "")),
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
        assert_eq!((row.status, row.attempt), (TaskStatus::Queued, 0));
        assert!(
            text.contains(&format!("task {id} stopped; returned to queue")),
            "{text}"
        );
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
        assert!(text.contains(&format!("task {good} finished")), "{text}");
    }

    // ---- T9 ----

    #[test]
    fn f184_foreign_paid_ledger_error_refuses_admission() {
        let _lock = crate::tests::test_env_lock();
        let _confinement = crate::tests::EnvVarGuard::unset("CHELA_REQUIRE_CONFINEMENT");
        let _subagent = crate::tests::EnvVarGuard::unset(chela_kernel::capability::SUBAGENT_ENV);
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("config.json");
        let mut config = chela_kernel::ChelaConfig::defaults_in(dir.path());
        config
            .apply_file(&serde_json::json!({"paid_budget_usd_per_period": 1}), &path)
            .unwrap();
        assert!(
            config.paid_budget_ledger().is_err(),
            "no resolved host home"
        );
        let bin = dir.path().join("unused-claude");
        let options = parse_line("run --once").unwrap();
        let options = SupervisorCliOptions {
            claude_bin: Some(bin),
            worker: WorkerChoice::ExecClaude,
            ..options
        };
        let mut stderr = Vec::new();
        assert_eq!(
            run_exec_claude(
                &options,
                dir.path().to_str().unwrap(),
                Ok(config),
                &no_secrets(),
                b"deferred warning\n",
                &mut stderr,
                None,
                "exec-claude".into(),
                &mut NoHooks,
            ),
            SupervisorExit::Code(ExitCode::TaskFailed)
        );
        let stderr = String::from_utf8(stderr).unwrap();
        assert!(
            stderr.starts_with(
                "chela supervisor: exec-claude refused: unenforceable:foreign:run-budget ("
            ),
            "{stderr}"
        );
        assert_eq!(stderr.lines().count(), 1, "{stderr}");
    }

    #[test]
    fn f184_late_cancel_skips_idle_ledger_retry() {
        struct CancelOnError<'a>(&'a CancellationToken, Option<Instant>);
        impl Write for CancelOnError<'_> {
            fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
                if bytes
                    .windows(b"ledger error".len())
                    .any(|part| part == b"ledger error")
                {
                    self.0.cancel();
                    self.1 = Some(Instant::now());
                }
                Ok(bytes.len())
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }
        let dir = tempfile::tempdir().unwrap();
        let path = db_path(&dir, "late-cancel");
        let cwd = cwd_for(&dir);
        let locker = open(&path);
        locker.execute_batch("BEGIN IMMEDIATE").unwrap();
        let conn = Connection::open(&path).unwrap();
        conn.busy_timeout(Duration::ZERO).unwrap();
        let token = CancellationToken::new();
        let cadence = FakeCadence::new(0);
        let clock = StepClock(AtomicU64::new(0));
        let mut stderr = CancelOnError(&token, None);
        let exit = run_with(
            &parse_line("run --once").unwrap(),
            conn,
            &ceiling(),
            FakeWorker::new("fake"),
            cfg(&cwd, "q"),
            &cadence,
            &token,
            &clock,
            GRACE,
            &no_secrets(),
            &mut stderr,
        );
        assert_eq!(exit, SupervisorExit::Signal);
        let elapsed = stderr.1.expect("cancelled on ledger error").elapsed();
        assert!(
            elapsed < Duration::from_millis(BACKOFF_START_MS),
            "slept through idle retry: {elapsed:?}"
        );
    }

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
            &no_secrets(),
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

    // ---- T11 ----

    #[test]
    fn p4w_t11_cancel_active_once_exits_130() {
        let dir = tempfile::tempdir().unwrap();
        let path = db_path(&dir, "t11");
        let cwd = cwd_for(&dir);
        let id = {
            let mut conn = open(&path);
            submit(&mut conn, &cwd, "q", "{}", 3)
        };
        let ceiling = ceiling();
        let token = CancellationToken::new();
        let worker = StopsOnCancel {
            inner: FakeWorker::new("fake").script(FakeDispatch::result(&[], completed())),
            token: token.clone(),
            triggered: false,
            result: Some(result(WorkerStatus::Stopped, "interrupted", "")),
        };
        let clock = StepClock(AtomicU64::new(0));
        let (exit, err) = call(
            &parse_line("run --once").unwrap(),
            &path,
            &cwd,
            &ceiling,
            worker,
            &token,
            &clock,
            Duration::from_secs(1),
        );
        let text = String::from_utf8(err).unwrap();
        assert_eq!(exit, SupervisorExit::Signal, "{text}");
        let db = Connection::open(&path).unwrap();
        assert_eq!(get(&db, id).unwrap().unwrap().status, TaskStatus::Queued);
    }

    #[test]
    fn stop_preserves_independent_worker_outcomes() {
        for (status, reason, expected) in [
            (WorkerStatus::Completed, "done", TaskStatus::Done),
            (WorkerStatus::Failed, "interrupted", TaskStatus::Failed),
            (
                WorkerStatus::Stopped,
                "assistant_stopped",
                TaskStatus::Failed,
            ),
            (
                WorkerStatus::Blocked,
                "awaiting_approval:1",
                TaskStatus::Blocked,
            ),
        ] {
            let dir = tempfile::tempdir().unwrap();
            let path = db_path(&dir, "stop-outcome");
            let cwd = cwd_for(&dir);
            let id = submit(&mut open(&path), &cwd, "q", "{}", 1);
            let token = CancellationToken::new();
            let worker = StopsOnCancel {
                inner: FakeWorker::new("fake").script(FakeDispatch::result(&[], completed())),
                token: token.clone(),
                triggered: false,
                result: Some(result(status, reason, "")),
            };
            let (exit, err) = call(
                &parse_line("run").unwrap(),
                &path,
                &cwd,
                &ceiling(),
                worker,
                &token,
                &StepClock(AtomicU64::new(0)),
                Duration::from_secs(5),
            );
            assert_eq!(
                exit,
                SupervisorExit::Signal,
                "{}",
                String::from_utf8_lossy(&err)
            );
            let row = get(&open(&path), id).unwrap().unwrap();
            assert_eq!((row.status, row.attempt), (expected, 1), "{row:?}");
        }
    }

    // ---- T13 ----

    #[cfg(unix)]
    #[test]
    fn p4w_cwd_canonicalized_and_applied_before_context() {
        let dir = tempfile::tempdir().unwrap();
        let work = dir.path().join("work");
        std::fs::create_dir_all(&work).unwrap();
        let link = dir.path().join("link");
        std::os::unix::fs::symlink(&work, &link).unwrap();
        let canonical = chela_context::ledger::canonical_cwd(&work)
            .unwrap()
            .as_str()
            .to_owned();
        let calls = std::cell::RefCell::new(Vec::new());
        let got = resolve_run_cwd_with(
            Some(link.to_str().unwrap()),
            || unreachable!("requested dir is used"),
            |dir| {
                calls.borrow_mut().push(format!("chdir {dir}"));
                Ok(())
            },
            || {
                calls.borrow_mut().push("pin".to_string());
                Ok(true)
            },
        )
        .unwrap();
        assert_eq!(got, canonical);
        assert_eq!(
            calls.borrow().as_slice(),
            [format!("chdir {canonical}"), "pin".to_string()]
        );
        let src = include_str!("supervisor_cli.rs");
        let run = src
            .split("pub(crate) fn run_hooked(")
            .nth(1)
            .expect("run_hooked")
            .split("\n}\n")
            .next()
            .unwrap();
        let apply = run
            .find("resolve_run_cwd")
            .expect("run canonicalizes and applies --cwd");
        let context = run.find("supervisor_subagent_context").expect("context");
        assert!(
            apply < context,
            "the cwd is applied before the context build"
        );
    }

    // ---- T14 ----

    #[test]
    fn p4w_stderr_lines_are_redacted() {
        let redactor = no_secrets();
        let mut out = Vec::new();
        let secret = format!("ghp_{}", "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8");
        say(
            &mut out,
            &redactor,
            &format!("chela supervisor: credential {secret} rejected"),
        );
        let text = String::from_utf8(out).unwrap();
        assert!(!text.contains(&secret), "raw secret leaked: {text}");
        assert!(text.contains("REDACTED"), "not redacted: {text}");
    }

    // ---- T12 ----

    #[test]
    fn p4w_t12_ledger_error_backoff_in_grace() {
        let dir = tempfile::tempdir().unwrap();
        let path = db_path(&dir, "t12");
        let cwd = cwd_for(&dir);
        {
            let mut conn = open(&path);
            submit(&mut conn, &cwd, "q", "{}", 3);
        }
        let ceiling = ceiling();
        let token = CancellationToken::new();
        let worker = LockAndCancel {
            inner: FakeWorker::new("fake")
                .script(FakeDispatch::result(&alive_liveness(), completed())),
            path: path.clone(),
            token: token.clone(),
            lock: None,
        };
        let conn = Connection::open(&path).unwrap();
        conn.busy_timeout(Duration::from_millis(1)).unwrap();
        let cadence = StepCadence(AtomicU64::new(0));
        let clock = StepClock(AtomicU64::new(0));
        let mut err: Vec<u8> = Vec::new();
        let started = Instant::now();
        let grace = Duration::from_millis(500);
        let exit = run_with(
            &parse_line("run --poll-ms 50").unwrap(),
            conn,
            &ceiling,
            worker,
            cfg(&cwd, "q"),
            &cadence,
            &token,
            &clock,
            grace,
            &no_secrets(),
            &mut err,
        );
        let elapsed = started.elapsed();
        let text = String::from_utf8(err).unwrap();
        assert_eq!(exit, SupervisorExit::Signal, "{text}");
        let errors = text.lines().filter(|l| l.contains("ledger error")).count();
        assert!(
            (1..=6).contains(&errors),
            "backoff applies in grace: {errors} error line(s) in {elapsed:?}: {text}"
        );
        assert!(
            elapsed >= Duration::from_millis(100),
            "slept between errors: {elapsed:?}"
        );
    }

    // ---- P6-e2a T5: nudge flag parsing ----

    #[test]
    fn p6e2a_t5_nudge_flags_parse_pair_and_ranges() {
        let o = parse_line("run --nudge-after-secs 30 --nudge-max 2").unwrap();
        assert_eq!((o.nudge_after_secs, o.nudge_max), (Some(30), Some(2)));
        assert_eq!(
            parse_line("run --nudge-after-secs 1 --nudge-max 1")
                .unwrap()
                .nudge_max,
            Some(1)
        );
        assert_eq!(
            parse_line("run --nudge-after-secs 86400 --nudge-max 100")
                .unwrap()
                .nudge_after_secs,
            Some(86_400)
        );
        for line in [
            "run --nudge-after-secs 30",
            "run --nudge-max 2",
            "run --nudge-after-secs 0 --nudge-max 1",
            "run --nudge-after-secs 86401 --nudge-max 1",
            "run --nudge-after-secs x --nudge-max 1",
            "run --nudge-after-secs 1 --nudge-max 0",
            "run --nudge-after-secs 1 --nudge-max 101",
            "run --nudge-after-secs 1 --nudge-max x",
            "run --nudge-after-secs 1 --nudge-max 1 --nudge-max 2",
            "run --nudge-after-secs 1 --nudge-after-secs 2 --nudge-max 1",
        ] {
            assert!(parse_line(line).is_err(), "{line}");
        }
        for line in ["run --nudge-after-secs 30", "run --nudge-max 2"] {
            assert!(
                parse_line(line)
                    .unwrap_err()
                    .contains("must be given together"),
                "{line}"
            );
        }
        assert!(
            parse_line("run --nudge-after-secs 1 --nudge-max 1 --nudge-max 2")
                .unwrap_err()
                .contains("duplicate flag --nudge-max")
        );
        assert!(
            parse_line("run --nudge-after-secs 1 --nudge-after-secs 2 --nudge-max 1")
                .unwrap_err()
                .contains("duplicate flag --nudge-after-secs")
        );
        // A bad supervisor flag is a usage error (exit 2): main maps the parse error to
        // `ExitCode::PolicyBlock` (2); the pair check returns the same `Err(String)`.
        assert_eq!(ExitCode::PolicyBlock.code(), 2);
    }

    /// A cadence that advances 300 ms per read: a 1 s stall fires without hitting the
    /// 5 s heartbeat renewal, so nudges are not pre-empted by `Renewed`.
    struct StepMs(AtomicU64);

    impl CadenceClock for StepMs {
        fn now_ms(&self) -> u64 {
            self.0.fetch_add(300, Ordering::SeqCst)
        }
    }

    fn nudge_payloads(db: &Connection, id: i64) -> Vec<serde_json::Value> {
        chela_context::ledger::events_of_kind(db, id, EventKind::Nudge)
            .expect("nudge events")
            .into_iter()
            .map(|r| serde_json::from_str(&r.payload_json).expect("nudge payload json"))
            .collect()
    }

    fn run_nudge_script(
        tag: &str,
        flags: &str,
        worker: FakeWorker,
    ) -> (SupervisorExit, String, i64, PathBuf, tempfile::TempDir) {
        let dir = tempfile::tempdir().unwrap();
        let path = db_path(&dir, tag);
        let cwd = cwd_for(&dir);
        let id = {
            let mut conn = open(&path);
            submit(&mut conn, &cwd, "q", "{}", 3)
        };
        let ceiling = ceiling();
        let conn = Connection::open(&path).unwrap();
        let cadence = StepMs(AtomicU64::new(0));
        let token = CancellationToken::new();
        let idle_clock = StepClock(AtomicU64::new(0));
        let mut err: Vec<u8> = Vec::new();
        let options = parse_line(&format!("run --once {flags}")).unwrap();
        let exit = run_with(
            &options,
            conn,
            &ceiling,
            worker,
            cfg(&cwd, "q"),
            &cadence,
            &token,
            &idle_clock,
            GRACE,
            &no_secrets(),
            &mut err,
        );
        (exit, String::from_utf8(err).unwrap(), id, path, dir)
    }

    fn stalled(n: usize) -> Vec<Liveness> {
        vec![Liveness::Alive { progressed: false }; n]
    }

    // ---- P6-e2a T6 ----

    #[test]
    fn p6e2a_t6_nudge_flags_record_and_log_m_unsupported_nudges() {
        let worker = FakeWorker::new("fake").script(FakeDispatch::result(&stalled(8), completed()));
        let (exit, text, id, path, _dir) =
            run_nudge_script("p6e2a-t6", "--nudge-after-secs 1 --nudge-max 2", worker);
        assert_eq!(exit, SupervisorExit::Code(ExitCode::Clean), "{text}");
        let db = Connection::open(&path).unwrap();
        let events = nudge_payloads(&db, id);
        assert_eq!(events.len(), 2, "ledger has M nudge events: {text}");
        for (i, payload) in events.iter().enumerate() {
            let n = u64::try_from(i + 1).unwrap();
            assert_eq!(payload["n"], serde_json::json!(n), "{payload}");
            assert_eq!(
                payload["outcome"],
                serde_json::json!("unsupported"),
                "{payload}"
            );
        }
        let lines: Vec<&str> = text.lines().filter(|l| l.contains(" nudged ")).collect();
        assert_eq!(lines.len(), 2, "stderr has M nudge lines: {text}");
        for (k, line) in lines.iter().enumerate() {
            let want = format!(
                "[chela] supervisor: task {id} nudged (n={}, outcome=unsupported)",
                k + 1
            );
            assert_eq!(*line, want, "{text}");
        }
        assert!(text.contains(&format!("task {id} finished")), "{text}");
    }

    // ---- P6-e2a T7 ----

    #[test]
    fn p6e2a_t7_no_flags_no_nudge_events_or_lines() {
        let worker = FakeWorker::new("fake").script(FakeDispatch::result(&stalled(8), completed()));
        let (exit, text, id, path, _dir) = run_nudge_script("p6e2a-t7", "", worker);
        assert_eq!(exit, SupervisorExit::Code(ExitCode::Clean), "{text}");
        let db = Connection::open(&path).unwrap();
        assert!(
            nudge_payloads(&db, id).is_empty(),
            "no nudge events without flags"
        );
        assert!(
            !text.contains("nudged"),
            "no nudge line without flags: {text}"
        );
        // Without a nudge policy, only the finished line is printed.
        assert_eq!(text, format!("[chela] supervisor: task {id} finished\n"));
    }

    // ---- P6-e2a T8 ----

    #[test]
    fn p6e2a_t8_failed_nudge_logs_token_only_no_worker_text() {
        let secret = "sk-ant-SECRET free text";
        let worker = FakeWorker::new("fake")
            .with_nudge_outcome(NudgeOutcome::Failed(secret.to_owned()))
            .script(FakeDispatch::result(&stalled(4), completed()));
        let (exit, text, id, path, _dir) =
            run_nudge_script("p6e2a-t8", "--nudge-after-secs 1 --nudge-max 1", worker);
        assert_eq!(exit, SupervisorExit::Code(ExitCode::Clean), "{text}");
        assert!(
            text.contains(&format!(
                "[chela] supervisor: task {id} nudged (n=1, outcome=failed)"
            )),
            "{text}"
        );
        assert!(!text.contains("outcome=failed("), "token only: {text}");
        assert!(!text.contains("SECRET"), "secret in stderr: {text}");
        assert!(!text.contains("free text"), "worker text in stderr: {text}");
        let db = Connection::open(&path).unwrap();
        let events =
            chela_context::ledger::events_of_kind(&db, id, EventKind::Nudge).expect("nudge events");
        assert_eq!(events.len(), 1, "one nudge event");
        assert_eq!(
            serde_json::from_str::<serde_json::Value>(&events[0].payload_json).unwrap()["outcome"],
            serde_json::json!("failed")
        );
        assert!(!events[0].payload_json.contains("SECRET"));
        assert!(!events[0].payload_json.contains("free text"));
        let row: String = db
            .query_row(
                "SELECT payload_json FROM ledger_events WHERE task_id=?1 AND kind='nudge'",
                [id],
                |r| r.get(0),
            )
            .expect("nudge row payload");
        assert!(
            !row.contains("SECRET") && !row.contains("free text"),
            "{row}"
        );
        drop(db);
        let raw = std::fs::read(&path).expect("read db file");
        let needle_secret = b"SECRET";
        let needle_text = b"free text";
        assert!(
            !raw.windows(needle_secret.len()).any(|w| w == needle_secret),
            "secret found in the DB file bytes"
        );
        assert!(
            !raw.windows(needle_text.len()).any(|w| w == needle_text),
            "worker text found in the DB file bytes"
        );
    }

    // ---- P6-e2a T10: a nudge on a lease-renewal tick is logged once ----

    /// A cadence that advances 1 s per read: four `progressed` probes keep the stall
    /// window fresh until the fifth tick, where the 1 s nudge and the 5 s heartbeat
    /// renewal fall due together.
    struct StepSec(AtomicU64);

    impl CadenceClock for StepSec {
        fn now_ms(&self) -> u64 {
            self.0.fetch_add(1_000, Ordering::SeqCst)
        }
    }

    #[test]
    fn p6e2a_t10_nudge_on_renewal_tick_logs_and_records_once() {
        let dir = tempfile::tempdir().unwrap();
        let path = db_path(&dir, "p6e2a-t10");
        let cwd = cwd_for(&dir);
        let id = {
            let mut conn = open(&path);
            submit(&mut conn, &cwd, "q", "{}", 3)
        };
        let worker = FakeWorker::new("fake").script(FakeDispatch::result(
            &[
                Liveness::Alive { progressed: true },
                Liveness::Alive { progressed: true },
                Liveness::Alive { progressed: true },
                Liveness::Alive { progressed: true },
                Liveness::Alive { progressed: false },
            ],
            completed(),
        ));
        let conn = Connection::open(&path).unwrap();
        let cadence = StepSec(AtomicU64::new(0));
        let idle_clock = StepClock(AtomicU64::new(0));
        let token = CancellationToken::new();
        let mut err: Vec<u8> = Vec::new();
        let exit = run_with(
            &parse_line("run --once --nudge-after-secs 1 --nudge-max 1").unwrap(),
            conn,
            &ceiling(),
            worker,
            cfg(&cwd, "q"),
            &cadence,
            &token,
            &idle_clock,
            GRACE,
            &no_secrets(),
            &mut err,
        );
        let text = String::from_utf8(err).unwrap();
        assert_eq!(exit, SupervisorExit::Code(ExitCode::Clean), "{text}");
        let db = Connection::open(&path).unwrap();
        let events = nudge_payloads(&db, id);
        assert_eq!(events.len(), 1, "one nudge ledger event: {text}");
        assert_eq!(events[0]["n"], serde_json::json!(1));
        assert_eq!(events[0]["outcome"], serde_json::json!("unsupported"));
        let lines: Vec<&str> = text.lines().filter(|l| l.contains(" nudged ")).collect();
        assert_eq!(
            lines.len(),
            1,
            "the renewal-tick nudge is logged once: {text}"
        );
        assert_eq!(
            lines[0],
            format!("[chela] supervisor: task {id} nudged (n=1, outcome=unsupported)"),
            "{text}"
        );
        assert!(text.contains(&format!("task {id} finished")), "{text}");
    }

    // ---- P4-c3 (#196): --worker / --claude-bin parsing ----

    fn existing_bin(dir: &tempfile::TempDir) -> String {
        let bin = dir.path().join("claude");
        std::fs::write(&bin, "#!/bin/sh\nexit 0\n").unwrap();
        use std::os::unix::fs::PermissionsExt;
        for (path, mode) in [(dir.path(), 0o755), (bin.as_path(), 0o755)] {
            std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).unwrap();
        }
        bin.to_str().unwrap().to_owned()
    }

    #[test]
    fn p4c3_parse_worker_and_claude_bin() {
        let dir = tempfile::tempdir().unwrap();
        let bin = existing_bin(&dir);
        let inproc = parse_line("run --worker in-process").unwrap();
        assert_eq!(
            (inproc.worker, inproc.claude_bin),
            (WorkerChoice::InProcess, None)
        );
        let exec = parse_line(&format!("run --worker exec-claude --claude-bin {bin}")).unwrap();
        assert_eq!(exec.worker, WorkerChoice::ExecClaude);
        // parse_bin returns the canonical path (macOS /var -> /private/var).
        let canonical = std::fs::canonicalize(&bin).unwrap();
        assert_eq!(exec.claude_bin.as_deref(), Some(canonical.as_path()));
        assert_eq!(
            parse_line("run --worker bogus").unwrap().worker,
            WorkerChoice::Named("bogus".into())
        );
        for (line, want) in [
            (
                "run --worker exec-claude",
                "--worker exec-claude requires --claude-bin",
            ),
            (
                "run --worker exec-claude --claude-bin relative/claude",
                "--claude-bin must be an absolute path",
            ),
            (
                "run --worker exec-claude --claude-bin /nonexistent/p4c3-claude",
                "--claude-bin must be an existing file",
            ),
            (
                "run --worker exec-claude --claude-bin /tmp",
                "--claude-bin must be an existing file",
            ),
            (
                "run --worker exec-claude --claude-bin",
                "--claude-bin requires a value",
            ),
            ("run --worker", "--worker requires a value"),
        ] {
            let err = parse_line(line).unwrap_err();
            assert!(err.contains(want), "{line}: {err}");
        }
        // T5: an absolute, existing --claude-bin needs --worker exec-claude.
        for line in [
            format!("run --claude-bin {bin}"),
            format!("run --worker in-process --claude-bin {bin}"),
        ] {
            let err = parse_line(&line).unwrap_err();
            assert!(
                err.contains("--claude-bin requires --worker exec-claude"),
                "{line}: {err}"
            );
        }
        assert!(parse_line(&format!(
            "run --worker exec-claude --worker in-process --claude-bin {bin}"
        ))
        .unwrap_err()
        .contains("duplicate flag --worker"));
        assert!(parse_line(&format!(
            "run --worker exec-claude --claude-bin {bin} --claude-bin {bin}"
        ))
        .unwrap_err()
        .contains("duplicate flag --claude-bin"));
        let missing = dir.path().join("gone");
        let err = parse_line(&format!(
            "run --worker exec-claude --claude-bin {}",
            missing.display()
        ))
        .unwrap_err();
        assert!(err.contains("--claude-bin"), "{err}");
        assert!(!err.contains("gone"), "the path value is not echoed: {err}");
    }

    // ---- chela#355: the supervisor / orchestrate loop end stands the watchdog down ----

    /// Sleeps in `dispatch` (a turn stuck in work), notes whether the orderly flag was already
    /// set when the work ends, then cancels the session token like a signal would.
    struct StuckThenCancel {
        inner: FakeWorker,
        token: CancellationToken,
        work: Duration,
        flag: Arc<AtomicBool>,
        flag_when_work_ended: Arc<AtomicBool>,
    }

    impl Worker for StuckThenCancel {
        type Handle = <FakeWorker as Worker>::Handle;

        fn kind(&self) -> &'static str {
            self.inner.kind()
        }

        fn enforces(&self) -> Enforces {
            self.inner.enforces()
        }

        fn dispatch(&mut self, job: &Job, grant: Granted) -> Result<Self::Handle, WorkerError> {
            std::thread::sleep(self.work);
            self.flag_when_work_ended
                .store(self.flag.load(Ordering::SeqCst), Ordering::SeqCst);
            self.token.cancel();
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

    /// One supervisor run (`call`) with a stalled-stderr watchdog armed at `grace`, as
    /// `SignalThread` arms it after a stalled first-signal line. Returns the loop exit, the
    /// flag as the work ended, and the receiver the forced exit reports on.
    fn armed_run(
        work: Duration,
        grace: Duration,
    ) -> (
        SupervisorExit,
        SignalHandle,
        Arc<AtomicBool>,
        bool,
        std::sync::mpsc::Receiver<libc::c_int>,
    ) {
        let dir = tempfile::tempdir().unwrap();
        let path = db_path(&dir, "f355");
        let cwd = cwd_for(&dir);
        {
            let mut conn = open(&path);
            submit(&mut conn, &cwd, "q", "{}", 3);
        }
        let flag = Arc::new(AtomicBool::new(false));
        let (sender, receiver) = std::sync::mpsc::channel();
        let watched = flag.clone();
        assert!(crate::interactive_signals::spawn_stalled_stderr_exit(
            grace,
            Duration::from_secs(30),
            libc::SIGTERM,
            move || watched.load(Ordering::SeqCst),
            move |code| {
                let _ = sender.send(code);
            },
        ));
        let token = CancellationToken::new();
        let seen = Arc::new(AtomicBool::new(true));
        let worker = StuckThenCancel {
            inner: FakeWorker::new("fake").script(FakeDispatch::result(&[], completed())),
            token: token.clone(),
            work,
            flag: flag.clone(),
            flag_when_work_ended: seen.clone(),
        };
        let clock = StepClock(AtomicU64::new(0));
        let (exit, _) = call(
            &parse_line("run --once").unwrap(),
            &path,
            &cwd,
            &ceiling(),
            worker,
            &token,
            &clock,
            GRACE,
        );
        let early = seen.load(Ordering::SeqCst);
        (exit, SignalHandle { thread: None }, flag, early, receiver)
    }

    /// An orderly supervisor exit stands the watchdog down: the loop ends inside the grace,
    /// the teardown after it outlasts the grace, and the exit is neither forced nor
    /// changed. Fails when the loop end does not mark the shutdown.
    #[test]
    fn f355_an_orderly_loop_end_stands_the_watchdog_down() {
        let (exit, signals, flag, early, receiver) =
            armed_run(Duration::ZERO, Duration::from_secs(1));
        assert!(!early, "the flag is not set while the loop works");
        let mark = flag.clone();
        let kept = signals.finish_with(exit, move || mark.store(true, Ordering::SeqCst));
        assert_eq!(kept, SupervisorExit::Signal, "the exit is kept");
        assert!(
            flag.load(Ordering::SeqCst),
            "the loop end marks the shutdown"
        );
        assert!(
            receiver.recv_timeout(Duration::from_millis(1500)).is_err(),
            "a teardown slower than the grace must not be forced"
        );
    }

    /// A loop stuck inside a turn past the grace is still forced: the flag is set only once
    /// the work ends, never before.
    #[test]
    fn f355_a_loop_stuck_in_work_is_still_forced() {
        let (_, _, flag, early, receiver) =
            armed_run(Duration::from_millis(500), Duration::from_millis(100));
        assert!(!early, "the flag stayed unset until the work ended");
        assert!(!flag.load(Ordering::SeqCst));
        assert_eq!(
            receiver
                .try_recv()
                .expect("forced while the loop was stuck"),
            128 + libc::SIGTERM
        );
    }

    /// Both production arm sites (`run_hooked`, which orchestrate also uses, and
    /// `run_exec_claude`) end through `finish`, which is the only caller of the mark.
    #[test]
    fn f355_every_supervisor_arm_site_ends_through_finish() {
        let src = include_str!("supervisor_cli.rs");
        let prod = src.split("#[cfg(test)]\nmod tests").next().unwrap();
        assert_eq!(prod.matches("SignalHandle::install(").count(), 2);
        assert_eq!(prod.matches("signals.finish(exit)").count(), 2);
        assert_eq!(
            prod.matches("crate::interactive_signals::mark_orderly_shutdown")
                .count(),
            1
        );
        assert!(!prod.contains("signals.signal_exit()"));
    }
}
