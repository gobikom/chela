//! chela#651 (session mode) / chela#827 PR-A (plain `--interactive`): the
//! terminal-signal machinery shared by both REPL loops.
//!
//! [`terminal_sigset`], [`prepare_process_signals`], [`TerminalGuard`],
//! [`collect_signals`] and [`SignalThread`] moved here unchanged from
//! `session_mode.rs` (Task 1) — session mode's behaviour and its existing
//! tests stay byte-identical (AC-A9). Plain mode needs a different policy
//! (the first SIGINT only cancels the running turn; the REPL stays alive),
//! so it is built on the same primitives as a separate collector,
//! [`spawn_plain_signal_thread`], instead of reusing [`SignalThread`]'s
//! "any first terminal signal ends the session" rule.

use std::sync::atomic::{AtomicBool, AtomicI32, Ordering};
use std::sync::{Arc, Mutex, Weak};
use std::time::{Duration, Instant};

use chela_kernel::interrupt::CancellationToken;
use chela_transport::text::TextRenderer;
use chela_transport::{EndReason, Event, ExitCode, StreamEmitter};

/// Collect all four terminal signals, including Ctrl-\ (SIGQUIT), so their default
/// actions do not bypass cleanup of isolated child process groups.
pub(crate) fn terminal_sigset() -> Result<libc::sigset_t, String> {
    terminal_sigset_with_ignores(false)
}

fn terminal_sigset_with_ignores(preserve_ignored: bool) -> Result<libc::sigset_t, String> {
    // SAFETY: signal-set operations and a read-only disposition query.
    unsafe {
        let mut set: libc::sigset_t = std::mem::zeroed();
        if libc::sigemptyset(&mut set) != 0 {
            return Err("sigemptyset failed".to_string());
        }
        for signal in [libc::SIGTERM, libc::SIGINT, libc::SIGHUP, libc::SIGQUIT] {
            if preserve_ignored {
                let mut action = std::mem::zeroed::<libc::sigaction>();
                if libc::sigaction(signal, std::ptr::null(), &mut action) != 0 {
                    return Err(std::io::Error::last_os_error().to_string());
                }
                if action.sa_sigaction == libc::SIG_IGN {
                    continue;
                }
            }
            if libc::sigaddset(&mut set, signal) != 0 {
                return Err("sigaddset failed".to_string());
            }
        }
        Ok(set)
    }
}

// A normal exit or the deadline watchdog must not cut a signal sweep short.
pub(crate) fn one_shot_exit() -> std::sync::MutexGuard<'static, ()> {
    static EXIT: Mutex<()> = Mutex::new(());
    EXIT.lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

const EXIT_GRACE: Duration = Duration::from_secs(2);

pub(crate) fn sweep_on_exit() {
    let (failures, _gate) = chela_rpc::sweep_for_exit(EXIT_GRACE);
    chela_policy::process_registry::report_sweep_failures(&failures);
}

/// chela#705: the one-shot emitter, so the signal thread can write the terminal
/// `process_end` event; and when the one-shot began, for its duration.
static ONE_SHOT_EMITTER: Mutex<Option<StreamEmitter>> = Mutex::new(None);
static ONE_SHOT_STARTED: std::sync::OnceLock<Instant> = std::sync::OnceLock::new();
/// The one-shot's usage and cost, for the same event.
static ONE_SHOT_SPEND: std::sync::OnceLock<crate::UsageLedger> = std::sync::OnceLock::new();
/// Bound on writing `process_end` at a signal: a stalled reader never holds the exit.
const SIGNAL_TERMINAL_WAIT: Duration = Duration::from_millis(200);

/// Install the emitter a signal-ended one-shot writes its last event through.
pub(crate) fn install_one_shot_terminal(emitter: StreamEmitter) {
    *ONE_SHOT_EMITTER.lock().unwrap_or_else(|p| p.into_inner()) = Some(emitter);
}

pub(crate) fn install_one_shot_spend(ledger: crate::UsageLedger) {
    let _ = ONE_SHOT_SPEND.set(ledger);
}

/// Write `process_end` for a one-shot ended by `signal`, at most once and bounded.
fn emit_one_shot_signal_terminal(signal: libc::c_int) {
    let emitter = ONE_SHOT_EMITTER
        .lock()
        .unwrap_or_else(|p| p.into_inner())
        .clone();
    let Some(emitter) = emitter else {
        return;
    };
    let started = *ONE_SHOT_STARTED.get_or_init(Instant::now);
    emit_signal_terminal(&emitter, started, 128 + signal, 0, ONE_SHOT_SPEND.get());
}

fn emit_signal_terminal(
    emitter: &StreamEmitter,
    started: Instant,
    exit_code: libc::c_int,
    tasks_completed: u32,
    spend: Option<&crate::UsageLedger>,
) {
    let (usage, total_cost_usd) = spend.map_or((None, None), crate::UsageLedger::try_process);
    let event = Event::ProcessEnd {
        tasks_completed,
        total_cost_usd,
        duration_secs: started.elapsed().as_secs_f64(),
        exit_code,
        reason: Some(EndReason::Signal),
        usage,
    };
    let _ = emitter.emit_signal_terminal(&event, SIGNAL_TERMINAL_WAIT);
}

fn one_shot_sigset() -> Result<libc::sigset_t, String> {
    terminal_sigset_with_ignores(true)
}

fn one_shot_grace(subagent: bool) -> Duration {
    Duration::from_secs(if subagent { 1 } else { 3 })
}

pub(crate) fn watch_one_shot(subagent: bool) -> Result<(), String> {
    let _ = ONE_SHOT_STARTED.get_or_init(Instant::now);
    let set = one_shot_sigset()?;
    let mut mask = set;
    if subagent {
        // SAFETY: the mask is initialized and the signal is valid.
        unsafe { libc::sigaddset(&mut mask, chela_policy::process_registry::FAST_EXIT_SIGNAL) };
    }
    let mut old = std::mem::MaybeUninit::uninit();
    // SAFETY: mask operations touch only the calling thread and local sets.
    let rc = unsafe { libc::pthread_sigmask(libc::SIG_BLOCK, &mask, old.as_mut_ptr()) };
    if rc != 0 {
        return Err(std::io::Error::from_raw_os_error(rc).to_string());
    }
    if subagent {
        watch_fast_exit(fast_exit_sigset())?;
    }
    // SAFETY: set was initialized above. Do not start a waiter for an empty set.
    if ![libc::SIGTERM, libc::SIGINT, libc::SIGHUP, libc::SIGQUIT]
        .into_iter()
        .any(|sig| unsafe { libc::sigismember(&set, sig) == 1 })
    {
        return Ok(());
    }
    std::thread::Builder::new()
        .name("chela-one-shot-signals".into())
        .spawn(move || {
            let Some(sig) = wait_one_shot_signal(&set) else {
                return;
            };
            let _exit = one_shot_exit();
            // Beside the sweep, not before it: a slow reader must not delay the sweep.
            let (done, told) = std::sync::mpsc::channel();
            let _ = std::thread::Builder::new()
                .name("chela-signal-end".into())
                .spawn(move || {
                    emit_one_shot_signal_terminal(sig);
                    let _ = done.send(());
                });
            let (failures, _spawn_gate) = chela_rpc::sweep_for_exit(one_shot_grace(subagent));
            chela_policy::process_registry::report_sweep_failures(&failures);
            let _ = told.recv_timeout(SIGNAL_TERMINAL_WAIT);
            // SAFETY: re-deliver the original signal to this thread with its default action.
            unsafe {
                let mut one = std::mem::zeroed();
                libc::sigemptyset(&mut one);
                libc::sigaddset(&mut one, sig);
                libc::signal(sig, libc::SIG_DFL);
                libc::pthread_sigmask(libc::SIG_UNBLOCK, &one, std::ptr::null_mut());
                libc::raise(sig);
                libc::_exit(128 + sig);
            }
        })
        .map(drop)
        .map_err(|error| {
            // SAFETY: the successful mask change initialized `old`.
            unsafe { libc::pthread_sigmask(libc::SIG_SETMASK, old.as_ptr(), std::ptr::null_mut()) };
            format!("cannot start the signal thread: {error}")
        })
}

fn wait_one_shot_signal(set: &libc::sigset_t) -> Option<libc::c_int> {
    let mut sig = 0;
    loop {
        // SAFETY: sigwait reads the blocked set and writes the received signal.
        match unsafe { libc::sigwait(set, &mut sig) } {
            0 => return Some(sig),
            libc::EINTR => continue,
            _ => return None,
        }
    }
}

fn fast_exit_sigset() -> libc::sigset_t {
    let sig = chela_policy::process_registry::FAST_EXIT_SIGNAL;
    // SAFETY: initialize the set and use a valid signal number.
    unsafe {
        let mut set = std::mem::zeroed();
        libc::sigemptyset(&mut set);
        libc::sigaddset(&mut set, sig);
        set
    }
}

// A regular sweep can finish first; the fast sweep must not queue on the exit lock.
fn watch_fast_exit(set: libc::sigset_t) -> Result<(), String> {
    // SAFETY: the signal is already blocked. Do not inherit an ignored disposition.
    unsafe {
        libc::signal(
            chela_policy::process_registry::FAST_EXIT_SIGNAL,
            libc::SIG_DFL,
        )
    };
    std::thread::Builder::new()
        .name("chela-fast-exit".into())
        .spawn(move || {
            if wait_one_shot_signal(&set).is_some() {
                chela_policy::process_registry::fast_sweep_for_exit(exit_by_fast_signal);
            }
        })
        .map(drop)
        .map_err(|error| format!("cannot start the fast exit thread: {error}"))
}

fn exit_by_fast_signal() -> ! {
    let sig = chela_policy::process_registry::FAST_EXIT_SIGNAL;
    // SAFETY: restore the default and deliver to this thread, not another waiter.
    unsafe {
        libc::signal(sig, libc::SIG_DFL);
        libc::pthread_sigmask(libc::SIG_UNBLOCK, &fast_exit_sigset(), std::ptr::null_mut());
        libc::raise(sig);
        libc::_exit(128 + sig);
    }
}

/// Process setup, run in `main`'s thread before any other thread exists:
/// SIGXFSZ ignored (an over-limit spool write returns EFBIG and takes the
/// fail-closed path instead of killing the process), and the terminal
/// signals blocked so every later thread — and a forked child — inherits
/// the block; a signal sent before the collector starts stays pending until
/// it does.
pub(crate) fn prepare_process_signals() -> Result<(), String> {
    let set = terminal_sigset()?;
    // SAFETY: called once on the main thread before any thread is spawned.
    unsafe {
        libc::signal(libc::SIGXFSZ, libc::SIG_IGN);
        if libc::pthread_sigmask(libc::SIG_BLOCK, &set, std::ptr::null_mut()) != 0 {
            return Err("pthread_sigmask failed".to_string());
        }
    }
    Ok(())
}

/// The ordering rule for every session-ending cancel (`end`, a terminal
/// signal, the spool latch): PUBLISH the sticky terminal flag first, THEN
/// cancel the token. The supervisor re-arms the token with `reset()` and then
/// re-checks the flags, so a cancel it erased was always preceded by a flag
/// it will see. (`end` halts the demux before `interrupt_now`; the spool latch
/// sets `spool_failed` before its hook; this guard does it for the signal
/// thread, on any exit of that thread.)
pub(crate) struct TerminalGuard<F: Fn()> {
    pub(crate) flag: Arc<AtomicBool>,
    pub(crate) cancel: F,
}

impl<F: Fn()> Drop for TerminalGuard<F> {
    fn drop(&mut self) {
        self.flag.store(true, Ordering::SeqCst);
        (self.cancel)();
    }
}

/// The signal thread's loop, generic over the wait and the exit so a test can
/// drive it. The FIRST terminal signal ends the session: the guard publishes
/// `exited` and cancels the turn, and the supervisor winds down. The thread
/// keeps collecting (chela#651 P1a-int): a SECOND terminal signal exits the
/// process at once with `128 + signal`, without waiting for the running turn —
/// the escape from a turn the first signal could not stop. A sigwait error
/// ends the loop; the guard's drop then reports a dead signal thread.
#[cfg(test)]
pub(crate) fn collect_signals<F: Fn()>(
    guard: TerminalGuard<F>,
    seen: &AtomicI32,
    wait: impl FnMut() -> Result<libc::c_int, libc::c_int>,
    exit: impl Fn(libc::c_int),
) {
    collect_signals_with(guard, seen, wait, exit, |_| {});
}

/// [`collect_signals`] with `on_stalled`: called with the signal when the first-signal line
/// stalled past its bound, i.e. stderr is wedged and the main thread may be blocked in it (it
/// cannot be relied on to wind the session down; chela#339). Production starts the
/// watchdog exit there; the loop keeps collecting, so a second signal still exits at once.
pub(crate) fn collect_signals_with<F: Fn()>(
    guard: TerminalGuard<F>,
    seen: &AtomicI32,
    mut wait: impl FnMut() -> Result<libc::c_int, libc::c_int>,
    exit: impl Fn(libc::c_int),
    on_stalled: impl Fn(libc::c_int),
) {
    let mut guard = Some(guard);
    loop {
        match wait() {
            Ok(signal) if guard.is_some() => {
                // chela#80 item 1: publish and cancel FIRST; the line is a bounded
                // courtesy after, so a wedged terminal delays neither the session end nor
                // the next sigwait (the second signal's forced exit).
                seen.store(signal, Ordering::SeqCst);
                drop(guard.take()); // publish + cancel
                if force_exit_line_stalled(&format!(
                    "chela: received signal {signal}; ending the session"
                )) {
                    on_stalled(signal);
                }
            }
            Ok(signal) => {
                force_exit_line(&format!(
                    "chela: second signal {signal}; exiting without waiting for the turn"
                ));
                exit(128 + signal);
                return;
            }
            Err(libc::EINTR) => {}
            Err(error) => {
                force_exit_line(&format!(
                    "chela: sigwait failed ({error}); failing the session closed"
                ));
                return;
            }
        }
    }
}

/// chela#339: how long a session whose first-signal line stalled (stderr wedged) is given
/// to end by itself before the signal thread's watchdog forces the exit. A healthy
/// wind-down takes about 0.5 s; the watchdog never runs on a healthy stderr.
const STALLED_STDERR_EXIT_GRACE: Duration = Duration::from_secs(1);

/// chela#339: once the session has started its orderly shutdown the watchdog stands down,
/// but not forever: a shutdown that is itself wedged on stderr is still ended at this
/// total, measured from the stall.
const STALLED_STDERR_ORDERLY_CAP: Duration = Duration::from_secs(10);

/// Set by the session when it leaves its main loop for the orderly shutdown.
static ORDERLY_SHUTDOWN: AtomicBool = AtomicBool::new(false);

/// The session reached its orderly shutdown: a pending stalled-stderr watchdog must not cut
/// it short (chela#339).
pub(crate) fn mark_orderly_shutdown() {
    ORDERLY_SHUTDOWN.store(true, Ordering::SeqCst);
}

/// What a forced exit of a framed session writes its `process_end` with.
type SessionTerminal = (StreamEmitter, Instant, crate::UsageLedger);
static SESSION_TERMINAL: std::sync::OnceLock<SessionTerminal> = std::sync::OnceLock::new();

pub(crate) fn install_session_terminal(
    emitter: StreamEmitter,
    started: Instant,
    spend: crate::UsageLedger,
) {
    let _ = SESSION_TERMINAL.set((emitter, started, spend));
}

/// The session-mode forced exit: try the last event, restore and sweep, then `_exit`.
fn session_force_exit(code: libc::c_int) {
    let terminal = SESSION_TERMINAL.get();
    if let Some((emitter, started, spend)) = terminal {
        emit_signal_terminal(
            emitter,
            *started,
            session_exit_code(emitter, code),
            crate::session_mode::TASKS_COMPLETED.load(Ordering::Relaxed),
            Some(spend),
        );
    }
    session_force_exit_sequence();
    // The orderly writer may have made progress while the sweep was running.
    let code = terminal.map_or(code, |(emitter, ..)| session_exit_code(emitter, code));
    // SAFETY: immediate process exit; no Rust state is relied on after it.
    unsafe { libc::_exit(code) }
}

fn session_exit_code(emitter: &StreamEmitter, code: libc::c_int) -> libc::c_int {
    if emitter.delivery_failed() {
        ExitCode::Internal.code()
    } else {
        emitter.try_process_end_code().unwrap_or(code)
    }
}

/// chela#339: the first signal found stderr stalled, so the main thread may be blocked in an
/// `eprintln!` and can never end the session. After `grace` this separate thread runs
/// `exit(128 + signal)` unless `orderly` says the session is already winding down (a clean
/// wind-down slower than the grace still exits 0); even then it exits at `cap` in total.
/// The signal thread keeps collecting meanwhile. A spawn failure leaves the second signal
/// as the way out (there is nowhere to report it: stderr is stalled). The forced sequence
/// writes nothing of its own in session mode (the tty restore is a no-op, the sweep report
/// only names failures) and every write in it is bounded and abandoned at `_exit`.
pub(crate) fn spawn_stalled_stderr_exit(
    grace: Duration,
    cap: Duration,
    signal: libc::c_int,
    orderly: impl Fn() -> bool + Send + 'static,
    exit: impl FnOnce(libc::c_int) + Send + 'static,
) -> bool {
    std::thread::Builder::new()
        .name("chela-stalled-exit".to_string())
        .spawn(move || {
            let started = Instant::now();
            std::thread::sleep(grace);
            while orderly() && started.elapsed() < cap {
                std::thread::sleep(Duration::from_millis(25));
            }
            exit(128 + signal);
        })
        .is_ok()
}

/// The sigwait collector. On a terminal signal it cancels the running turn
/// (which then ends `interrupted`) and records the signal; if the thread ends
/// any other way (sigwait error, panic) a drop guard still marks it exited,
/// and the supervisor fails the session closed.
pub(crate) struct SignalThread {
    pub(crate) exited: Arc<AtomicBool>,
    pub(crate) collected: Arc<AtomicI32>,
}

impl SignalThread {
    /// Spawn the collector. `prepare_process_signals` must already have run.
    pub(crate) fn spawn(token: CancellationToken) -> Result<Self, String> {
        let set = terminal_sigset()?;
        let exited = Arc::new(AtomicBool::new(false));
        let collected = Arc::new(AtomicI32::new(0));
        let guard = TerminalGuard {
            flag: exited.clone(),
            cancel: move || cancel_turn_and_hooks(&token),
        };
        let seen = collected.clone();
        std::thread::Builder::new()
            .name("chela-signal".to_string())
            .spawn(move || {
                collect_signals_with(
                    guard,
                    &seen,
                    || {
                        let mut signal: libc::c_int = 0;
                        // SAFETY: waits on the blocked set; writes one c_int.
                        match unsafe { libc::sigwait(&set, &mut signal) } {
                            0 => Ok(signal),
                            error => Err(error),
                        }
                    },
                    session_force_exit,
                    |signal| {
                        spawn_stalled_stderr_exit(
                            STALLED_STDERR_EXIT_GRACE,
                            STALLED_STDERR_ORDERLY_CAP,
                            signal,
                            || ORDERLY_SHUTDOWN.load(Ordering::SeqCst),
                            session_force_exit,
                        );
                    },
                );
            })
            .map_err(|error| format!("spawn signal thread: {error}"))?;
        Ok(Self { exited, collected })
    }

    /// `Some` once the thread has ended: the clean signal exit, or its death.
    pub(crate) fn outcome(&self) -> Option<(ExitCode, EndReason)> {
        if !self.exited.load(Ordering::SeqCst) {
            return None;
        }
        match self.collected.load(Ordering::SeqCst) {
            // Exit 10, the fail-closed terminal path. Session mode reaches
            // it through this `outcome()`; plain `--interactive` has its own
            // `PlainSignalThread::is_dead()` latch instead (chela#827 PR-A,
            // checked in `run_interactive`'s REPL loop in `main.rs`).
            0 => Some((ExitCode::Internal, EndReason::SignalThreadDead)),
            libc::SIGINT => Some((ExitCode::Interrupted, EndReason::Signal)),
            _ => Some((ExitCode::Clean, EndReason::Signal)),
        }
    }
}

// --- Plain `--interactive` policy (chela#827 PR-A) --------------------------

/// Two terminal signals within this window force an immediate exit instead
/// of politely cancelling the turn (AC-A4, AC-A7).
const DOUBLE_SIGNAL_WINDOW: Duration = Duration::from_secs(2);

/// Reset HUP/INT/TERM/QUIT to `SIG_DFL` (AC-A5). A parent such as the
/// agent-runner can launch chela with one of these inherited as `SIG_IGN`;
/// Linux never delivers a blocked-but-ignored signal once it is unblocked
/// (the "blocked signals are never ignored" shortcut does not apply here —
/// `SIG_IGN` wins over a pending block), so the reset must happen before
/// [`prepare_process_signals`] blocks the terminal set.
pub(crate) fn reset_terminal_signals_to_default() -> Result<(), String> {
    // SAFETY: changes only the process-wide disposition of these signals.
    unsafe {
        for signal in [libc::SIGHUP, libc::SIGINT, libc::SIGTERM, libc::SIGQUIT] {
            if libc::signal(signal, libc::SIG_DFL) == libc::SIG_ERR {
                return Err(format!("signal({signal}, SIG_DFL) failed"));
            }
        }
    }
    Ok(())
}

/// Review finding (chela#827 PR-A review round 1, High, 4 of 7 agents incl.
/// silent-failure-hunter and code-reviewer): the collector dying is only half
/// the fix. [`PlainSignalThread::is_dead`] lets the REPL loop notice between
/// turns, but a death *during* a turn (the common case — `sigwait` returning
/// an error right as it would have reported a signal) left the turn running
/// with nothing to cancel it until the loop next reached its `is_dead` check.
/// [`PlainSignalGuard`] now cancels the token on drop, same as session mode's
/// [`TerminalGuard`] — `is_dead()` remains for the loop's idle-time bookkeeping.
pub(crate) struct PlainSignalThread {
    exited: Arc<AtomicBool>,
}

impl PlainSignalThread {
    /// True once the collector thread has ended ANY way (`sigwait` error or
    /// panic) — this is the ONLY way the loop returns in production, since
    /// every signal it handles either keeps looping or `_exit()`s the whole
    /// process before returning. Secondary bookkeeping only: the thread's
    /// death already cancelled any in-flight turn via [`PlainSignalGuard`]'s
    /// drop; this lets the idle-time loop also notice and stop relying on it.
    pub(crate) fn is_dead(&self) -> bool {
        self.exited.load(Ordering::SeqCst)
    }
}

/// Sets `exited` and cancels the token on drop — fires whether the thread
/// body returns normally (the `sigwait`-error path) or unwinds from a panic,
/// same guarantee [`TerminalGuard`] gives session mode's collector.
struct PlainSignalGuard<F: Fn()> {
    exited: Arc<AtomicBool>,
    cancel: F,
}

impl<F: Fn()> Drop for PlainSignalGuard<F> {
    fn drop(&mut self) {
        self.exited.store(true, Ordering::SeqCst);
        (self.cancel)();
    }
}

// Serialize plain turn boundaries with cancellation and hook notification.
static PLAIN_TURN: Mutex<()> = Mutex::new(());

/// Marks a turn running for as long as this guard lives, clearing it again
/// on drop — chela#827 PR-A review (round 3, type-design-analyzer): replaces
/// a bare `Arc<AtomicBool>` manually toggled at each call site, where an
/// early `continue` that forgot the reset half left `turn_running` stuck
/// true (round-1 review already found and fixed one such path). Drop
/// `begin`'s guard early at the point where the turn is considered over —
/// letting it live to the end of the loop body would keep `turn_running`
/// true through the post-turn bookkeeping that follows, past the point
/// where an idle SIGINT should go back to being treated as idle.
pub(crate) struct TurnGuard<'a> {
    running: &'a AtomicBool,
}

impl<'a> TurnGuard<'a> {
    pub(crate) fn begin(running: &'a AtomicBool, token: &CancellationToken) -> Self {
        let _turn = PLAIN_TURN.lock().unwrap_or_else(|p| p.into_inner());
        token.reset();
        running.store(true, Ordering::SeqCst);
        Self { running }
    }
}

impl Drop for TurnGuard<'_> {
    fn drop(&mut self) {
        let _turn = PLAIN_TURN.lock().unwrap_or_else(|p| p.into_inner());
        self.running.store(false, Ordering::SeqCst);
    }
}

/// Spawn the plain-mode signal collector (Tasks 2-3).
///
/// Invariant: SIGINT always reaches chela, even when it was inherited as
/// `SIG_IGN` — the caller must reset HUP/INT/TERM/QUIT to `SIG_DFL` and call
/// [`prepare_process_signals`] before this, since a blocked-but-still-ignored
/// signal would never show up here. Unlike session mode's [`SignalThread`]
/// (any first terminal signal ends the whole session), plain mode's first
/// SIGINT only cancels the running turn and the REPL keeps reading lines;
/// SIGHUP/SIGTERM always end the process at once, and two SIGINTs within
/// [`DOUBLE_SIGNAL_WINDOW`] force it too.
pub(crate) fn spawn_plain_signal_thread(
    token: CancellationToken,
    turn_running: Arc<AtomicBool>,
    queue: Arc<crate::plain_input::InputQueue>,
) -> Result<PlainSignalThread, String> {
    let set = terminal_sigset()?;
    let exited = Arc::new(AtomicBool::new(false));
    let cancel_token = token.clone();
    let last_int = Arc::new(std::sync::Mutex::new(None));
    // chela#80 item 2: ONE off-thread, ordered hint sink for both entries (the signal loop
    // and the stdin reader's terminal Ctrl-C), so neither ever waits on a stalled note.
    let hint = off_thread_hint_sink(signal_hint_sink(Arc::clone(&queue)));
    {
        // chela#950: terminal Ctrl-C (an in-band byte) takes the same decision
        // as an external SIGINT, on the reader, before later bytes are routed.
        let (token, running, last) = (token.clone(), turn_running.clone(), last_int.clone());
        let hint = Arc::clone(&hint);
        let queue = Arc::clone(&queue);
        // The first Ctrl-C clears the draft: keep it for the report of a second one.
        let cleared = std::sync::Mutex::new(String::new());
        crate::plain_input::set_terminal_interrupt(Box::new(move |draft| {
            let mut cleared = cleared.lock().unwrap_or_else(|e| e.into_inner());
            terminal_interrupt_hook(&last, &token, &running, &*hint, |code| {
                plain_force_exit(code, &queue, &[&cleared, draft]);
            });
            *cleared = draft.to_string();
        }));
    }
    // chela#337: the reader's own notes use the same sink.
    crate::plain_input::set_reader_note(Arc::clone(&hint));
    let guard = PlainSignalGuard {
        exited: exited.clone(),
        cancel: move || cancel_token.cancel(),
    };
    std::thread::Builder::new()
        .name("chela-signal".to_string())
        .spawn(move || {
            let _guard = guard;
            plain_signal_loop_with(
                &last_int,
                &token,
                &turn_running,
                || {
                    let mut signal: libc::c_int = 0;
                    // SAFETY: waits on the blocked set; writes one c_int.
                    match unsafe { libc::sigwait(&set, &mut signal) } {
                        0 => Ok(signal),
                        error => Err(error),
                    }
                },
                |code| plain_force_exit(code, &queue, &[]),
                hint,
            );
        })
        .map_err(|error| format!("spawn signal thread: {error}"))?;
    Ok(PlainSignalThread { exited })
}

/// The terminal Ctrl-C hook body (an in-band `0x03`, run on the stdin reader): the same
/// first/second decision as an external SIGINT, then the forced exit when it is the second.
fn terminal_interrupt_hook(
    last: &std::sync::Mutex<Option<Instant>>,
    token: &CancellationToken,
    turn_running: &AtomicBool,
    hint: &dyn Fn(&str),
    force_exit: impl Fn(libc::c_int),
) {
    if sigint_is_second(last, token, turn_running, hint) {
        force_exit(130);
    }
}

// Cancel before the hook can return an approval.
pub(crate) fn cancel_turn_and_hooks(token: &CancellationToken) {
    token.cancel();
    chela_policy::process_registry::interrupt_hooks();
}

/// The shared first-Ctrl-C policy (chela#836): cancel the running turn, or
/// hint when idle. Both the signal thread's first-SIGINT branch and the
/// stdin reader's typed `STOP`/`/stop` route through this function so the
/// two paths cannot drift. Returns whether a running turn was cancelled —
/// the reader uses that to print its own note; the signal path ignores it.
pub(crate) fn cancel_running_turn_or_hint(
    token: &CancellationToken,
    turn_running: &AtomicBool,
    note: &dyn Fn(&str),
) -> bool {
    {
        let _turn = PLAIN_TURN.lock().unwrap_or_else(|p| p.into_inner());
        if turn_running.load(Ordering::SeqCst) {
            cancel_turn_and_hooks(token);
            return true;
        }
    }
    // chela#999 PR-1 (B15): idle Ctrl-C also drops pending wakes.
    if let Some(line) = crate::proactive::cancel_pending(crate::proactive::installed_hub()) {
        note(&line);
    }
    note("chela: Ctrl-C again to exit");
    false
}

/// One step of the session-mode forced exit. Named variants, not two positional closures,
/// so swapping the production order is a visible edit that a test pins (chela#80 item 10).
enum SessionExitStep {
    RestoreTty(fn()),
    KillAll(fn()),
}

/// The production steps of the session forced exit, in order: the tty restore, then the
/// group sweep.
fn session_exit_steps() -> [SessionExitStep; 2] {
    [
        SessionExitStep::RestoreTty(crate::plain_input::restore_tty_forced),
        SessionExitStep::KillAll(chela_providers::process_group::kill_all),
    ]
}

/// chela#80 item 10: everything the session-mode forced exit does before `_exit`, in
/// [`session_exit_steps`] order. The order is restore, then `kill_all`: `kill_all` can wait
/// on its failure report (up to 200 ms), and that must not delay putting the terminal back.
/// The full sequence from the second signal is: the second-signal line (bounded, 200 ms,
/// written by the caller first), the last `process_end` (bounded, 200 ms), the tty restore, then `kill_all` (the sweep, then its
/// report). This is not the plain path's shape (flush, sweep, restore, report); it only
/// shares the rule that the restore never waits on the sweep report. Session mode never
/// enables paste mode, so the restore is a no-op there (state NOT_OWNED); the order is for
/// robustness should a session path ever claim the tty. The restore is bounded (TTY_LOCK
/// waits of 100 ms and bounded writes) and lock-safe: a held lock is reported, never waited
/// on. The sweep kills command groups without a TERM grace and gives Chela sub-agents a
/// short window to kill their own groups before escalating to SIGKILL.
fn session_force_exit_sequence() {
    for step in session_exit_steps() {
        match step {
            SessionExitStep::RestoreTty(run) | SessionExitStep::KillAll(run) => run(),
        }
    }
}

/// S2 (chela#1360): the renderer whose queued agent notes a forced exit flushes before
/// `_exit` (which runs no destructors). `None` in session mode, whose forced exit owns no
/// plain renderer. Installed by the plain REPL the way the terminal-interrupt hook is.
static FORCE_EXIT_FLUSH: Mutex<Option<Weak<Mutex<TextRenderer>>>> = Mutex::new(None);

/// S2: install (or clear) the renderer a forced exit must flush first.
pub(crate) fn set_force_exit_flush(renderer: Option<Weak<Mutex<TextRenderer>>>) {
    *FORCE_EXIT_FLUSH.lock().unwrap_or_else(|p| p.into_inner()) = renderer;
}

const FORCE_EXIT_FLUSH_WAIT: Duration = Duration::from_millis(200);

/// S2: flush the installed renderer's queued notes. Bounded and panic-safe; a renderer
/// already dropped is a no-op. The caller never holds a strong reference (chela#60 item 2).
fn flush_force_exit_notes() {
    let renderer = FORCE_EXIT_FLUSH
        .lock()
        .unwrap_or_else(|p| p.into_inner())
        .clone();
    if let Some(renderer) = renderer {
        // chela#80 item 11: a flush that missed its bound (busy renderer, stalled writer)
        // loses notes; say so in one bounded line.
        if !chela_transport::text::flush_notes_weak_bounded(renderer, FORCE_EXIT_FLUSH_WAIT) {
            force_exit_line("chela: queued notes were not flushed before exit");
        }
    }
}

/// Everything the plain forced exit does before `_exit`; each step is bounded, so the whole
/// sequence is too (chela#1438, chela#1444 I1). Separate so a test can run it for real.
fn plain_force_exit_sequence() {
    plain_force_exit_sequence_with(
        &|| {
            let (failures, gate) = chela_rpc::sweep_for_exit(EXIT_GRACE);
            std::mem::forget(gate);
            failures
        },
        &crate::plain_input::restore_tty_forced,
    );
}

/// The sequence with the group sweep and the tty restore injectable: a test must not mark
/// the process-wide registry as shutting down, nor reach the real terminal.
///
/// The contract (chela#80 items 4 and 6): every step is bounded and there is NO shared
/// deadline; the total is the sum of the bounds. The order is the signal line (200 ms,
/// written by the caller), then here the renderer flush, the group sweep, the tty restore
/// and last the sweep report. So on this path the signal line and the flush are waited on
/// BEFORE the restore; what is promised is only that the restore never waits on the sweep
/// report, and that no step is unbounded once in-flight spawns register.
///
/// Worst case from the forced-exit decision to `_exit` (chela#60 M1), each step bounded:
/// the signal line 200 ms, the renderer flush 200 ms plus one missed-flush line 200 ms (a
/// stalled writer or a busy renderer; chela#80 item 11), the restore 600 ms (TTY_LOCK wait
/// 100 + escape write 200 + TTY_LOCK wait 100 + ONE report line 200, which carries both
/// the lock-less and the failed-apply report) and the sweep report 200 ms: 1.4 s in all.
/// A double Ctrl-C can add one 200 ms input report after restoring the terminal. Add
/// up to 2.85 s in sweep windows (2 s TERM, 250 ms fast exit, and two 300 ms
/// polls for refused and killed groups), excluding scheduling and in-flight probes. The forced
/// `tcsetattr` runs under TTY_LOCK without a timeout: it never blocks (TCSANOW), an
/// assumption inherited from chela#78.
fn plain_force_exit_sequence_with(sweep: &dyn Fn() -> Vec<String>, restore: &dyn Fn()) {
    // S2: drain queued notes while the tty is still valid; the only flush on every
    // forced-exit path (signal loop and terminal Ctrl-C).
    flush_force_exit_notes();
    let failures = sweep();
    // chela#876 PR-A: put the tty back before `_exit` — destructors never run. chela#60:
    // before the sweep report, so the restore never waits on diagnostic delivery.
    restore();
    chela_policy::process_registry::report_sweep_failures(&failures);
}

/// chela#1444 I1: a forced-exit diagnostic, written with a bounded wait. The result is
/// dropped on purpose (chela#80 item 11): a diagnostic that cannot be delivered has nowhere
/// else to go, and reporting its failure would recurse into the same stalled writer.
fn force_exit_line(line: &str) {
    force_exit_line_stalled(line);
}

/// [`force_exit_line`] that reports whether the line missed its bound: a stall. A write
/// error (EPIPE, a closed fd 2) is not a stall (chela#339).
fn force_exit_line_stalled(line: &str) -> bool {
    chela_policy::bounded_stderr::bounded_stderr_outcome(
        line,
        chela_policy::bounded_stderr::FORCE_EXIT_STDERR_WAIT,
    ) == chela_policy::bounded_stderr::LineOutcome::Stalled
}

fn plain_force_exit(code: libc::c_int, queue: &crate::plain_input::InputQueue, drafts: &[&str]) {
    let report = (code == 130).then(|| queue.forced_exit_report(drafts));
    plain_force_exit_sequence();
    if let Some(report) = report.filter(|s| !s.is_empty()) {
        force_exit_line(&report);
    }
    // SAFETY: immediate process exit; no Rust state relied on after it.
    unsafe { libc::_exit(code) }
}

/// The one first/second SIGINT decision (external or terminal Ctrl-C): true
/// when this is the second inside the window; else cancel or hint. The decision is taken
/// under `last`, the hint after releasing it: a stalled idle notice must not keep the next
/// SIGINT, or the terminal Ctrl-C entry, from the forced exit (chela#60 item 3).
fn sigint_is_second(
    last: &std::sync::Mutex<Option<Instant>>,
    token: &CancellationToken,
    turn_running: &AtomicBool,
    note: &dyn Fn(&str),
) -> bool {
    let now = Instant::now();
    let mut last = last.lock().unwrap_or_else(|p| p.into_inner());
    if last.is_some_and(|prev| now.duration_since(prev) < DOUBLE_SIGNAL_WINDOW) {
        drop(last);
        force_exit_line("chela: second SIGINT; exiting");
        return true;
    }
    *last = Some(now);
    drop(last);
    cancel_running_turn_or_hint(token, turn_running, note);
    false
}

#[cfg(test)]
fn plain_signal_loop(
    token: &CancellationToken,
    turn_running: &AtomicBool,
    wait: impl FnMut() -> Result<libc::c_int, libc::c_int>,
    force_exit: impl Fn(libc::c_int),
) {
    plain_signal_loop_with(
        &Default::default(),
        token,
        turn_running,
        wait,
        force_exit,
        Arc::new(|_| {}),
    );
}

/// The signal thread's idle-hint sink: the queue's note hook, else the bounded writer,
/// never an unbounded stderr write (chela#60 item 3).
fn signal_hint_sink(queue: Arc<crate::plain_input::InputQueue>) -> Arc<dyn Fn(&str) + Send + Sync> {
    Arc::new(move |line| queue.note_or(line, &force_exit_line))
}

/// chela#80 item 2 (chela#60 item 3): a note sink whose call only queues the line, in order,
/// for a `chela-hint` helper thread. A stalled note then never keeps the caller (the only
/// signal thread, or the stdin reader) from its next signal or `0x03` and the forced exit.
fn off_thread_hint_sink(note: Arc<dyn Fn(&str) + Send + Sync>) -> Arc<dyn Fn(&str) + Send + Sync> {
    let (hints, queued) = std::sync::mpsc::channel::<String>();
    let _ = std::thread::Builder::new()
        .name("chela-hint".to_string())
        .spawn(move || queued.iter().for_each(|line| note(&line)));
    Arc::new(move |line| {
        if hints.send(line.to_owned()).is_err() {
            force_exit_line(line); // the helper did not spawn
        }
    })
}

/// Generic over the wait and the force-exit so a test can drive it without
/// real signals or ending the test process. The forced exit flushes the renderer itself
/// (once, in [`plain_force_exit_sequence_with`]). `hint` must never block its caller:
/// production passes an [`off_thread_hint_sink`] (chela#80 item 2).
fn plain_signal_loop_with(
    last_int: &std::sync::Mutex<Option<Instant>>,
    token: &CancellationToken,
    turn_running: &AtomicBool,
    mut wait: impl FnMut() -> Result<libc::c_int, libc::c_int>,
    force_exit: impl Fn(libc::c_int),
    hint: Arc<dyn Fn(&str) + Send + Sync>,
) {
    loop {
        match wait() {
            Ok(libc::SIGINT) => {
                if sigint_is_second(last_int, token, turn_running, &*hint) {
                    force_exit(130);
                    return; // unreachable in production: force_exit always _exits
                }
            }
            Ok(signal) => {
                force_exit_line(&format!("chela: received signal {signal}; exiting"));
                force_exit(128 + signal);
                return; // unreachable in production: force_exit always _exits
            }
            Err(libc::EINTR) => {}
            Err(error) => {
                force_exit_line(&format!(
                    "chela: sigwait failed ({error}); signal handling stopped"
                ));
                return;
            }
        }
    }
}

/// Sweeps groups on every exit from `run_interactive`, giving sub-agents time to clean up.
/// EOF, `/exit`, a stdin error, or an uncaught panic unwind (chela#832,
/// AC-B5). Every `break` in the REPL loop falls through to the same return
/// point, and a panic during a turn is already caught before it unwinds
/// this far (`run_turn_catching_panic`); this guard is what also covers a
/// panic from code that catch doesn't wrap.
pub(crate) struct ExitGuard;

impl ExitGuard {
    pub(crate) fn finish(self, background: Option<&chela_tools::subagent::Background>) {
        drop(self);
        if let Some(background) = background {
            background.wait_for_exit_reports(EXIT_GRACE);
        }
    }
}

impl Drop for ExitGuard {
    fn drop(&mut self) {
        sweep_on_exit();
    }
}

/// Polls `delivery_failed` on the emitter and the text renderer and cancels
/// `token` the instant either sees a write fail (chela#832, AC-B3) — a dead
/// pty (EIO) mid-turn would otherwise go unnoticed until the turn finishes
/// on its own, however long that takes. `delivery_failed` only ever flips
/// false -> true, so the thread returns after the first cancel.
pub(crate) fn spawn_delivery_watchdog(
    emitter: StreamEmitter,
    text_renderer: Option<Arc<Mutex<TextRenderer>>>,
    token: CancellationToken,
) -> Result<std::thread::JoinHandle<()>, String> {
    // S2 (chela#1360): hold only a Weak, so the REPL's renderer can drop (its `Drop`
    // flushes queued notes) instead of being pinned by this thread for the whole session.
    let renderer = text_renderer.map(|r| Arc::downgrade(&r));
    std::thread::Builder::new()
        .name("chela-delivery-watchdog".to_string())
        .spawn(move || {
            // chela#832 review (Important, silent-failure-hunter): without this
            // guard, a panic anywhere in the loop body kills the watchdog
            // thread silently — no cancel, no log — and a dead pty mid-turn
            // would then go unnoticed for the rest of the turn, exactly what
            // this watchdog exists to prevent. Treat a panic the same as a
            // detected delivery failure: cancel and report it.
            let outcome = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| loop {
                let failed = emitter.delivery_failed()
                    || renderer
                        .as_ref()
                        .and_then(Weak::upgrade)
                        .is_some_and(|renderer| {
                            renderer.lock().map_or_else(
                                |poison| poison.into_inner().delivery_failed(),
                                |guard| guard.delivery_failed(),
                            )
                        });
                if failed {
                    return;
                }
                std::thread::sleep(Duration::from_millis(200));
            }));
            report_watchdog_outcome(outcome, &emitter, &token);
        })
        .map_err(|error| format!("spawn delivery watchdog: {error}"))
}

// chela#832 review round 3 (Important, code-reviewer): extracted so a unit
// test can drive the panic-recovery arm directly with a real `Err`, instead
// of needing something inside the polling loop above to panic for real (it
// never does today — nothing in that loop can fail). Any future change to
// how a watchdog panic is reported has to go through this function, which
// `watchdog_panic_recovery_flags_delivery_failed_and_emits_event` below
// exercises directly.
fn report_watchdog_outcome(
    outcome: std::thread::Result<()>,
    emitter: &StreamEmitter,
    token: &CancellationToken,
) {
    if outcome.is_err() {
        // chela#832 review round 2 (Critical, silent-failure-hunter):
        // `token.cancel()` alone carries no "why" — every exit-code
        // decision in main.rs gates on `emitter.delivery_failed()` /
        // `text_failed`, not on "was the turn cancelled". Without
        // flagging the emitter too, a watchdog panic was reported as
        // an ordinary clean cancel, and this long-lived thread is
        // gone for the rest of the session with no signal to a
        // stream-json consumer that dead-pty detection is now lost.
        let message = "chela: delivery watchdog panicked; cancelling the turn \
            and disabling delivery-failure detection for the rest of this session"
            .to_string();
        elog!("{message}");
        emitter.note_delivery_failure();
        emitter.emit_lossy(&Event::Error {
            code: "delivery_watchdog_panicked".to_string(),
            fatal: false,
            message,
            class: None,
        });
    }
    token.cancel();
}

#[cfg(test)]
mod tests {
    /// Whoever ends the process second waits until the first one has finished its sweep.
    #[test]
    fn one_shot_exit_lets_one_ending_through_at_a_time() {
        let first = one_shot_exit();
        let (tx, rx) = std::sync::mpsc::channel();
        let second = std::thread::spawn(move || {
            let _exit = one_shot_exit();
            tx.send(()).unwrap();
        });
        assert!(rx.recv_timeout(Duration::from_millis(200)).is_err());
        drop(first);
        rx.recv_timeout(Duration::from_secs(20)).unwrap();
        second.join().unwrap();
    }

    #[test]
    fn one_shot_signal_set_excludes_inherited_ignore() {
        // SAFETY: restore both dispositions before asserting.
        unsafe {
            let term = libc::signal(libc::SIGTERM, libc::SIG_DFL);
            let hup = libc::signal(libc::SIGHUP, libc::SIG_IGN);
            let set = one_shot_sigset();
            libc::signal(libc::SIGHUP, hup);
            libc::signal(libc::SIGTERM, term);
            let set = set.unwrap();
            assert_eq!(libc::sigismember(&set, libc::SIGHUP), 0);
            assert_eq!(libc::sigismember(&set, libc::SIGTERM), 1);
        }
    }

    #[test]
    fn signal_terminal_leaves_spend_out_while_accounting_holds_the_ledger() {
        let spend = crate::UsageLedger::default();
        spend.add_call(None, Some(&chela_context::TokenUsage::default()), true);
        let held = spend.state();
        let worker_spend = spend.clone();
        let (done, result) = std::sync::mpsc::channel();
        let worker = std::thread::spawn(move || {
            let output = tempfile::tempfile().unwrap();
            let mut reader = std::io::BufReader::new(output.try_clone().unwrap());
            let emitter = StreamEmitter::new(Box::new(output), "test-agent");
            emit_signal_terminal(&emitter, Instant::now(), 130, 0, Some(&worker_spend));
            use std::io::{BufRead, Seek};
            reader.rewind().unwrap();
            let mut line = String::new();
            reader.read_line(&mut line).unwrap();
            done.send(serde_json::from_str::<serde_json::Value>(&line).unwrap())
                .unwrap();
        });
        let before_unlock = result.recv_timeout(Duration::from_secs(5));
        drop(held);
        worker.join().unwrap();
        let end = before_unlock.unwrap();
        assert_eq!(end["type"], "process_end");
        assert_eq!(end["exit_code"], 130);
        assert!(end.get("usage").is_none());
        assert!(end.get("total_cost_usd").is_none());
        assert!(spend.try_process().0.is_some());
        assert_eq!(spend.try_process().1, Some(0.0));
    }

    #[test]
    fn forced_session_exit_uses_the_orderly_end_code_unless_delivery_failed() {
        for (orderly, forced) in [(0, 130), (130, 143)] {
            let emitter = StreamEmitter::new(Box::new(std::io::sink()), "test-agent");
            emitter.emit_lossy(&Event::ProcessEnd {
                tasks_completed: 0,
                total_cost_usd: None,
                duration_secs: 0.0,
                exit_code: orderly,
                reason: Some(EndReason::Signal),
                usage: None,
            });
            assert_eq!(session_exit_code(&emitter, forced), orderly);
            emitter.note_delivery_failure();
            assert_eq!(
                session_exit_code(&emitter, forced),
                ExitCode::Internal.code()
            );
        }
    }

    #[test]
    fn one_shot_grace_is_shorter_for_subagents() {
        assert_eq!(one_shot_grace(true), Duration::from_secs(1));
        assert_eq!(one_shot_grace(false), Duration::from_secs(3));
    }

    use super::*;
    use std::cell::Cell;

    fn token_with(cancelled: bool) -> CancellationToken {
        let token = CancellationToken::new();
        if cancelled {
            token.cancel();
        }
        token
    }

    /// A "stderr" that records each write, then stalls like a wedged terminal: a write that
    /// bypasses the override (real stderr) is missing from the record (chela#58 M-1).
    #[derive(Clone, Default)]
    struct StalledRecorder(Arc<Mutex<Vec<u8>>>);

    impl std::io::Write for StalledRecorder {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(buf);
            std::thread::sleep(Duration::from_secs(3));
            Ok(buf.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    impl StalledRecorder {
        fn install(&self) {
            let me = self.clone();
            chela_policy::bounded_stderr::set_stderr_for_tests(Some(std::rc::Rc::new(move || {
                Box::new(me.clone())
            })));
        }
        fn text(&self) -> String {
            String::from_utf8_lossy(&self.0.lock().unwrap()).into_owned()
        }
    }

    /// chela#61 item 10: puts the forced-exit renderer back to `None` when a test ends,
    /// panic included, so no other test flushes a renderer it did not install.
    struct ForceExitFlushReset;

    impl ForceExitFlushReset {
        fn install(renderer: Option<Weak<Mutex<TextRenderer>>>) -> Self {
            set_force_exit_flush(renderer);
            Self
        }
    }

    impl Drop for ForceExitFlushReset {
        fn drop(&mut self) {
            set_force_exit_flush(None);
        }
    }

    /// chela#1444 I1, chela#58 M-1, chela#61 item 7: the real forced-exit sequence, driven by
    /// a SIGINT pair and by a SIGTERM, returns within its bound while "stderr" is stalled, and
    /// every diagnostic on the way (the signal line, the 2004l escape, the failed-apply
    /// message, the sweep failure) reaches the bounded override, not the real stderr.
    #[test]
    fn the_whole_forced_exit_sequence_is_bounded_on_a_stalled_stderr() {
        let _lock = crate::plain_input::tty_test_lock();
        let _flush = ForceExitFlushReset::install(None);
        for (signals, signal_line) in [
            (
                vec![Ok(libc::SIGINT), Ok(libc::SIGINT)],
                "chela: second SIGINT; exiting",
            ),
            (
                vec![Ok(libc::SIGTERM)],
                "chela: received signal 15; exiting",
            ),
        ] {
            let recorder = StalledRecorder::default();
            recorder.install();
            crate::plain_input::test_seed_tty(0o17);
            let token = token_with(false);
            let turn_running = AtomicBool::new(false);
            let mut signals = signals.into_iter();
            let forced = Cell::new(None);
            let started = Instant::now();
            plain_signal_loop_with(
                &Default::default(),
                &token,
                &turn_running,
                || signals.next().unwrap_or(Err(libc::EINVAL)),
                |code| {
                    forced.set(Some(code));
                    plain_force_exit_sequence_with(&|| vec!["group 7: EPERM".to_string()], &|| {
                        crate::plain_input::restore_tty_with(&|_| false, true)
                    });
                },
                Arc::new(|_| {}),
            );
            let elapsed = started.elapsed();
            chela_policy::bounded_stderr::set_stderr_for_tests(None);
            crate::plain_input::test_reset_tty();
            assert!(forced.get().is_some(), "{signal_line}: no forced exit");
            // Four bounded writes of 200 ms each (800 ms); see the worst case stated on
            // `plain_force_exit_sequence_with`.
            assert!(
                elapsed < Duration::from_millis(1000),
                "{signal_line}: forced exit took {elapsed:?} on a stalled stderr"
            );
            let text = recorder.text();
            for expected in [
                signal_line,
                "\x1b[?2004l",
                "chela: could not restore terminal settings",
                "[chela] exit sweep, group 7: EPERM",
            ] {
                assert!(
                    text.contains(expected),
                    "{signal_line}: the override never saw {expected:?}; it saw {text:?}"
                );
            }
            // chela#80 item 9: the restore comes before the sweep report.
            assert!(
                text.find("\x1b[?2004l") < text.find("[chela] exit sweep"),
                "{signal_line}: the sweep report came before the restore: {text:?}"
            );
        }
    }

    /// chela#60 item 3: the first (idle) SIGINT's hint stalls on a wedged terminal; a second
    /// SIGINT from another thread still reaches the forced exit (130) within the bound, and
    /// the terminal Ctrl-C entry can take the shared mutex meanwhile.
    #[test]
    fn stalled_idle_hint_does_not_block_second_sigint() {
        let last = Arc::new(std::sync::Mutex::new(None));
        let token = token_with(false);
        let turn_running = Arc::new(AtomicBool::new(false));
        let (in_note, noting) = std::sync::mpsc::channel();
        let (release, released) = std::sync::mpsc::channel::<()>();
        let first = {
            let (last, token, running) = (last.clone(), token.clone(), turn_running.clone());
            std::thread::spawn(move || {
                sigint_is_second(&last, &token, &running, &|_| {
                    let _ = in_note.send(());
                    let _ = released.recv_timeout(Duration::from_secs(5));
                })
            })
        };
        noting
            .recv_timeout(Duration::from_secs(2))
            .expect("the first SIGINT reached its idle hint");
        let (done, result) = std::sync::mpsc::channel();
        {
            let (last, token, running) = (last.clone(), token.clone(), turn_running.clone());
            std::thread::spawn(move || {
                let forced = Cell::new(None);
                let mut signals = vec![Ok(libc::SIGINT)].into_iter();
                plain_signal_loop_with(
                    &last,
                    &token,
                    &running,
                    || signals.next().unwrap_or(Err(libc::EINVAL)),
                    |code| forced.set(Some(code)),
                    Arc::new(|_| {}),
                );
                let _ = done.send(forced.get());
            });
        }
        let second = result.recv_timeout(Duration::from_millis(500));
        let started = Instant::now();
        let mut free = last.try_lock().is_ok();
        while !free && started.elapsed() < Duration::from_millis(100) {
            std::thread::sleep(Duration::from_millis(5));
            free = last.try_lock().is_ok();
        }
        drop(release);
        assert!(!first.join().expect("first SIGINT"), "the first only hints");
        assert_eq!(
            second,
            Ok(Some(130)),
            "the second SIGINT must force the exit while the first hint stalls"
        );
        assert!(free, "the terminal Ctrl-C entry waited on the stalled hint");
    }

    #[test]
    fn first_sigint_during_a_turn_cancels_and_the_loop_keeps_going() {
        let token = token_with(false);
        let turn_running = AtomicBool::new(true);
        let forced = Cell::new(None);
        let mut signals = vec![Ok(libc::SIGINT), Err(libc::EINVAL)].into_iter();
        plain_signal_loop(
            &token,
            &turn_running,
            || signals.next().unwrap(),
            |code| forced.set(Some(code)),
        );
        assert!(token.is_cancelled(), "a turn-time SIGINT cancels the turn");
        assert_eq!(forced.get(), None, "a single SIGINT never force-exits");
    }

    #[test]
    fn first_sigint_while_idle_only_hints_and_does_not_cancel() {
        let token = token_with(false);
        let turn_running = AtomicBool::new(false);
        let forced = Cell::new(None);
        let mut signals = vec![Ok(libc::SIGINT), Err(libc::EINVAL)].into_iter();
        plain_signal_loop(
            &token,
            &turn_running,
            || signals.next().unwrap(),
            |code| forced.set(Some(code)),
        );
        assert!(!token.is_cancelled(), "idle SIGINT is only a hint");
        assert_eq!(forced.get(), None);
    }

    /// chela#1345: the idle Ctrl-C hint goes through the caller's note sink (the queue's
    /// hook), never raw stderr, so it lands above the pinned block.
    #[test]
    fn idle_ctrl_c_hint_goes_through_the_note_sink() {
        let token = token_with(false);
        let running = AtomicBool::new(false);
        let seen = Arc::new(Mutex::new(Vec::new()));
        let log = Arc::clone(&seen);
        assert!(!cancel_running_turn_or_hint(&token, &running, &|line| {
            log.lock().expect("log").push(line.to_string())
        }));
        assert_eq!(
            seen.lock().expect("log").clone(),
            ["chela: Ctrl-C again to exit"]
        );
    }

    #[test]
    fn two_sigints_within_the_window_force_exit_130() {
        let token = token_with(false);
        let turn_running = AtomicBool::new(true);
        let forced = Cell::new(None);
        let mut signals = vec![Ok(libc::SIGINT), Ok(libc::SIGINT)].into_iter();
        plain_signal_loop(
            &token,
            &turn_running,
            || signals.next().unwrap(),
            |code| forced.set(Some(code)),
        );
        assert_eq!(forced.get(), Some(130));
    }

    #[test]
    fn sigterm_force_exits_at_once_without_a_second_signal() {
        let token = token_with(false);
        let turn_running = AtomicBool::new(false);
        let forced = Cell::new(None);
        let mut signals = vec![Ok(libc::SIGTERM)].into_iter();
        plain_signal_loop(
            &token,
            &turn_running,
            || signals.next().unwrap(),
            |code| forced.set(Some(code)),
        );
        assert_eq!(forced.get(), Some(128 + libc::SIGTERM));
    }

    #[test]
    fn sighup_force_exits_even_mid_turn() {
        let token = token_with(false);
        let turn_running = AtomicBool::new(true);
        let forced = Cell::new(None);
        let mut signals = vec![Ok(libc::SIGHUP)].into_iter();
        plain_signal_loop(
            &token,
            &turn_running,
            || signals.next().unwrap(),
            |code| forced.set(Some(code)),
        );
        assert_eq!(forced.get(), Some(128 + libc::SIGHUP));
        assert!(
            !token.is_cancelled(),
            "HUP exits directly, it does not cancel first"
        );
    }

    #[test]
    // chela#827 PR-A review (round 4, pr-test-analyzer Medium finding): the
    // integration-level `a8_sigquit_mid_turn_kills_the_subagent_and_exits`
    // (tests/interactive_signals.rs) is a near-duplicate of a5/a7's
    // subprocess rig and never exercises SIGQUIT while idle — this is the
    // idle half, at the unit level, same shape as `sigterm_force_exits_at_once_without_a_second_signal`
    // below (which already covers SIGTERM idle; SIGHUP's mid-turn case is
    // covered by `sighup_force_exits_even_mid_turn`).
    fn sigquit_force_exits_at_once_while_idle() {
        let token = token_with(false);
        let turn_running = AtomicBool::new(false);
        let forced = Cell::new(None);
        let mut signals = vec![Ok(libc::SIGQUIT)].into_iter();
        plain_signal_loop(
            &token,
            &turn_running,
            || signals.next().unwrap(),
            |code| forced.set(Some(code)),
        );
        assert_eq!(forced.get(), Some(128 + libc::SIGQUIT));
    }

    #[test]
    fn two_sigints_outside_the_window_do_not_force_exit() {
        let token = token_with(false);
        let turn_running = AtomicBool::new(true);
        let forced = Cell::new(None);
        let mut signals = vec![Ok(libc::SIGINT), Ok(libc::SIGINT), Err(libc::EINVAL)].into_iter();
        let mut calls = 0;
        plain_signal_loop(
            &token,
            &turn_running,
            || {
                calls += 1;
                if calls == 2 {
                    std::thread::sleep(DOUBLE_SIGNAL_WINDOW + Duration::from_millis(50));
                }
                signals.next().unwrap()
            },
            |code| forced.set(Some(code)),
        );
        assert_eq!(
            forced.get(),
            None,
            "signals more than the window apart never force-exit"
        );
    }

    /// chela#651 P1a-int: the first terminal signal ends the session (it
    /// publishes, then cancels); the thread keeps collecting, and a SECOND one
    /// exits at once with 128 + signal instead of waiting for a turn the first
    /// could not stop.
    #[test]
    fn a_second_terminal_signal_force_exits_without_waiting_for_the_turn() {
        let exited = Arc::new(AtomicBool::new(false));
        let token = CancellationToken::new();
        let guard = TerminalGuard {
            flag: exited.clone(),
            cancel: {
                let token = token.clone();
                move || token.cancel()
            },
        };
        let seen = AtomicI32::new(0);
        let mut signals = vec![Ok(libc::SIGTERM), Ok(libc::SIGINT)].into_iter();
        let forced = Cell::new(None);
        collect_signals(
            guard,
            &seen,
            || {
                if let Some(next) = signals.next() {
                    if next == Ok(libc::SIGINT) {
                        assert!(exited.load(Ordering::SeqCst) && token.is_cancelled());
                    }
                    return next;
                }
                panic!("the loop must end on the second signal");
            },
            |code| forced.set(Some(code)),
        );
        assert_eq!(seen.load(Ordering::SeqCst), libc::SIGTERM);
        assert_eq!(forced.get(), Some(128 + libc::SIGINT));

        // One signal only: the session ends normally and nothing is forced.
        let (exited, seen) = (Arc::new(AtomicBool::new(false)), AtomicI32::new(0));
        let guard = TerminalGuard {
            flag: exited.clone(),
            cancel: || {},
        };
        let mut signals = vec![Ok(libc::SIGTERM), Err(libc::EINVAL)].into_iter();
        let forced = Cell::new(None);
        collect_signals(
            guard,
            &seen,
            || signals.next().unwrap(),
            |c| forced.set(Some(c)),
        );
        assert!(exited.load(Ordering::SeqCst) && seen.load(Ordering::SeqCst) == libc::SIGTERM);
        assert_eq!(forced.get(), None);
    }

    /// chela#827 PR-A review round 1 (High, 4/7 agents): `PlainSignalGuard`
    /// used to only set `exited` on drop, leaving a turn in flight with
    /// nothing to cancel it until the REPL loop's next `is_dead` check.
    #[test]
    fn plain_signal_guard_cancels_the_token_on_drop() {
        let exited = Arc::new(AtomicBool::new(false));
        let token = CancellationToken::new();
        let guard = PlainSignalGuard {
            exited: exited.clone(),
            cancel: {
                let token = token.clone();
                move || token.cancel()
            },
        };
        assert!(!exited.load(Ordering::SeqCst));
        assert!(!token.is_cancelled());
        drop(guard);
        assert!(exited.load(Ordering::SeqCst), "is_dead must flip on drop");
        assert!(
            token.is_cancelled(),
            "a collector death must cancel any in-flight turn immediately, \
             not wait for the loop's next is_dead check"
        );
    }

    #[test]
    // chela#827 PR-A review (round 3, type-design-analyzer Medium finding):
    // TurnGuard replaces turn_running's manual store(true)/store(false)
    // pairing — this proves the pairing still holds, including on an early
    // `continue`-style drop before the guard would otherwise have been
    // dropped explicitly.
    fn turn_guard_sets_running_and_clears_it_on_drop() {
        let running = AtomicBool::new(false);
        let guard = TurnGuard::begin(&running, &CancellationToken::new());
        assert!(running.load(Ordering::SeqCst), "begin must mark it running");
        drop(guard);
        assert!(
            !running.load(Ordering::SeqCst),
            "drop must clear it, same as an early continue would"
        );
    }

    #[test]
    // chela#827 PR-A review (round 4, pr-test-analyzer Critical/High): the
    // idle-death window `run_interactive`'s REPL loop depends on —
    // `PlainSignalThread::is_dead()` must flip the moment the collector
    // dies, even while idle with no turn running — had no test proving it
    // end-to-end through the public accessor; `plain_signal_guard_cancels_the_token_on_drop`
    // above only asserts the raw `exited` flag, with `turn_running: true`.
    // Drives the same sigwait-error death path `spawn_plain_signal_thread`
    // wires in production (the guard lives in the spawned closure and drops
    // when the loop returns), through `PlainSignalThread::is_dead()` itself,
    // with no turn running.
    fn signal_thread_death_while_idle_flips_is_dead() {
        let exited = Arc::new(AtomicBool::new(false));
        let thread = PlainSignalThread {
            exited: exited.clone(),
        };
        let token = CancellationToken::new();
        let turn_running = AtomicBool::new(false);
        let guard = PlainSignalGuard {
            exited: exited.clone(),
            cancel: {
                let token = token.clone();
                move || token.cancel()
            },
        };
        assert!(!thread.is_dead(), "collector has not died yet");

        let mut signals = vec![Err(libc::EINVAL)].into_iter();
        {
            // Dropping here mirrors the spawned thread's closure returning.
            let _guard = guard;
            plain_signal_loop(
                &token,
                &turn_running,
                || signals.next().unwrap(),
                |code| panic!("a sigwait error must not force-exit, got {code}"),
            );
        }

        assert!(
            thread.is_dead(),
            "is_dead() must flip the moment the collector dies, not just the raw exited flag"
        );
        assert!(
            token.is_cancelled(),
            "PlainSignalGuard::drop cancels unconditionally, idle or not — harmless with no \
             turn in flight, and it keeps one invariant instead of two"
        );
    }

    /// chela#832 AC-B5: dropping `ExitGuard` kills every tracked process
    /// group, independent of which `break` path reached the end of
    /// `run_interactive`. AC-B5 has no integration test in this PR (see the
    /// PR body) — this unit test is its only coverage, not half of a pair
    /// with any numbered boundary test.
    #[test]
    fn exit_guard_drop_kills_a_tracked_group() {
        use std::os::unix::process::{CommandExt as _, ExitStatusExt as _};
        let started = Instant::now();
        let mut child = std::process::Command::new("sleep")
            .arg("30")
            .process_group(0) // own process group, so pgid == pid like TrackedGroup assumes
            .spawn()
            .expect("spawn sleep");
        let group = chela_providers::process_group::TrackedGroup::new(child.id());
        {
            let _guard = ExitGuard;
        }
        // The sweep marks the shutdown; clear it so later spawns in this test binary are
        // not refused (chela#1010).
        chela_policy::process_registry::reset_shutdown_for_tests();
        let group = group.expect("registered before the sweep");
        let bound = Duration::from_secs(10);
        let outcome = loop {
            match child.try_wait() {
                Ok(None) if started.elapsed() < bound => {
                    std::thread::sleep(Duration::from_millis(10));
                }
                outcome => break outcome,
            }
        };
        let elapsed = started.elapsed();
        match outcome {
            Ok(Some(status)) => assert!(status.signal().is_some(), "child exited: {status}"),
            Err(error) => assert_eq!(error.raw_os_error(), Some(libc::ECHILD), "{error}"),
            Ok(None) => {
                let _ = child.kill();
                let _ = child.wait();
                panic!("child survived the sweep for {elapsed:?}");
            }
        }
        assert!(elapsed < bound, "sweep took {elapsed:?}");
        assert!(
            chela_policy::process_registry::recorded_signals_for_tests(group.pgid())
                .contains(&libc::SIGTERM)
        );
    }

    /// chela#832 AC-B3: the watchdog cancels the token as soon as
    /// `delivery_failed` goes true, instead of waiting for the turn to end.
    #[test]
    fn delivery_watchdog_cancels_on_write_failure() {
        let emitter = StreamEmitter::new(Box::new(std::io::sink()), "test-agent");
        let token = CancellationToken::new();
        let handle = spawn_delivery_watchdog(emitter.clone(), None, token.clone())
            .expect("spawn delivery watchdog");
        assert!(
            !token.is_cancelled(),
            "no failure yet — must not have cancelled"
        );
        emitter.note_delivery_failure();
        handle.join().expect("watchdog thread panicked");
        assert!(
            token.is_cancelled(),
            "the watchdog must cancel the token once delivery_failed() is true"
        );
    }

    /// chela#832 AC-B3 review (Important, pr-test-analyzer): the watchdog's
    /// `text_renderer` branch had zero coverage — every existing test passed
    /// `None`. Proves the healthy-lock path: the emitter stays clean, only
    /// the renderer's own `delivery_failed` flips.
    #[test]
    fn delivery_watchdog_detects_text_renderer_failure() {
        let emitter = StreamEmitter::new(Box::new(std::io::sink()), "test-agent");
        let renderer = Arc::new(Mutex::new(TextRenderer::new()));
        let token = CancellationToken::new();
        let handle = spawn_delivery_watchdog(emitter, Some(renderer.clone()), token.clone())
            .expect("spawn delivery watchdog");
        assert!(
            !token.is_cancelled(),
            "no failure yet — must not have cancelled"
        );
        renderer
            .lock()
            .expect("renderer lock")
            .note_delivery_failure();
        handle.join().expect("watchdog thread panicked");
        assert!(
            token.is_cancelled(),
            "the watchdog must cancel once the text renderer's delivery_failed() is true"
        );
    }

    /// chela#832 AC-B3 review (Important, pr-test-analyzer): the poisoned-mutex
    /// recovery arm (`poison.into_inner().delivery_failed()`) was also
    /// unexercised. Poisons the renderer's mutex by panicking while holding
    /// the lock, with `delivery_failed` already set before the panic — the
    /// watchdog must still observe it through `into_inner()`, not treat a
    /// poisoned lock as "no failure".
    #[test]
    fn delivery_watchdog_detects_failure_through_a_poisoned_renderer_mutex() {
        let emitter = StreamEmitter::new(Box::new(std::io::sink()), "test-agent");
        let renderer = Arc::new(Mutex::new(TextRenderer::new()));
        let token = CancellationToken::new();
        let handle = spawn_delivery_watchdog(emitter, Some(renderer.clone()), token.clone())
            .expect("spawn delivery watchdog");
        assert!(
            !token.is_cancelled(),
            "no failure yet — must not have cancelled"
        );
        let poison_renderer = renderer.clone();
        let poisoner = std::thread::spawn(move || {
            let guard = poison_renderer.lock().expect("renderer lock");
            guard.note_delivery_failure();
            panic!("deliberately poison the mutex while delivery_failed is already set");
        });
        assert!(
            poisoner.join().is_err(),
            "the poisoner thread must have panicked"
        );
        assert!(
            renderer.is_poisoned(),
            "the mutex must be poisoned by the panic above"
        );
        handle.join().expect("watchdog thread panicked");
        assert!(
            token.is_cancelled(),
            "the watchdog must detect delivery_failed() through the poisoned mutex's into_inner()"
        );
    }

    /// chela#832 review round 3 (Important, code-reviewer): the watchdog's
    /// panic-recovery arm (round 2's fix for the silent-failure-hunter
    /// Critical) had no test driving it with a real `Err`, so a regression
    /// that dropped `note_delivery_failure()`/`emit_lossy()` again — the way
    /// round 1's `_exit_guard` fix regressed its own invariant — would not
    /// be caught. Drives `report_watchdog_outcome` directly with a real
    /// panic outcome, since nothing in the polling loop itself can panic
    /// today (there is no injection hook, and adding one would be more
    /// production-code surface than this fix needs).
    #[test]
    fn watchdog_panic_recovery_flags_delivery_failed_and_emits_event() {
        use std::sync::Arc as StdArc;

        #[derive(Clone, Default)]
        struct SharedSink(StdArc<Mutex<Vec<u8>>>);
        impl std::io::Write for SharedSink {
            fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
                self.0.lock().unwrap().extend_from_slice(buf);
                Ok(buf.len())
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }

        let sink = SharedSink::default();
        let emitter = StreamEmitter::new(Box::new(sink.clone()), "test-agent");
        let token = CancellationToken::new();

        let outcome: std::thread::Result<()> = std::panic::catch_unwind(|| {
            panic!("deliberately force the watchdog's panic-recovery arm")
        });
        assert!(outcome.is_err(), "catch_unwind must have caught the panic");

        report_watchdog_outcome(outcome, &emitter, &token);

        assert!(
            token.is_cancelled(),
            "a watchdog panic must still cancel the turn"
        );
        assert!(
            emitter.delivery_failed(),
            "a watchdog panic must flag delivery_failed(), not report an ordinary clean cancel"
        );
        let captured = String::from_utf8(sink.0.lock().unwrap().clone()).expect("utf8 sink");
        assert!(
            captured.contains("delivery_watchdog_panicked"),
            "expected an emitted Event::Error with code delivery_watchdog_panicked, got: {captured}"
        );
    }

    /// S2 (chela#1360): the forced-exit sequence flushes queued notes BEFORE it restores
    /// the tty and exits, so a second SIGINT cannot drop them. chela#60 M1: it is the only
    /// flush on the path (the signal loop no longer flushes first).
    #[test]
    fn force_exit_sequence_flushes_before_restore() {
        let _lock = crate::plain_input::tty_test_lock();
        let renderer = Arc::new(Mutex::new(TextRenderer::new()));
        let inbox = renderer.lock().unwrap().agent_note_inbox();
        inbox.lock().unwrap().push("exit note".into());
        let _flush = ForceExitFlushReset::install(Some(Arc::downgrade(&renderer)));
        let drained_at_restore = Cell::new(None);
        plain_force_exit_sequence_with(&Vec::new, &|| {
            drained_at_restore.set(Some(inbox.lock().unwrap().is_empty()));
        });
        assert_eq!(
            drained_at_restore.get(),
            Some(true),
            "the queued notes are flushed before the restore"
        );
    }

    /// chela#60 item 3 (I1): production has ONE signal thread. Its first (idle) SIGINT's
    /// hint stalls on a wedged terminal; the same loop still takes the second SIGINT and
    /// forces the exit (130) within the bound.
    #[test]
    fn one_signal_thread_forces_exit_while_its_idle_hint_stalls() {
        let (release, released) = std::sync::mpsc::channel::<()>();
        let released = Mutex::new(released);
        let (done, result) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let token = token_with(false);
            let turn_running = AtomicBool::new(false);
            let forced = Cell::new(None);
            let mut signals = vec![Ok(libc::SIGINT), Ok(libc::SIGINT)].into_iter();
            plain_signal_loop_with(
                &Default::default(),
                &token,
                &turn_running,
                || signals.next().unwrap_or(Err(libc::EINVAL)),
                |code| forced.set(Some(code)),
                off_thread_hint_sink(Arc::new(move |_| {
                    let _ = released
                        .lock()
                        .unwrap()
                        .recv_timeout(Duration::from_secs(5));
                })),
            );
            let _ = done.send(forced.get());
        });
        let forced = result.recv_timeout(Duration::from_millis(800));
        drop(release);
        assert_eq!(
            forced,
            Ok(Some(130)),
            "the stalled idle hint kept the signal thread from the second SIGINT"
        );
    }

    /// chela#60 item 3 (I1): with no note hook, the signal thread's hint falls back to the
    /// bounded writer, never a synchronous write to the real stderr.
    #[test]
    fn signal_hint_sink_falls_back_to_the_bounded_writer() {
        let recorder = StalledRecorder::default();
        recorder.install();
        let sink = signal_hint_sink(Arc::new(crate::plain_input::InputQueue::new(false, None)));
        let started = Instant::now();
        sink("chela: Ctrl-C again to exit");
        let elapsed = started.elapsed();
        chela_policy::bounded_stderr::set_stderr_for_tests(None);
        assert!(
            elapsed < Duration::from_millis(500),
            "the fallback took {elapsed:?}"
        );
        assert!(
            recorder.text().contains("chela: Ctrl-C again to exit"),
            "the bounded override never saw the hint: {:?}",
            recorder.text()
        );
    }

    /// chela#60 M3: session mode's second terminal signal (its forced exit) writes its line
    /// through the bounded writer and returns within the bound on a stalled stderr.
    #[test]
    fn session_second_signal_line_is_bounded() {
        let recorder = StalledRecorder::default();
        let exited = Arc::new(AtomicBool::new(false));
        let guard = TerminalGuard {
            flag: Arc::clone(&exited),
            cancel: || {},
        };
        let seen = AtomicI32::new(0);
        let mut signals = vec![Ok(libc::SIGTERM), Ok(libc::SIGTERM)].into_iter();
        let code = Cell::new(None);
        recorder.install();
        let started = Instant::now();
        collect_signals(
            guard,
            &seen,
            || signals.next().unwrap_or(Err(libc::EINVAL)),
            |c| code.set(Some(c)),
        );
        let elapsed = started.elapsed();
        chela_policy::bounded_stderr::set_stderr_for_tests(None);
        assert_eq!(code.get(), Some(128 + libc::SIGTERM));
        assert!(
            exited.load(Ordering::SeqCst),
            "the first signal ended the session"
        );
        assert!(
            elapsed < Duration::from_millis(500),
            "the second signal took {elapsed:?}"
        );
        assert!(
            recorder.text().contains("chela: second signal 15"),
            "the bounded override never saw the line: {:?}",
            recorder.text()
        );
    }

    /// chela#80 item 1: the FIRST terminal signal publishes the session end and cancels the
    /// turn BEFORE its diagnostic line is written, and that line is bounded and goes through
    /// the override. Before, an unbounded write to a wedged stderr delayed the cancel and kept
    /// the thread from consuming the second signal.
    #[test]
    fn session_first_signal_line_is_bounded() {
        let recorder = StalledRecorder::default();
        let cancelled_after = Arc::new(Mutex::new(None));
        let started = Instant::now();
        let exited = Arc::new(AtomicBool::new(false));
        let guard = TerminalGuard {
            flag: Arc::clone(&exited),
            cancel: {
                let at = Arc::clone(&cancelled_after);
                move || *at.lock().unwrap() = Some(started.elapsed())
            },
        };
        let seen = AtomicI32::new(0);
        let mut signals = vec![Ok(libc::SIGTERM), Err(libc::EINVAL)].into_iter();
        recorder.install();
        collect_signals(
            guard,
            &seen,
            || signals.next().unwrap_or(Err(libc::EINVAL)),
            |_| {},
        );
        let elapsed = started.elapsed();
        chela_policy::bounded_stderr::set_stderr_for_tests(None);
        assert_eq!(
            seen.load(Ordering::SeqCst),
            libc::SIGTERM,
            "the signal was recorded"
        );
        assert!(
            exited.load(Ordering::SeqCst),
            "the session end was published"
        );
        let cancelled = cancelled_after
            .lock()
            .unwrap()
            .expect("the turn was cancelled");
        assert!(
            cancelled < Duration::from_millis(100),
            "the cancel waited {cancelled:?} on the diagnostic line"
        );
        assert!(
            elapsed < Duration::from_millis(700),
            "the first signal took {elapsed:?}"
        );
        assert!(
            recorder
                .text()
                .contains("chela: received signal 15; ending the session"),
            "the bounded override never saw the line: {:?}",
            recorder.text()
        );
    }

    /// chela#339: a first-signal line that misses its bound reports the stall to
    /// `on_stalled` with the signal, once; the loop keeps collecting.
    #[test]
    fn a_stalled_first_signal_line_starts_the_stalled_exit() {
        let recorder = StalledRecorder::default();
        let guard = TerminalGuard {
            flag: Arc::new(AtomicBool::new(false)),
            cancel: || {},
        };
        let seen = AtomicI32::new(0);
        let mut signals = vec![Ok(libc::SIGTERM), Err(libc::EINVAL)].into_iter();
        let stalled = Cell::new(Vec::new());
        recorder.install();
        collect_signals_with(
            guard,
            &seen,
            || signals.next().unwrap_or(Err(libc::EINVAL)),
            |_| panic!("one signal must not take the second-signal exit"),
            |signal| {
                let mut all = stalled.take();
                all.push(signal);
                stalled.set(all);
            },
        );
        chela_policy::bounded_stderr::set_stderr_for_tests(None);
        assert_eq!(stalled.take(), vec![libc::SIGTERM]);
    }

    /// chela#339 control: a healthy stderr never starts the stalled exit.
    #[test]
    fn a_delivered_first_signal_line_does_not_start_the_stalled_exit() {
        #[derive(Clone, Default)]
        struct Healthy(Arc<Mutex<Vec<u8>>>);
        impl std::io::Write for Healthy {
            fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
                self.0.lock().unwrap().extend_from_slice(buf);
                Ok(buf.len())
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }
        let healthy = Healthy::default();
        let sink = healthy.clone();
        chela_policy::bounded_stderr::set_stderr_for_tests(Some(std::rc::Rc::new(move || {
            Box::new(sink.clone())
        })));
        let guard = TerminalGuard {
            flag: Arc::new(AtomicBool::new(false)),
            cancel: || {},
        };
        let seen = AtomicI32::new(0);
        let mut signals = vec![Ok(libc::SIGINT), Err(libc::EINVAL)].into_iter();
        collect_signals_with(
            guard,
            &seen,
            || signals.next().unwrap_or(Err(libc::EINVAL)),
            |_| panic!("no exit"),
            |_| panic!("a healthy stderr must not start the stalled exit"),
        );
        chela_policy::bounded_stderr::set_stderr_for_tests(None);
        assert!(String::from_utf8_lossy(&healthy.0.lock().unwrap())
            .contains("chela: received signal 2; ending the session"));
    }

    /// chela#339: the watchdog thread runs the exit with `128 + signal` after the grace,
    /// off the signal thread (the caller returns at once).
    #[test]
    fn the_stalled_exit_runs_off_thread_after_the_grace() {
        let (sender, receiver) = std::sync::mpsc::channel();
        let started = Instant::now();
        assert!(spawn_stalled_stderr_exit(
            Duration::from_millis(150),
            Duration::from_secs(5),
            libc::SIGTERM,
            || false,
            move |code| sender.send(code).expect("send"),
        ));
        assert!(
            started.elapsed() < Duration::from_millis(100),
            "the caller waited for the grace"
        );
        let code = receiver
            .recv_timeout(Duration::from_secs(5))
            .expect("the watchdog never ran the exit");
        assert_eq!(code, 128 + libc::SIGTERM);
        assert!(started.elapsed() >= Duration::from_millis(150));
    }

    /// chela#339 round 1: a clean wind-down slower than the grace is not converted. The
    /// session marks its orderly shutdown inside the grace and takes longer than the grace
    /// to finish; the watchdog never forces the exit while it is still winding down.
    #[test]
    fn a_slow_orderly_shutdown_is_not_forced_by_the_watchdog() {
        let orderly = Arc::new(AtomicBool::new(false));
        let (sender, receiver) = std::sync::mpsc::channel();
        let seen = orderly.clone();
        assert!(spawn_stalled_stderr_exit(
            Duration::from_millis(150),
            Duration::from_secs(30),
            libc::SIGTERM,
            move || seen.load(Ordering::SeqCst),
            move |code| sender.send(code).expect("send"),
        ));
        std::thread::sleep(Duration::from_millis(50));
        orderly.store(true, Ordering::SeqCst); // the shutdown starts inside the grace...
        assert!(
            receiver.recv_timeout(Duration::from_millis(900)).is_err(),
            "...and takes six times the grace: the watchdog must not force the exit"
        );
    }

    /// chela#339 round 1: standing down is bounded; a shutdown wedged past the cap is ended.
    #[test]
    fn an_orderly_shutdown_wedged_past_the_cap_is_still_forced() {
        let (sender, receiver) = std::sync::mpsc::channel();
        assert!(spawn_stalled_stderr_exit(
            Duration::from_millis(50),
            Duration::from_millis(300),
            libc::SIGINT,
            || true,
            move |code| sender.send(code).expect("send"),
        ));
        assert_eq!(
            receiver
                .recv_timeout(Duration::from_secs(5))
                .expect("forced"),
            128 + libc::SIGINT
        );
    }

    /// chela#339 round 1: a first-signal write that fails (EPIPE) is not a stall.
    #[test]
    fn a_failed_first_signal_write_does_not_start_the_stalled_exit() {
        struct Broken;
        impl std::io::Write for Broken {
            fn write(&mut self, _: &[u8]) -> std::io::Result<usize> {
                Err(std::io::ErrorKind::BrokenPipe.into())
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }
        chela_policy::bounded_stderr::set_stderr_for_tests(Some(std::rc::Rc::new(|| {
            Box::new(Broken)
        })));
        let guard = TerminalGuard {
            flag: Arc::new(AtomicBool::new(false)),
            cancel: || {},
        };
        let seen = AtomicI32::new(0);
        let mut signals = vec![Ok(libc::SIGTERM), Err(libc::EINVAL)].into_iter();
        collect_signals_with(
            guard,
            &seen,
            || signals.next().unwrap_or(Err(libc::EINVAL)),
            |_| panic!("no exit"),
            |_| panic!("a write error is not a stall"),
        );
        chela_policy::bounded_stderr::set_stderr_for_tests(None);
    }

    /// chela#80 item 1b: the session collector's `sigwait failed` line is bounded and goes
    /// through the override.
    #[test]
    fn session_sigwait_failure_line_is_bounded() {
        let recorder = StalledRecorder::default();
        let guard = TerminalGuard {
            flag: Arc::new(AtomicBool::new(false)),
            cancel: || {},
        };
        let seen = AtomicI32::new(0);
        recorder.install();
        let started = Instant::now();
        collect_signals(guard, &seen, || Err(libc::EINVAL), |_| {});
        let elapsed = started.elapsed();
        chela_policy::bounded_stderr::set_stderr_for_tests(None);
        assert!(
            elapsed < Duration::from_millis(500),
            "the sigwait failure took {elapsed:?}"
        );
        assert!(
            recorder.text().contains("chela: sigwait failed"),
            "the bounded override never saw the line: {:?}",
            recorder.text()
        );
    }

    /// chela#80 item 8: the plain loop's `sigwait failed` line is bounded and goes through
    /// the override.
    #[test]
    fn plain_sigwait_failure_line_is_bounded() {
        let recorder = StalledRecorder::default();
        let token = token_with(false);
        let turn_running = AtomicBool::new(false);
        recorder.install();
        let started = Instant::now();
        plain_signal_loop(&token, &turn_running, || Err(libc::EINVAL), |_| {});
        let elapsed = started.elapsed();
        chela_policy::bounded_stderr::set_stderr_for_tests(None);
        assert!(
            elapsed < Duration::from_millis(500),
            "the sigwait failure took {elapsed:?}"
        );
        assert!(
            recorder.text().contains("chela: sigwait failed"),
            "the bounded override never saw the line: {:?}",
            recorder.text()
        );
    }

    /// chela#80 item 2: the terminal Ctrl-C hook runs on the stdin reader. Its idle hint
    /// stalls on a wedged terminal; the first `0x03` still returns at once and the second
    /// reaches the forced exit within the bound, so the reader is never held by the hint.
    #[test]
    fn terminal_ctrl_c_hint_never_blocks_the_reader() {
        let recorder = StalledRecorder::default();
        recorder.install();
        let last = std::sync::Mutex::new(None);
        let token = token_with(false);
        let turn_running = AtomicBool::new(false);
        let stalled: Arc<dyn Fn(&str) + Send + Sync> =
            Arc::new(|_| std::thread::sleep(Duration::from_secs(3)));
        let hint = off_thread_hint_sink(stalled);
        let forced = Cell::new(None);
        let started = Instant::now();
        terminal_interrupt_hook(&last, &token, &turn_running, &*hint, |c| {
            forced.set(Some(c))
        });
        let first = started.elapsed();
        let first_forced = forced.get();
        terminal_interrupt_hook(&last, &token, &turn_running, &*hint, |c| {
            forced.set(Some(c))
        });
        let total = started.elapsed();
        chela_policy::bounded_stderr::set_stderr_for_tests(None);
        assert_eq!(first_forced, None, "the first Ctrl-C only hints");
        assert!(
            first < Duration::from_millis(100),
            "the reader waited {first:?} on the stalled hint"
        );
        assert_eq!(forced.get(), Some(130), "the second Ctrl-C forces the exit");
        assert!(
            total < Duration::from_millis(500),
            "the second Ctrl-C took {total:?}"
        );
    }

    /// chela#80 item 4 (and #78 item 3): the whole forced-exit sequence with a held
    /// `TTY_LOCK`, a failed apply, a renderer with a queued note and a stalled stderr
    /// together stays under 1.5 s (1.1 s by the documented accounting), and every
    /// diagnostic, the renderer note and the lock-less restore report included, reaches
    /// the bounded override.
    #[test]
    fn forced_exit_bound_holds_with_held_tty_lock_and_failed_apply() {
        let _lock = crate::plain_input::tty_test_lock();
        let renderer = Arc::new(Mutex::new(TextRenderer::new()));
        renderer
            .lock()
            .unwrap()
            .agent_note_inbox()
            .lock()
            .unwrap()
            .push("queued exit note".into());
        let _flush = ForceExitFlushReset::install(Some(Arc::downgrade(&renderer)));
        let recorder = StalledRecorder::default();
        recorder.install();
        crate::plain_input::test_seed_tty(0o17);
        let hold = crate::plain_input::test_hold_tty_lock();
        let token = token_with(false);
        let turn_running = AtomicBool::new(false);
        let mut signals = vec![Ok(libc::SIGTERM)].into_iter();
        let forced = Cell::new(None);
        let started = Instant::now();
        plain_signal_loop_with(
            &Default::default(),
            &token,
            &turn_running,
            || signals.next().unwrap_or(Err(libc::EINVAL)),
            |code| {
                forced.set(Some(code));
                plain_force_exit_sequence_with(&|| vec!["group 7: EPERM".to_string()], &|| {
                    crate::plain_input::restore_tty_with(&|_| false, true)
                });
            },
            Arc::new(|_| {}),
        );
        let elapsed = started.elapsed();
        drop(hold);
        chela_policy::bounded_stderr::set_stderr_for_tests(None);
        crate::plain_input::test_reset_tty();
        assert!(forced.get().is_some(), "no forced exit");
        assert!(
            elapsed < Duration::from_millis(1500),
            "forced exit took {elapsed:?} with a held TTY_LOCK on a stalled stderr"
        );
        let text = recorder.text();
        for expected in [
            "chela: received signal 15; exiting",
            "queued exit note",
            "\x1b[?2004l",
            "chela: terminal restore ran without the tty lock",
            "chela: could not restore terminal settings",
            "[chela] exit sweep, group 7: EPERM",
        ] {
            assert!(
                text.contains(expected),
                "the override never saw {expected:?}; it saw {text:?}"
            );
        }
        assert!(
            text.find("\x1b[?2004l") < text.find("[chela] exit sweep"),
            "the sweep report came before the restore: {text:?}"
        );
    }

    /// chela#60 item 2: the forced-exit flush never runs the renderer's destructor on the
    /// exit caller. The renderer's last other owner lets go while the helper's drain waits;
    /// whoever drops the last strong reference runs `Drop`, here stalled 600 ms and recorded
    /// by thread. The helper must be that thread, and the caller returns within its bound.
    /// Repeated: with a caller-side upgrade, which of caller and helper drops last is a race.
    #[test]
    fn force_exit_flush_never_drops_the_last_renderer_on_caller() {
        struct DropProbe(std::sync::mpsc::Sender<std::thread::ThreadId>);
        impl Drop for DropProbe {
            fn drop(&mut self) {
                let _ = self.0.send(std::thread::current().id());
                std::thread::sleep(Duration::from_millis(600));
            }
        }
        let _lock = crate::plain_input::tty_test_lock();
        for round in 0..4 {
            let (dropped_on, drops) = std::sync::mpsc::channel();
            let probe = DropProbe(dropped_on);
            let mut r = TextRenderer::new();
            r.set_agent_handle(Arc::new(move || {
                let _ = &probe;
                Vec::new()
            }));
            let renderer = Arc::new(Mutex::new(r));
            let inbox = renderer.lock().unwrap().agent_note_inbox();
            let _flush = ForceExitFlushReset::install(Some(Arc::downgrade(&renderer)));
            let held = inbox.lock().unwrap();
            let caller = std::thread::spawn(|| {
                let started = Instant::now();
                flush_force_exit_notes();
                (std::thread::current().id(), started.elapsed())
            });
            // The helper holds the renderer once its drain waits on the inbox held here.
            let deadline = Instant::now() + Duration::from_secs(2);
            while renderer.try_lock().is_ok() {
                assert!(
                    Instant::now() < deadline,
                    "round {round}: the flush never ran"
                );
                std::thread::sleep(Duration::from_millis(1));
            }
            drop(renderer);
            drop(held);
            let (caller_id, elapsed) = caller.join().expect("caller");
            let dropped = drops
                .recv_timeout(Duration::from_secs(3))
                .expect("the renderer was dropped");
            assert_ne!(
                dropped, caller_id,
                "round {round}: the renderer's destructor ran on the exit caller"
            );
            assert!(
                elapsed < Duration::from_millis(500),
                "round {round}: the forced-exit flush took {elapsed:?}"
            );
        }
    }

    /// chela#80 item 10: the PRODUCTION session forced-exit steps put the tty back BEFORE
    /// the group sweep, and are the real functions (not swapped or reverted).
    #[test]
    fn session_force_exit_production_steps_restore_before_the_group_sweep() {
        let restore = crate::plain_input::restore_tty_forced as fn() as usize;
        let kill_all = chela_providers::process_group::kill_all as fn() as usize;
        let steps = session_exit_steps();
        assert!(
            matches!(&steps[0], SessionExitStep::RestoreTty(f) if *f as usize == restore),
            "step 0 must be restore_tty_forced"
        );
        assert!(
            matches!(&steps[1], SessionExitStep::KillAll(f) if *f as usize == kill_all),
            "step 1 must be process_group::kill_all"
        );
    }

    /// chela#80 item 11: a forced-exit flush that misses its bound says so in one bounded
    /// line instead of dropping the result.
    #[test]
    fn a_missed_forced_exit_flush_is_reported() {
        let _lock = crate::plain_input::tty_test_lock();
        let renderer = Arc::new(Mutex::new(TextRenderer::new()));
        let inbox = renderer.lock().unwrap().agent_note_inbox();
        let _flush = ForceExitFlushReset::install(Some(Arc::downgrade(&renderer)));
        let recorder = StalledRecorder::default();
        recorder.install();
        let held = inbox.lock().unwrap();
        let started = Instant::now();
        flush_force_exit_notes();
        let elapsed = started.elapsed();
        drop(held);
        chela_policy::bounded_stderr::set_stderr_for_tests(None);
        assert!(
            elapsed < Duration::from_millis(700),
            "the missed flush took {elapsed:?}"
        );
        assert!(
            recorder
                .text()
                .contains("chela: queued notes were not flushed before exit"),
            "the override saw {:?}",
            recorder.text()
        );
    }

    /// chela#80 item 11: a renderer that stays busy loses the queued notes; the forced
    /// exit reports it instead of treating the finished helper as success.
    #[test]
    fn a_busy_renderer_at_forced_exit_is_reported() {
        let _lock = crate::plain_input::tty_test_lock();
        let renderer = Arc::new(Mutex::new(TextRenderer::new()));
        let _flush = ForceExitFlushReset::install(Some(Arc::downgrade(&renderer)));
        let recorder = StalledRecorder::default();
        recorder.install();
        let held = renderer.lock().unwrap();
        flush_force_exit_notes();
        drop(held);
        chela_policy::bounded_stderr::set_stderr_for_tests(None);
        assert!(
            recorder
                .text()
                .contains("chela: queued notes were not flushed before exit"),
            "the override saw {:?}",
            recorder.text()
        );
    }

    /// S2 (chela#1360): the installed forced-exit flush drains the renderer's queued notes.
    /// chela#61 item 10: serialised with the other tests of the process-wide renderer slot,
    /// which a guard clears even if an assertion panics.
    #[test]
    fn force_exit_flush_notes_drains_the_renderer() {
        let _lock = crate::plain_input::tty_test_lock();
        let renderer = Arc::new(Mutex::new(TextRenderer::new()));
        renderer
            .lock()
            .unwrap()
            .agent_note_inbox()
            .lock()
            .unwrap()
            .push("exit note".into());
        let _flush = ForceExitFlushReset::install(Some(Arc::downgrade(&renderer)));
        flush_force_exit_notes();
        assert!(
            renderer
                .lock()
                .unwrap()
                .agent_note_inbox()
                .lock()
                .unwrap()
                .is_empty(),
            "the forced-exit flush drains queued notes"
        );
    }

    /// S2 (chela#1360): the delivery watchdog holds only a `Weak`, so it cannot pin the
    /// renderer forever and starve `Drop` (which flushes queued notes).
    #[test]
    fn watchdog_does_not_pin_the_renderer() {
        let emitter = StreamEmitter::new(Box::new(std::io::sink()), "test-agent");
        let renderer = Arc::new(Mutex::new(TextRenderer::new()));
        let token = CancellationToken::new();
        let handle =
            spawn_delivery_watchdog(emitter.clone(), Some(Arc::clone(&renderer)), token.clone())
                .expect("spawn delivery watchdog");
        assert_eq!(
            Arc::strong_count(&renderer),
            1,
            "the watchdog must hold only a Weak, not a strong Arc"
        );
        emitter.note_delivery_failure();
        handle.join().expect("watchdog thread panicked");
    }
}
