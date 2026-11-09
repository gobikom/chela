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

use std::io::Write as _;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use chela_kernel::interrupt::CancellationToken;
use chela_transport::{EndReason, ExitCode};

/// chela#651 P1a (L2 I2): best-effort diagnostics only — never let a failed
/// `eprintln!` turn a signal-handling bug into a panic (session mode's
/// stderr can be a log file on a full disk).
macro_rules! elog {
    ($($arg:tt)*) => {{
        let _ = writeln!(std::io::stderr(), $($arg)*);
    }};
}

/// The terminal-signal set (SIGTERM/SIGINT/SIGHUP/SIGQUIT).
///
/// chela#827 PR-A review (High, security-reviewer): SIGQUIT was missing here
/// while `reset_terminal_signals_to_default` resets it to `SIG_DFL` along
/// with the other three — the mismatch let a plain Ctrl-\ bypass `sigwait`
/// entirely and hit the OS default action directly, which never runs
/// `process_group::kill_all()`, orphaning this PR's newly process-group-
/// isolated bash/subagent children. Blocking it here routes it through the
/// same collector loop as SIGHUP/SIGTERM (both modes share this set).
pub(crate) fn terminal_sigset() -> Result<libc::sigset_t, String> {
    // SAFETY: sigset_t manipulation only.
    unsafe {
        let mut set: libc::sigset_t = std::mem::zeroed();
        if libc::sigemptyset(&mut set) != 0 {
            return Err("sigemptyset failed".to_string());
        }
        for signal in [libc::SIGTERM, libc::SIGINT, libc::SIGHUP, libc::SIGQUIT] {
            if libc::sigaddset(&mut set, signal) != 0 {
                return Err("sigaddset failed".to_string());
            }
        }
        Ok(set)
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
pub(crate) fn collect_signals<F: Fn()>(
    guard: TerminalGuard<F>,
    seen: &AtomicBool,
    mut wait: impl FnMut() -> Result<libc::c_int, libc::c_int>,
    exit: impl Fn(libc::c_int),
) {
    let mut guard = Some(guard);
    loop {
        match wait() {
            Ok(signal) if guard.is_some() => {
                elog!("chela: received signal {signal}; ending the session");
                seen.store(true, Ordering::SeqCst);
                drop(guard.take()); // publish + cancel
            }
            Ok(signal) => {
                elog!("chela: second signal {signal}; exiting without waiting for the turn");
                exit(128 + signal);
                return;
            }
            Err(libc::EINTR) => {}
            Err(error) => {
                elog!("chela: sigwait failed ({error}); failing the session closed");
                return;
            }
        }
    }
}

/// The sigwait collector. On a terminal signal it cancels the running turn
/// (which then ends `interrupted`) and records the signal; if the thread ends
/// any other way (sigwait error, panic) a drop guard still marks it exited,
/// and the supervisor fails the session closed.
pub(crate) struct SignalThread {
    pub(crate) exited: Arc<AtomicBool>,
    pub(crate) collected: Arc<AtomicBool>,
}

impl SignalThread {
    /// Spawn the collector. `prepare_process_signals` must already have run.
    pub(crate) fn spawn(token: CancellationToken) -> Result<Self, String> {
        let set = terminal_sigset()?;
        let exited = Arc::new(AtomicBool::new(false));
        let collected = Arc::new(AtomicBool::new(false));
        let guard = TerminalGuard {
            flag: exited.clone(),
            cancel: move || token.cancel(),
        };
        let seen = collected.clone();
        std::thread::Builder::new()
            .name("chela-signal".to_string())
            .spawn(move || {
                collect_signals(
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
                    |code| {
                        // chela#651 P1a-int: no bash or agent tree outlives a
                        // forced exit (they run in their own process groups).
                        chela_providers::process_group::kill_all();
                        // SAFETY: immediate process exit; no Rust state is relied on after it.
                        unsafe { libc::_exit(code) }
                    },
                );
            })
            .map_err(|error| format!("spawn signal thread: {error}"))?;
        Ok(Self { exited, collected })
    }

    /// `Some` once the thread has ended: the clean signal exit, or its death.
    pub(crate) fn outcome(&self) -> Option<(ExitCode, EndReason)> {
        if !self.exited.load(Ordering::SeqCst) {
            None
        } else if self.collected.load(Ordering::SeqCst) {
            Some((ExitCode::Clean, EndReason::Signal))
        } else {
            // Exit 10, the fail-closed terminal path. Session mode reaches
            // it through this `outcome()`; plain `--interactive` has its own
            // `PlainSignalThread::is_dead()` latch instead (chela#827 PR-A,
            // checked in `run_interactive`'s REPL loop in `main.rs`).
            Some((ExitCode::Internal, EndReason::SignalThreadDead))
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
    pub(crate) fn begin(running: &'a AtomicBool) -> Self {
        running.store(true, Ordering::SeqCst);
        Self { running }
    }
}

impl Drop for TurnGuard<'_> {
    fn drop(&mut self) {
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
) -> Result<PlainSignalThread, String> {
    let set = terminal_sigset()?;
    let exited = Arc::new(AtomicBool::new(false));
    let cancel_token = token.clone();
    let guard = PlainSignalGuard {
        exited: exited.clone(),
        cancel: move || cancel_token.cancel(),
    };
    std::thread::Builder::new()
        .name("chela-signal".to_string())
        .spawn(move || {
            let _guard = guard;
            plain_signal_loop(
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
                |code| {
                    chela_providers::process_group::kill_all();
                    // SAFETY: immediate process exit; no Rust state relied on after it.
                    unsafe { libc::_exit(code) }
                },
            );
        })
        .map_err(|error| format!("spawn signal thread: {error}"))?;
    Ok(PlainSignalThread { exited })
}

/// Generic over the wait and the force-exit so a test can drive it without
/// real signals or ending the test process.
fn plain_signal_loop(
    token: &CancellationToken,
    turn_running: &AtomicBool,
    mut wait: impl FnMut() -> Result<libc::c_int, libc::c_int>,
    force_exit: impl Fn(libc::c_int),
) {
    let mut last_int: Option<Instant> = None;
    loop {
        match wait() {
            Ok(libc::SIGINT) => {
                let now = Instant::now();
                let double_tap =
                    last_int.is_some_and(|prev| now.duration_since(prev) < DOUBLE_SIGNAL_WINDOW);
                if double_tap {
                    elog!("chela: second SIGINT; exiting");
                    force_exit(130);
                    return; // unreachable in production: force_exit always _exits
                }
                last_int = Some(now);
                if turn_running.load(Ordering::SeqCst) {
                    token.cancel();
                } else {
                    elog!("chela: Ctrl-C again to exit");
                }
            }
            Ok(signal) => {
                elog!("chela: received signal {signal}; exiting");
                force_exit(128 + signal);
                return; // unreachable in production: force_exit always _exits
            }
            Err(libc::EINTR) => {}
            Err(error) => {
                elog!("chela: sigwait failed ({error}); signal handling stopped");
                return;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::Cell;

    fn token_with(cancelled: bool) -> CancellationToken {
        let token = CancellationToken::new();
        if cancelled {
            token.cancel();
        }
        token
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
        let seen = AtomicBool::new(false);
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
        assert!(seen.load(Ordering::SeqCst));
        assert_eq!(forced.get(), Some(128 + libc::SIGINT));

        // One signal only: the session ends normally and nothing is forced.
        let (exited, seen) = (Arc::new(AtomicBool::new(false)), AtomicBool::new(false));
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
        assert!(exited.load(Ordering::SeqCst) && seen.load(Ordering::SeqCst));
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
        let guard = TurnGuard::begin(&running);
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
}
