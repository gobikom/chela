//! Parent-process deadline and terminal publication for proactive one-shots.
use crate::outcome::{Op, Outcome, Reply, Terminal};
use chela_kernel::interrupt::CancellationToken;
use chela_transport::{
    CommitDecision, DeliveryFailure, EndReason, Event, FailureRecorder, StreamEmitter,
};
use std::io::{self, Write};
use std::sync::{mpsc, Arc, OnceLock};
use std::thread;
use std::time::{Duration, Instant};

const GRACE: Duration = Duration::from_secs(35);
const POLL: Duration = Duration::from_millis(25);
/// How long the forced-exit sweep waits after SIGTERM before SIGKILL (chela#1156, Q6).
const SWEEP_GRACE: Duration = Duration::from_secs(2);

/// How long the watchdog waits for a note (sweep failures, observe) to be written.
const SWEEP_NOTE_WAIT: Duration = Duration::from_millis(50);

/// The forced-exit sweep the watchdog runs at Stage 2, before `force_exit` (chela#1156).
/// Its failure lines are best effort: lost if stderr is stuck, never holding the exit.
fn forced_sweep() {
    let (failures, spawn_gate) = chela_rpc::sweep_for_exit(SWEEP_GRACE);
    let lines = failures
        .into_iter()
        .map(|f| format!("[chela] exit sweep, {f}"));
    report_detached(lines.collect(), write_lines, SWEEP_NOTE_WAIT);
    std::mem::forget(spawn_gate);
}

/// Writes `lines` to stderr in one write; a failed write is dropped (never a panic).
fn write_lines(lines: Vec<String>) {
    let text: String = lines.iter().map(|line| format!("{line}\n")).collect();
    let _ = io::stderr().write_all(chela_transport::scrub::final_mask(&text).as_bytes());
}

/// Runs `write(lines)` on a detached thread and waits at most `wait` for it: at a forced
/// exit stderr may be full (a write blocks) or broken, and nothing may keep the watchdog
/// from `force_exit`. True when the write finished in time.
fn report_detached(
    lines: Vec<String>,
    write: impl FnOnce(Vec<String>) + Send + 'static,
    wait: Duration,
) -> bool {
    if lines.is_empty() {
        return true;
    }
    let (done, finished) = mpsc::channel();
    let spawned = thread::Builder::new()
        .name("chela-sweep-note".into())
        .spawn(move || {
            write(lines);
            let _ = done.send(());
        });
    spawned.is_ok() && finished.recv_timeout(wait).is_ok()
}

pub(crate) trait StopProbe: Send + Sync {
    fn probe(&self, observe: &mut dyn FnMut());
}

pub(crate) struct RunStop(pub std::path::PathBuf, pub Option<String>);
impl StopProbe for RunStop {
    fn probe(&self, observe: &mut dyn FnMut()) {
        crate::proactive::probe_one_shot_stop(&self.0, self.1.as_deref(), observe);
    }
}

type Publication = (EndReason, Option<String>);

#[derive(Clone)]
pub(crate) struct Lifetime {
    deadline: Instant,
    outcome: Arc<Outcome>,
    probe: Arc<dyn StopProbe>,
    publication: Arc<OnceLock<Publication>>,
    pub token: CancellationToken,
}

impl Lifetime {
    fn new(deadline: Instant, probe: Arc<dyn StopProbe>) -> Self {
        Self {
            deadline,
            outcome: Arc::default(),
            probe,
            publication: Arc::default(),
            token: CancellationToken::new(),
        }
    }

    pub fn arm(t0: Instant, wall: Duration, probe: Option<Arc<dyn StopProbe>>) -> io::Result<Self> {
        let overflow = || io::Error::other("max-wall overflow");
        let deadline = t0.checked_add(wall).ok_or_else(overflow)?;
        let forced = deadline.checked_add(GRACE).ok_or_else(overflow)?;
        let probe = match probe {
            Some(probe) => probe,
            None => Arc::new(RunStop(
                chela_kernel::default_home().map_err(io::Error::other)?,
                None,
            )),
        };
        let lifetime = Self::new(deadline, probe);
        let (diagnostic, request) = mpsc::channel::<()>();
        let (ack, written) = mpsc::channel();
        thread::Builder::new()
            .name("chela-wall-diagnostic".into())
            .spawn(move || {
                if request.recv().is_ok() {
                    let _ = writeln!(
                        chela_transport::scrub::FinalMaskWriter::new(std::io::stderr()),
                        "[proactive] max-wall grace expired; forcing parent exit"
                    );
                    let _ = ack.send(());
                }
            })?;
        let watcher = lifetime.clone();
        thread::Builder::new()
            .name("chela-stop-watch".into())
            .spawn(move || loop {
                let mut stopped = false;
                watcher.probe.probe(&mut || {
                    stopped = true;
                    note_observe(Terminal::STOP, watcher.observe(Op::Observe(Terminal::STOP)));
                });
                if stopped {
                    break;
                }
                thread::sleep(POLL);
            })?;
        let watchdog = lifetime.clone();
        thread::Builder::new()
            .name("chela-wall-watch".into())
            .spawn(move || {
                thread::sleep(deadline.saturating_duration_since(Instant::now()));
                note_observe(
                    Terminal::WALL,
                    watchdog.observe(Op::Observe(Terminal::WALL)),
                );
                thread::sleep(forced.saturating_duration_since(Instant::now()));
                // Decide at Stage 2, before permitting diagnostic I/O.
                #[cfg(unix)]
                let _exit = crate::interactive_signals::one_shot_exit();
                force_exit(stage_two(
                    &watchdog.outcome,
                    || {
                        let _ = diagnostic.send(());
                        let _ = written.recv_timeout(Duration::from_millis(100));
                    },
                    forced_sweep,
                ));
            })?;
        Ok(lifetime)
    }

    fn observe(&self, op: Op) -> Reply {
        let reply = self.outcome.apply(op);
        self.token.cancel();
        reply
    }

    pub fn latch(&self, terminal: Terminal) {
        let _ = self.observe(Op::Observe(terminal));
    }

    pub fn checkpoint(&self) -> Option<Terminal> {
        let mut stopped = false;
        self.probe.probe(&mut || {
            stopped = true;
            let events: &'static [Terminal] = if Instant::now() >= self.deadline {
                &[Terminal::WALL, Terminal::STOP]
            } else {
                &[Terminal::STOP]
            };
            let _ = self.observe(Op::ObserveMany(events));
        });
        if !stopped && Instant::now() >= self.deadline {
            let _ = self.observe(Op::ObserveMany(&[Terminal::WALL]));
        }
        self.outcome.latched()
    }

    pub fn admit_mcp(&self) -> bool {
        self.checkpoint().is_none()
    }

    /// P-ONE-SHOT-PANIC-BOUNDARY (A6.33, A6.34): runs `body`. A panic that escapes it
    /// after `armed` has a lifetime latches INTERNAL, then `finish` runs once with that
    /// lifetime and the panic text as detail. Before arm, the panic resumes unchanged.
    pub fn panic_boundary<'a, C, R>(
        armed: impl FnOnce() -> Option<(&'a Self, C)>,
        body: impl FnOnce() -> R,
        finish: impl FnOnce(&'a Self, C, Terminal, &str) -> R,
    ) -> R {
        std::panic::catch_unwind(std::panic::AssertUnwindSafe(body)).unwrap_or_else(|payload| {
            let Some((life, context)) = armed() else {
                std::panic::resume_unwind(payload)
            };
            let detail = format!("panic during one-shot: {}", panic_text(&*payload));
            life.latch(Terminal::INTERNAL);
            finish(life, context, Terminal::INTERNAL, &detail)
        })
    }

    fn commit_publication(
        &self,
        publication: Publication,
        commit: impl FnOnce() -> Reply,
    ) -> Reply {
        // Only the claimed owner calls this, after the authoritative flush.
        // Release the initialized pair before Outcome's AcqRel Commit.
        let stored = self.publication.set(publication);
        debug_assert!(stored.is_ok());
        commit()
    }

    pub fn finish(
        &self,
        emitter: &StreamEmitter,
        candidate: Terminal,
        events: (Option<Event>, Event, Option<&str>),
        text: bool,
        teardown: impl FnOnce(&dyn FailureRecorder) -> io::Result<()>,
        diagnose: impl Fn(&str, &io::Error),
    ) -> Reply {
        match self.outcome.apply(Op::Claim) {
            Reply::Ok => {}
            reply => return reply,
        }
        emitter.seal();
        // P-FINALIZE-NO-PANIC (A6.32): after Claim, a panic in teardown, delivery or a
        // diagnostic must not escape before published_exit.
        let diagnose = |kind: &str, error: &io::Error| {
            let _ = guarded("diagnostic", || {
                diagnose(kind, error);
                Ok(())
            });
        };
        if let Err(error) = guarded("teardown", || teardown(self)) {
            self.record(DeliveryFailure::SpinnerCleanup);
            diagnose("teardown-failed", &error);
        }
        self.checkpoint();
        let admitted = self.outcome.apply(Op::Admit(candidate));
        let Reply::Admitted(terminal) = admitted else {
            return admitted;
        };
        let reason = match (terminal.code(), terminal.reason()) {
            (0, _) => EndReason::TaskFinished,
            (2 | 6, _) => EndReason::Usage,
            (8, _) => EndReason::Stopped,
            (9, _) => EndReason::MaxWall,
            (10, 5) => EndReason::DeliveryFailed,
            (10, 6) => EndReason::TerminalWriteFailed,
            _ => EndReason::TaskError,
        };
        let (mut task, mut end, detail) = events;
        // B65 #1312: credential shapes as well as the control strip (`wire_safe`'s scrub).
        let detail = detail
            .filter(|_| terminal == candidate)
            .map(chela_transport::scrub::scrub_one_line);
        let reason_name = serde_json::to_value(reason)
            .ok()
            .and_then(|v| v.as_str().map(str::to_owned))
            .unwrap_or_else(|| "task_error".into());
        if let Some(Event::TaskEnd { exit_reason, .. }) = &mut task {
            *exit_reason = Some(reason_name.clone());
        }
        if let Event::ProcessEnd {
            exit_code,
            reason: wire_reason,
            ..
        } = &mut end
        {
            *exit_code = i32::from(terminal.code());
            *wire_reason = Some(reason);
        }
        let line = text.then(|| {
            let suffix = detail.as_ref().map_or(String::new(), |s| format!(": {s}"));
            format!(
                "chela: process_end code={} reason={reason_name}{suffix}\n",
                terminal.code()
            )
        });
        let mut reply = admitted;
        let emitted = guarded("terminal delivery", || {
            emitter.emit_terminal(task.as_ref(), &end, line.as_deref(), || {
                reply =
                    self.commit_publication((reason, detail), || self.outcome.apply(Op::Commit));
                if matches!(reply, Reply::Committed { .. }) {
                    CommitDecision::Tee
                } else {
                    CommitDecision::NoTee
                }
            })
        });
        if let Err(error) = emitted {
            if matches!(reply, Reply::Admitted(_)) {
                reply = self.outcome.apply(Op::Fail);
            }
            diagnose("terminal-write-failed", &error);
        }
        reply
    }
}

impl FailureRecorder for Lifetime {
    fn record(&self, _: DeliveryFailure) {
        let reply = self.outcome.apply(Op::Observe(Terminal::DELIVERY_FAILED));
        debug_assert!(
            !matches!(reply, Reply::Lost(terminal) if terminal == Terminal::DONE),
            "strict producer survived the seal and teardown"
        );
        self.token.cancel();
    }
}

/// The text of a caught panic payload (A6.32 M3).
pub(crate) fn panic_text(payload: &(dyn std::any::Any + Send)) -> &str {
    payload
        .downcast_ref::<&str>()
        .copied()
        .or_else(|| payload.downcast_ref::<String>().map(String::as_str))
        .unwrap_or("non-string panic payload")
}

/// Runs `f`, turning a panic into an error that names `what` and the payload.
fn guarded<T>(what: &str, f: impl FnOnce() -> io::Result<T>) -> io::Result<T> {
    std::panic::catch_unwind(std::panic::AssertUnwindSafe(f)).unwrap_or_else(|payload| {
        let text = panic_text(&*payload);
        Err(io::Error::other(format!("panic during {what}: {text}")))
    })
}

/// Stage 2 of the forced exit: decide the code first (before any I/O), permit the
/// diagnostic, sweep every tracked process group (chela#1156), and return the code.
fn stage_two(outcome: &Outcome, announce: impl FnOnce(), sweep: impl FnOnce()) -> i32 {
    let Reply::Forced(terminal) = outcome.apply(Op::Force) else {
        unreachable!()
    };
    announce();
    sweep();
    i32::from(terminal.code())
}

/// chela#1212: a watcher's `observe` reply worth a line. `Ok` and `Lost` (the normal race
/// between STOP and WALL) are not; anything else would be a broken precondition.
fn observe_note(event: Terminal, reply: Reply) -> Option<String> {
    match reply {
        Reply::Ok | Reply::Lost(_) => None,
        reply => Some(format!(
            "[proactive] lifetime: observe {} got {reply:?}",
            event.code()
        )),
    }
}

/// Writes `observe_note`'s line, if any, to stderr.
fn note_observe(event: Terminal, reply: Reply) {
    if let Some(line) = observe_note(event, reply) {
        // The watchdog calls this too: never block it on stderr.
        report_detached(vec![line], write_lines, SWEEP_NOTE_WAIT);
    }
}

fn force_exit(code: i32) -> ! {
    #[cfg(unix)]
    // SAFETY: no Rust state is used after the forced exit; stdout cleanup could block.
    unsafe {
        libc::_exit(code)
    }
    #[cfg(not(unix))]
    std::process::exit(code)
}

#[cfg(test)]
mod tests;

/// chela#1156/#1212 (B52): stage 2 and the observe notes. Inline, so the LOC gate counts them
/// as tests (`lifetime/tests.rs` has no `#[cfg(test)]` of its own).
#[cfg(test)]
mod stage_two_tests {
    use super::*;

    /// chela#1156: stage 2 decides, announces, then sweeps the tracked groups, and only then
    /// returns the code `force_exit` uses.
    #[test]
    fn stage_two_sweeps_before_exit() {
        let o = Outcome::default();
        assert_eq!(o.apply(Op::Observe(Terminal::WALL)), Reply::Ok);
        let log = std::cell::RefCell::new(Vec::new());
        assert_eq!(
            stage_two(
                &o,
                || log.borrow_mut().push("announce"),
                || log.borrow_mut().push("sweep")
            ),
            9
        );
        assert_eq!(*log.borrow(), ["announce", "sweep"]);
    }

    /// An earlier STOP keeps its code through the forced exit.
    #[test]
    fn stage_two_keeps_an_earlier_stop() {
        let o = Outcome::default();
        assert_eq!(o.apply(Op::Observe(Terminal::STOP)), Reply::Ok);
        assert_eq!(stage_two(&o, || {}, || {}), 8);
    }

    /// Nothing observed: the forced exit is a max-wall exit.
    #[test]
    fn stage_two_open_is_wall() {
        assert_eq!(stage_two(&Outcome::default(), || {}, || {}), 9);
    }

    /// chela#1212: only an unexpected observe reply is logged (Q8).
    #[test]
    fn observe_note_logs_only_unexpected_replies() {
        assert_eq!(observe_note(Terminal::STOP, Reply::Ok), None);
        assert_eq!(
            observe_note(Terminal::STOP, Reply::Lost(Terminal::WALL)),
            None
        );
        assert_eq!(
            observe_note(Terminal::WALL, Reply::InProgress),
            Some("[proactive] lifetime: observe 9 got InProgress".to_string())
        );
    }

    /// Sweep failure lines are written off the watchdog thread, exactly as given.
    #[test]
    fn report_detached_writes_the_lines() {
        let got = Arc::new(std::sync::Mutex::new(Vec::new()));
        let sink = Arc::clone(&got);
        let lines = vec!["group 7: x".to_string(), "group 8: y".to_string()];
        let finished = report_detached(
            lines,
            move |lines| sink.lock().unwrap().extend(lines),
            Duration::from_secs(5),
        );
        assert!(finished);
        assert_eq!(*got.lock().unwrap(), ["group 7: x", "group 8: y"]);
    }

    /// A blocked or panicking stderr write never holds or kills the watchdog.
    #[test]
    fn report_detached_never_blocks_or_panics_the_caller() {
        let (release, blocked) = mpsc::channel::<()>();
        let finished = report_detached(
            vec!["line".to_string()],
            move |_| {
                let _ = blocked.recv();
            },
            Duration::from_millis(10),
        );
        assert!(!finished, "a blocked write is abandoned after the wait");
        drop(release);
        let finished = report_detached(
            vec!["line".to_string()],
            |_| panic!("stderr closed"),
            Duration::from_secs(5),
        );
        assert!(!finished, "a panicking write stays on its own thread");
        assert!(report_detached(
            Vec::new(),
            |_| panic!("not called"),
            Duration::ZERO
        ));
    }

    /// The watchdog really calls the sweep before `force_exit` (source pin).
    #[test]
    fn watchdog_calls_the_sweep() {
        let prod = include_str!("lifetime.rs");
        let prod = prod.split("#[cfg(test)]").next().unwrap();
        assert!(prod.contains("let _exit = crate::interactive_signals::one_shot_exit();\n                force_exit(stage_two("));
        assert_eq!(prod.matches("sweep_for_exit(SWEEP_GRACE)").count(), 1);
        assert_eq!(prod.matches("forced_sweep,").count(), 1);
        assert_eq!(
            prod.matches("report_detached(vec![line], write_lines, SWEEP_NOTE_WAIT)")
                .count(),
            1
        );
        assert_eq!(
            prod.matches("fn forced_sweep() {\n    let (failures, spawn_gate) = chela_rpc::sweep_for_exit(SWEEP_GRACE);\n").count(),
            1
        );
        assert_eq!(
            prod.matches("report_detached(lines.collect(), write_lines, SWEEP_NOTE_WAIT)")
                .count(),
            1
        );
        assert!(prod.contains("std::mem::forget(spawn_gate);"));
        assert_eq!(prod.matches("force_exit(stage_two(").count(), 1);
        assert_eq!(prod.matches("let _ = watcher.observe(").count(), 0);
        assert_eq!(prod.matches("let _ = watchdog.observe(").count(), 0);
    }
}
