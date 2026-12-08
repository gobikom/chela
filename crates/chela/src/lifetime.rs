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
                        io::stderr(),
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
                    let _ = watcher.observe(Op::Observe(Terminal::STOP));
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
                let _ = watchdog.observe(Op::Observe(Terminal::WALL));
                thread::sleep(forced.saturating_duration_since(Instant::now()));
                // Decide at Stage 2, before permitting diagnostic I/O.
                let Reply::Forced(terminal) = watchdog.outcome.apply(Op::Force) else {
                    unreachable!()
                };
                let _ = diagnostic.send(());
                let _ = written.recv_timeout(Duration::from_millis(100));
                force_exit(i32::from(terminal.code()));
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
        let detail = detail
            .filter(|_| terminal == candidate)
            .map(chela_transport::text::sanitize_one_line);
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

#[cfg(test)]
mod tests;

fn force_exit(code: i32) -> ! {
    #[cfg(unix)]
    // SAFETY: no Rust state is used after the forced exit; stdout cleanup could block.
    unsafe {
        libc::_exit(code)
    }
    #[cfg(not(unix))]
    std::process::exit(code)
}
