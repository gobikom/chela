//! The always-running input reader thread and the demux (plan "Concurrent
//! input").
//!
//! The reader owns the input source (framed stdin, or the input spool in
//! session-dir mode) for the whole session. Its death is FATAL and detected:
//! it runs under `catch_unwind` and, on any exit (EOF, error, panic), sends a
//! terminal `ReaderDead` on the demux channel, which the supervisor turns into
//! the fail-closed path (exit 10).
//!
//! Demux by class, all decided HERE at arrival time (the supervisor may be
//! inside a turn and cannot drain messages):
//! - Control: `interrupt` cancels the running turn (or is rejected with
//!   `no_turn_running`); `end` cancels any running turn and stops the reader;
//!   an accepted `attach_hello` opens a new epoch.
//! - `steer`: routed to the running turn's inbox or queued as a prompt.
//! - Work (`prompt`): admitted to the shared bounded FIFO (64) and acked
//!   `accepted`, or acked `rejected: queue_full` — never dropped silently.
//! - Authority frames (P1b `approval_answer`, P1d `plan_decision`) go to their
//!   pending registry and are acked by its verdict; P1c requests are work.
//!
//! Unauthenticated lines and stale-hello copies get no per-line event; they
//! feed `input_rejected` / `attach_rejected` aggregates emitted at most once
//! per second each, with the last batch flushed when the reader exits.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, Receiver, RecvTimeoutError, Sender};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use super::input::{wait_readable, Frame, FrameKind, FrameVerifier, RejectReason, Verified};
use super::session::{BoundedLine, InputSpoolTail, LineSplitter};
use super::{INPUT_LINE_MAX_BYTES, REJECT_AGGREGATE_INTERVAL, WORK_QUEUE_CAPACITY};
use crate::{AckStatus, InputDisposition};

/// What the reader sends the supervisor.
#[derive(Debug)]
pub enum ReaderMessage {
    /// A work frame was admitted to the shared queue (wake-up only).
    WorkQueued,
    /// `end` arrived: the running turn (if any) was already cancelled; shut down.
    End,
    /// Aggregated unauthenticated ingress → `input_rejected {count, bytes}`.
    InputRejected { count: u64, bytes: u64 },
    /// Aggregated stale `attach_hello` copies → `attach_rejected {count}`.
    AttachRejected { count: u64 },
    /// The reader is DONE (EOF, error, panic). Terminal: fail-closed.
    ReaderDead { error: String },
}

/// Where the reader reads from.
pub enum InputSource {
    /// Framed stdin (fd 0, read raw — nothing was buffered by the handshake).
    Stdin,
    /// The session dir's input spool, tailed in file order.
    Spool(std::path::PathBuf),
}

/// How the reader emits acks/events (the emitter, in production).
pub trait ReaderEventSink: Send + Sync {
    /// `input_ack` for an authenticated frame.
    fn input_ack(&self, id: &str, status: AckStatus, reason: Option<RejectReason>);
    /// `attach_changed {epoch, nonce_c}`.
    fn attach_changed(&self, epoch: u64, nonce_c: &str);
    /// `input_received` for accepted work with frame number `n`.
    fn input_received(&self, n: u64, disposition: InputDisposition, waiting: usize);
    /// chela#782: the answer to a framed `bg` with empty args. `None` means a source
    /// panicked (state unavailable). Emits `bg_state`, then the `command_reply`.
    fn bg_answer(&self, input_id: &str, answer: Option<&BgAnswer>);
    /// chela#782: the answer to a framed `bg_stop`. Emits `bg_stopped`, then the
    /// `command_reply`.
    fn bg_stopped(&self, input_id: &str, target: &str, outcome: crate::BgStopOutcome);
}

/// The reader's handle on "cancel the running turn now" — a tiny trait, not a
/// dependency on chela-kernel's `CancellationToken` (transport cannot depend
/// on kernel). The cancel runs IN THE READER THREAD, because the supervisor is
/// inside `run_turn` and cannot drain messages until the turn returns.
pub trait InterruptSink: Send + Sync {
    fn interrupt_now(&self);
}

/// chela#782: what a framed `bg` with empty args reports, from one snapshot.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BgAnswer {
    /// At most 50 items, agents first, then monitors, oldest first.
    pub items: Vec<crate::BgStateItem>,
    /// Accepted background helpers not listed in `items`: waiting for a slot,
    /// starting, or just ending.
    pub queued: usize,
    /// Items left out over the 50-item limit.
    pub omitted: usize,
    /// The prose `/bg` replies with.
    pub reply: String,
}

/// chela#782: the read-only background snapshot for a framed `bg` with empty args,
/// called on the reader thread. A panic makes the whole state unavailable.
pub trait BackgroundQuery: Send + Sync {
    fn read(&self) -> BgAnswer;
    /// Ask the monitor list `source` to stop `monitor_id` started at `started_ms`.
    fn stop(
        &self,
        source: crate::BgStateSource,
        monitor_id: &str,
        started_ms: u64,
    ) -> crate::BgStopOutcome;
}

/// The kernel's steering inbox, behind a trait for the same reason.
pub trait SteerInbox: Send + Sync {
    fn open(&self);
    /// False when it is closed: the text was not taken.
    fn offer(&self, text: &str, slot: usize) -> bool;
    /// Closes the inbox and returns the turn-local slots of its unread steers.
    fn close(&self) -> Vec<usize>;
}

/// Acks frames that will never run `not_delivered`, each steer in a merged prompt too.
pub fn not_delivered<'a>(sink: &dyn ReaderEventSink, frames: impl IntoIterator<Item = &'a Frame>) {
    let reason = Some(RejectReason::NotDelivered);
    let refuse = |id: &str| sink.input_ack(id, AckStatus::Rejected, reason);
    for frame in frames {
        match frame.payload.get(STEER_IDS).and_then(|ids| ids.as_array()) {
            Some(ids) if frame.kind == FrameKind::Steer => {
                ids.iter().filter_map(|id| id.as_str()).for_each(refuse);
            }
            _ => refuse(frame.id().unwrap_or("")),
        }
    }
}

/// The ids of the steers merged into a queued [`FrameKind::Steer`] frame.
const STEER_IDS: &str = "steer_ids";

/// State shared by the reader (admission) and the supervisor (consumption).
#[derive(Default)]
pub struct Demux {
    queue: Mutex<WorkQueue>,
    turn_running: Arc<AtomicBool>,
    /// Counts turn starts and ends: odd while a turn runs, so a late interrupt is told apart
    /// from one meant for the turn that runs now.
    turn_generation: std::sync::atomic::AtomicU64,
    /// Set once the session is ending (`end`, or the spool latch). Lock-free
    /// on purpose: the spool-failure hook sets it from inside the emitter
    /// lock, and the reader takes the queue lock BEFORE the emitter lock, so
    /// taking the queue lock here could deadlock.
    halted: AtomicBool,
    stdin_closed: AtomicBool,
    /// Offered to and closed only under the queue lock, so a steer is always on one side of the
    /// turn's end. `None`: a steer is a prompt.
    steering: Option<Arc<dyn SteerInbox>>,
}

impl Demux {
    #[must_use]
    pub fn stdin_closed(&self) -> bool {
        self.stdin_closed.load(Ordering::SeqCst)
    }

    #[must_use]
    pub fn with_steering(inbox: Arc<dyn SteerInbox>) -> Self {
        Self {
            steering: Some(inbox),
            ..Self::default()
        }
    }

    /// Right before a prompt's turn runs: it takes steers until [`Self::end_turn`].
    pub fn open_steering(&self) {
        let _queue = self.lock();
        self.steering.iter().for_each(|inbox| inbox.open());
    }

    /// Finish the turn, rejecting unread reply-only steers before queuing the ordinary leftovers.
    #[must_use]
    pub fn end_turn(
        &self,
        sink: &dyn ReaderEventSink,
        discard: impl FnOnce() -> bool,
    ) -> Option<Frame> {
        let mut queue = self.lock();
        self.set_turn_running_locked(false);
        let left = self
            .steering
            .as_ref()
            .map_or_else(Vec::new, |inbox| inbox.close());
        let mut steers = Vec::new();
        for (slot, (frame, applied)) in std::mem::take(&mut queue.steers).into_iter().enumerate() {
            if only_this_reply(&frame) {
                if !applied {
                    not_delivered(sink, [&frame]);
                }
            } else if left.contains(&slot) {
                steers.push(frame);
            }
        }
        let mut merged = steers.first()?.clone();
        let texts: Vec<_> = steers.iter().map(steer_text).collect();
        let ids: Vec<_> = steers.iter().filter_map(Frame::id).collect();
        merged.payload = serde_json::Map::from_iter([
            ("text".to_string(), texts.join("\n\n").into()),
            (STEER_IDS.to_string(), ids.into()),
        ]);
        if queue.closed || self.is_halted() || discard() {
            return Some(merged);
        }
        queue.queue.push_front(merged);
        None
    }

    /// The kernel offers this batch just before its request, which may still not be sent.
    /// Report newly applied steers under the admission lock so receipts always come first.
    /// Frame numbers restart when a client reattaches, so the receipt names ids.
    pub fn steer_applied(&self, slots: &[usize], report: impl FnOnce(Vec<String>)) {
        let mut queue = self.lock();
        let input_ids: Vec<_> = slots
            .iter()
            .filter_map(|&slot| {
                let (frame, applied) = &mut queue.steers[slot];
                (!std::mem::replace(applied, true)).then(|| frame.id().map(str::to_string))?
            })
            .collect();
        if !input_ids.is_empty() {
            report(input_ids);
        }
    }

    /// Resolve the popped frame as taken or `not_delivered` without letting a receipt overtake it.
    pub fn with_waiting(&self, report: impl FnOnce(usize)) {
        let mut queue = self.lock();
        queue.in_flight = false;
        report(queue.len());
    }

    /// Check for room to start a wake without holding the lock during the decision.
    #[must_use]
    pub fn is_idle(&self) -> bool {
        self.lock().is_empty() && !self.is_halted()
    }

    /// Pop the next queued work frame (supervisor side, at turn boundaries).
    /// With receipts enabled, the caller must resolve it with [`Self::with_waiting`].
    /// `None` once halted: no queued work starts after `end` or a spool
    /// failure; the remainder is drained and acked `not_delivered`.
    pub fn pop(&self, input_events: bool) -> Option<Frame> {
        if self.is_halted() {
            return None;
        }
        let mut queue = self.lock();
        debug_assert!(!queue.in_flight);
        let frame = queue.pop()?;
        queue.in_flight = input_events;
        Some(frame)
    }

    /// Stop the session's input side: no more work is admitted or started,
    /// and the reader stops consuming. Lock-free; idempotent.
    pub fn halt(&self) {
        self.halted.store(true, Ordering::SeqCst);
    }

    #[must_use]
    pub fn is_halted(&self) -> bool {
        self.halted.load(Ordering::SeqCst)
    }

    /// Halt, close admission and return every frame still queued, so the
    /// caller can ack each `not_delivered`. After this, the reader acks any
    /// new work `not_delivered` itself — nothing is accepted that will never
    /// run.
    pub fn close_and_drain(&self) -> Vec<Frame> {
        self.halt();
        let mut queue = self.lock();
        queue.closed = true;
        queue.queue.drain(..).collect()
    }

    /// Mark a turn as running. The supervisor MUST re-arm its cancellation
    /// token BEFORE setting this, so an interrupt accepted after it is never
    /// erased by the re-arm. The lock makes it wait for an interrupt that the reader is
    /// delivering, so that one never reaches the next turn.
    pub fn set_turn_running(&self, running: bool) {
        let _queue = self.lock();
        self.set_turn_running_locked(running);
    }

    fn set_turn_running_locked(&self, running: bool) {
        // Even generations are idle; odds identify distinct running turns.
        if self.turn_running.swap(running, Ordering::SeqCst) != running {
            self.turn_generation.fetch_add(1, Ordering::SeqCst);
        }
    }

    /// The same turn flag read by the reader and the wake/STOP threads.
    pub fn turn_flag(&self) -> Arc<AtomicBool> {
        self.turn_running.clone()
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, WorkQueue> {
        self.queue
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }
}

fn only_this_reply(frame: &Frame) -> bool {
    frame
        .payload
        .get("only_this_reply")
        .and_then(serde_json::Value::as_bool)
        == Some(true)
}

fn steer_text(frame: &Frame) -> &str {
    let text = frame.payload.get("text");
    text.and_then(serde_json::Value::as_str).unwrap_or_default()
}

/// The running reader: the channel end and the join handle.
pub struct ReaderHandle {
    receiver: Receiver<ReaderMessage>,
    handle: Option<JoinHandle<()>>,
}

impl ReaderHandle {
    /// Wait up to `timeout` for the next reader message.
    ///
    /// # Errors
    /// `Timeout`, or `Disconnected` when the reader thread is gone.
    pub fn recv_timeout(&self, timeout: Duration) -> Result<ReaderMessage, RecvTimeoutError> {
        self.receiver.recv_timeout(timeout)
    }
}

impl Drop for ReaderHandle {
    fn drop(&mut self) {
        // BOUNDED teardown: an unbounded join hangs shutdown whenever the
        // reader is parked between polls. Park the join behind a helper
        // thread with a 2 s deadline; past it, the process exits anyway.
        if let Some(handle) = self.handle.take() {
            let done = Arc::new(AtomicBool::new(false));
            let flag = Arc::clone(&done);
            let _janitor = std::thread::spawn(move || {
                let _ = handle.join();
                flag.store(true, Ordering::Release);
            });
            let deadline = Instant::now() + Duration::from_secs(2);
            while !done.load(Ordering::Acquire) && Instant::now() < deadline {
                std::thread::sleep(Duration::from_millis(20));
            }
        }
    }
}

/// Everything one reader thread needs.
pub struct ReaderContext {
    pub verifier: Arc<Mutex<FrameVerifier>>,
    pub sink: Arc<dyn ReaderEventSink>,
    pub interrupt: Arc<dyn InterruptSink>,
    pub demux: Arc<Demux>,
    /// chela#651 P1b: the session started with `--approval-channel`. Without it,
    /// human-authority frames are refused `no_human_channel` unless explicitly opted in.
    pub human_channel: bool,
    /// Called on verified human input, before it is queued or an answer is delivered.
    pub on_human_input: Option<Box<dyn Fn() + Send>>,
    /// Report ordinary work receipts, in addition to the always-on steer receipts.
    pub input_events: bool,
    /// The session started with `--allow-set-model`: accepts `set_model` without the channel.
    pub allow_set_model: bool,
    /// `--allow-chat-commands`: allow steer and a limited set of commands without the channel.
    pub allow_chat_commands: bool,
    /// chela#782: the background snapshot for a framed `bg` with empty args.
    pub background: Option<Arc<dyn BackgroundQuery>>,
    /// chela#651 P1b: pending approval requests that `approval_answer` frames
    /// are routed to (only reachable with the human channel).
    pub approvals: Arc<super::approvals::Approvals>,
    /// chela#651 P1d: the plan proposal that `plan_decision` frames are routed to.
    pub plans: Arc<super::plans::Plans>,
}

/// Spawn the reader thread.
///
/// # Errors
/// The thread-spawn error; the caller takes the fail-closed path.
pub fn spawn_reader(source: InputSource, context: ReaderContext) -> std::io::Result<ReaderHandle> {
    let (sender, receiver) = mpsc::channel::<ReaderMessage>();
    let handle = std::thread::Builder::new()
        .name("chela-input-reader".to_string())
        .spawn(move || {
            let mut reader = Reader {
                context,
                sender,
                aggregate: RejectAggregator::default(),
            };
            let result =
                std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| reader.run(source)));
            // chela#651 P1b: no answer can arrive any more — release every
            // approval gate that is waiting for one.
            reader.context.approvals.close();
            reader.context.plans.close();
            reader.aggregate.flush(&reader.sender);
            let error = match result {
                Ok(cause) => cause,
                Err(payload) => format!("input reader panicked: {}", panic_text(&*payload)),
            };
            let _ = reader.sender.send(ReaderMessage::ReaderDead { error });
        })?;
    Ok(ReaderHandle {
        receiver,
        handle: Some(handle),
    })
}

fn panic_text(payload: &(dyn std::any::Any + Send)) -> String {
    payload
        .downcast_ref::<&str>()
        .map(|text| (*text).to_string())
        .or_else(|| payload.downcast_ref::<String>().cloned())
        .unwrap_or_else(|| "unknown panic payload".to_string())
}

struct Reader {
    context: ReaderContext,
    sender: Sender<ReaderMessage>,
    aggregate: RejectAggregator,
}

/// The poll cadence of both sources (also the aggregate's flush tick).
const POLL_INTERVAL: Duration = Duration::from_millis(100);

impl Reader {
    /// Read until the source ends, an `end` frame arrives, or the demux is
    /// halted (session ending: input is no longer consumed). Returns the
    /// terminal cause, which the caller reports as `ReaderDead`; after `end`
    /// or a halt the supervisor is already shutting down and ignores it.
    fn run(&mut self, source: InputSource) -> String {
        let mut lines = Vec::new();
        match source {
            InputSource::Stdin => {
                let mut splitter = LineSplitter::default();
                #[cfg_attr(not(unix), allow(unused_mut))]
                let mut chunk = vec![0u8; 64 * 1024];
                loop {
                    if self.context.demux.is_halted() {
                        return "session halted".to_string();
                    }
                    match wait_readable(0, POLL_INTERVAL) {
                        Ok(false) => {}
                        Ok(true) => {
                            // SAFETY: reads into a valid buffer of chunk.len().
                            #[cfg(unix)]
                            let n =
                                unsafe { libc::read(0, chunk.as_mut_ptr().cast(), chunk.len()) };
                            // Off unix `wait_readable` always errors, so this arm is never
                            // reached; the session would end with an "unsupported" reason if it somehow were.
                            #[cfg(not(unix))]
                            let n: isize = 0;
                            if n == 0 {
                                #[cfg(not(unix))]
                                return "stdin read unsupported on this OS".to_string();
                                #[cfg(unix)]
                                self.context
                                    .demux
                                    .stdin_closed
                                    .store(true, Ordering::SeqCst);
                                #[cfg(unix)]
                                return "input source ended (stdin EOF)".to_string();
                            }
                            if n < 0 {
                                let error = std::io::Error::last_os_error();
                                if error.kind() != std::io::ErrorKind::Interrupted {
                                    return format!("stdin read error: {error}");
                                }
                            } else {
                                splitter.feed(
                                    &chunk[..n.unsigned_abs()],
                                    INPUT_LINE_MAX_BYTES,
                                    &mut lines,
                                );
                            }
                        }
                        Err(error) if error.kind() == std::io::ErrorKind::Interrupted => {}
                        Err(error) => return format!("stdin poll error: {error}"),
                    }
                    if !self.handle_all(&mut lines) {
                        return "end frame received".to_string();
                    }
                }
            }
            InputSource::Spool(dir) => {
                let mut tail = match InputSpoolTail::open(&dir) {
                    Ok(tail) => tail,
                    Err(error) => return format!("input spool open error: {error}"),
                };
                loop {
                    if self.context.demux.is_halted() {
                        return "session halted".to_string();
                    }
                    match tail.poll_lines(INPUT_LINE_MAX_BYTES) {
                        Ok(polled) => lines.extend(polled),
                        Err(error) => return format!("input spool read error: {error}"),
                    }
                    if !self.handle_all(&mut lines) {
                        return "end frame received".to_string();
                    }
                    std::thread::sleep(POLL_INTERVAL);
                }
            }
        }
    }

    fn handle_all(&mut self, lines: &mut Vec<BoundedLine>) -> bool {
        for line in lines.drain(..) {
            if !self.handle(line) {
                return false;
            }
        }
        self.aggregate.flush_if_due(&self.sender);
        true
    }

    /// Verify, fence, ack and route one line. Returns false after `end`.
    fn handle(&mut self, line: BoundedLine) -> bool {
        let text = match line {
            BoundedLine::Oversize(bytes) => {
                self.aggregate.record_unauthenticated(bytes);
                return true;
            }
            BoundedLine::Line(text) => text,
        };
        let context = &self.context;
        let turn = context.demux.turn_generation.load(Ordering::SeqCst);
        let mut verifier = context
            .verifier
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let frame = match verifier.verify_line(&text) {
            Verified::Frame(frame) => frame,
            Verified::Rejected {
                reason: RejectReason::StaleHello,
                ..
            } => {
                self.aggregate.record_stale_hello();
                return true;
            }
            Verified::Rejected { id, reason } => {
                context.sink.input_ack(
                    id.as_deref().unwrap_or(""),
                    AckStatus::Rejected,
                    Some(reason),
                );
                return true;
            }
            Verified::Unauthenticated => {
                self.aggregate.record_unauthenticated(text.len() as u64 + 1);
                return true;
            }
        };
        if context.human_channel && frame.kind != FrameKind::AttachHello {
            if let Some(touch) = &context.on_human_input {
                touch();
            }
        }
        let id = frame.id().unwrap_or("").to_string();
        let ack = |status, reason| context.sink.input_ack(&id, status, reason);
        // The signed frame names the exact bytes by hash, so `files` cannot be
        // used to learn file content that the sender does not already have.
        if frame.payload.contains_key("files") && frame.parse_files().is_none() {
            ack(AckStatus::Rejected, Some(RejectReason::Malformed));
            return true;
        }
        match frame.kind {
            FrameKind::AttachHello => {
                let nonce = frame
                    .payload
                    .get("nonce_c")
                    .and_then(serde_json::Value::as_str)
                    .unwrap_or_default()
                    .to_string();
                verifier.accept_hello();
                context.sink.attach_changed(verifier.epoch(), &nonce);
            }
            FrameKind::Interrupt => {
                let queue = context.demux.lock();
                let running =
                    turn & 1 == 1 && turn == context.demux.turn_generation.load(Ordering::SeqCst);
                if running {
                    context.interrupt.interrupt_now();
                }
                drop(queue);
                if running {
                    ack(AckStatus::Accepted, None);
                } else {
                    ack(AckStatus::Rejected, Some(RejectReason::NoTurnRunning));
                }
            }
            FrameKind::End => {
                // End is terminal for EVERYTHING: halt first (no queued
                // prompt starts after this), cancel the running turn, ack,
                // and answer every still-queued prompt not_delivered.
                let undelivered = if context.human_channel && context.input_events {
                    context.demux.halt();
                    None
                } else {
                    Some(context.demux.close_and_drain())
                };
                // chela#651 P1d B19: a pending proposal ends no_human, before
                // the cancel could let the gate expire it interrupted.
                context.plans.close();
                context.interrupt.interrupt_now();
                ack(AckStatus::Accepted, None);
                if let Some(undelivered) = undelivered {
                    not_delivered(&*context.sink, &undelivered);
                } else {
                    // A take already in flight may still report waiting. Keep queued work
                    // in that count until its rejections are on the wire.
                    let mut queue = context.demux.lock();
                    queue.closed = true;
                    not_delivered(&*context.sink, &queue.queue);
                    queue.queue.clear();
                }
                // Trailing flush BEFORE End: the supervisor stops reading
                // messages at End, so a later aggregate would be lost.
                self.aggregate.flush(&self.sender);
                let _ = self.sender.send(ReaderMessage::End);
                return false;
            }
            // Check permission before shape and phase, including for the chat opt-in.
            FrameKind::ApprovalAnswer
            | FrameKind::UserShell
            | FrameKind::ReadFile
            | FrameKind::Share
            | FrameKind::ExternalEdit
            | FrameKind::PlanDecision
            | FrameKind::Command
            | FrameKind::Steer
                if !human_frame_permitted(
                    context.human_channel,
                    context.allow_chat_commands,
                    frame.kind,
                    frame
                        .payload
                        .get("name")
                        .and_then(serde_json::Value::as_str),
                ) =>
            {
                ack(AckStatus::Rejected, Some(RejectReason::NoHumanChannel));
            }
            // chela#51: ONE place decides who may switch the model, so the rule is easy
            // to change; a refusal has its own code, not `no_human_channel`.
            FrameKind::SetModel
                if !set_model_permitted(context.human_channel, context.allow_set_model) =>
            {
                ack(AckStatus::Rejected, Some(RejectReason::NotPermitted));
            }
            // Queued work runs at turn boundaries so it can't race the agent's tools.
            // A steer can instead go to the running turn.
            FrameKind::Prompt
            | FrameKind::UserShell
            | FrameKind::ReadFile
            | FrameKind::Share
            | FrameKind::ExternalEdit
            | FrameKind::SetModel
            | FrameKind::Command
            | FrameKind::Steer => {
                let field = match frame.kind {
                    FrameKind::Prompt | FrameKind::Steer => "text",
                    FrameKind::SetModel => "model",
                    FrameKind::Command => "name",
                    FrameKind::UserShell => "command",
                    FrameKind::ReadFile | FrameKind::ExternalEdit => "path",
                    _ => "shell_id",
                };
                // chela#65 item 6: a prompt may name a skill; its `text` is then the
                // skill's arguments and may be empty. Any other shape is malformed.
                let skill = frame.payload.get("skill");
                let skill_ok = frame.kind != FrameKind::Prompt
                    || skill.is_none_or(|v| v.as_str().is_some_and(skill_name_ok));
                let has_field = frame
                    .payload
                    .get(field)
                    .and_then(serde_json::Value::as_str)
                    .is_some_and(|t| !t.trim().is_empty())
                    || (frame.kind == FrameKind::Prompt
                        && skill_ok
                        && skill.is_some()
                        && frame
                            .payload
                            .get(field)
                            .is_none_or(serde_json::Value::is_string));
                // chela#1330: a prompt that carries `attachments` reads files, so it
                // needs the same human-channel authority as `read_file` (whatever
                // the member holds: a bad shape is not a way around it).
                if frame.kind == FrameKind::Prompt
                    && frame.payload.get("attachments").is_some()
                    && !context.human_channel
                {
                    ack(AckStatus::Rejected, Some(RejectReason::NoHumanChannel));
                    return true;
                }
                // chela#1330: a prompt's optional `attachments` must have a valid shape.
                let attachments_ok = frame.kind != FrameKind::Prompt
                    || frame
                        .payload
                        .get("attachments")
                        .is_none_or(attachments_shape_ok);
                // chela#51: a model name has a bounded, printable shape.
                let model_ok = frame.kind != FrameKind::SetModel
                    || frame
                        .payload
                        .get("model")
                        .and_then(serde_json::Value::as_str)
                        .is_some_and(model_shape_ok);
                let command_ok =
                    frame.kind != FrameKind::Command || command_shape_ok(&frame.payload);
                // A steer can become a prompt, so it may not carry what only a prompt is checked for.
                let mut frame = frame;
                let steer = frame.kind == FrameKind::Steer;
                let extras = ["skill", "attachments", STEER_IDS];
                let steer_ok = !steer
                    || (!extras.iter().any(|k| frame.payload.contains_key(*k))
                        && frame
                            .payload
                            .get("only_this_reply")
                            .is_none_or(serde_json::Value::is_boolean));
                if !(has_field && attachments_ok && model_ok && skill_ok && command_ok && steer_ok)
                {
                    ack(AckStatus::Rejected, Some(RejectReason::Malformed));
                    return true;
                }
                // chela#782: a framed `bg` with empty args is a read-only snapshot, answered
                // here so it works during a turn without touching the work queue.
                if frame.kind == FrameKind::Command
                    && frame
                        .payload
                        .get("name")
                        .and_then(serde_json::Value::as_str)
                        == Some("bg")
                    && frame
                        .payload
                        .get("args")
                        .and_then(serde_json::Value::as_str)
                        .is_some_and(|args| args.trim().is_empty())
                {
                    if let Some(query) = &context.background {
                        if context.demux.is_halted() {
                            ack(AckStatus::Rejected, Some(RejectReason::NotDelivered));
                            return true;
                        }
                        let answer =
                            std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| query.read()))
                                .ok();
                        ack(AckStatus::Accepted, None);
                        context.sink.bg_answer(&id, answer.as_ref());
                        return true;
                    }
                }
                // chela#782: `bg_stop` is answered here too, during a turn and without
                // the work queue; the request never signals or waits on this thread.
                if frame.kind == FrameKind::Command
                    && frame
                        .payload
                        .get("name")
                        .and_then(serde_json::Value::as_str)
                        == Some("bg_stop")
                {
                    if context.demux.is_halted() {
                        ack(AckStatus::Rejected, Some(RejectReason::NotDelivered));
                        return true;
                    }
                    let Some(query) = &context.background else {
                        ack(
                            AckStatus::Rejected,
                            Some(RejectReason::UnsupportedInThisPhase),
                        );
                        return true;
                    };
                    let args = frame
                        .payload
                        .get("args")
                        .and_then(serde_json::Value::as_str)
                        .unwrap_or_default();
                    let Some(target) = parse_bg_stop_target(args) else {
                        ack(AckStatus::Rejected, Some(RejectReason::Malformed));
                        return true;
                    };
                    let outcome = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                        query.stop(target.source, target.monitor_id, target.started_ms)
                    }))
                    .unwrap_or(crate::BgStopOutcome::Unavailable);
                    ack(AckStatus::Accepted, None);
                    context.sink.bg_stopped(&id, args.trim(), outcome);
                    return true;
                }
                let mut queue = context.demux.lock();
                let n = frame.n();
                let scoped = steer && only_this_reply(&frame);
                if queue.closed || context.demux.is_halted() {
                    let reason = if scoped {
                        RejectReason::SteerUnavailable
                    } else {
                        RejectReason::NotDelivered
                    };
                    ack(AckStatus::Rejected, Some(reason));
                    return true;
                }
                if steer {
                    let slot = queue.steers.len();
                    let mut inbox = context.demux.steering.iter();
                    if slot < WORK_QUEUE_CAPACITY
                        && inbox.any(|inbox| inbox.offer(steer_text(&frame), slot))
                    {
                        queue.steers.push((frame, false));
                        ack(AckStatus::Accepted, None);
                        (context.sink).input_received(n, InputDisposition::Steer, queue.len());
                        return true;
                    }
                    if scoped {
                        ack(AckStatus::Rejected, Some(RejectReason::SteerUnavailable));
                        return true;
                    }
                    frame.kind = FrameKind::Prompt;
                }
                if queue.push(frame).is_err() {
                    ack(AckStatus::Rejected, Some(RejectReason::QueueFull));
                } else {
                    // Ack while still holding the queue lock, so a concurrent
                    // close_and_drain cannot ack this frame not_delivered first.
                    ack(AckStatus::Accepted, None);
                    if steer || (context.human_channel && context.input_events) {
                        let disposition = if steer {
                            InputDisposition::SteerAsPrompt
                        } else {
                            InputDisposition::Queue
                        };
                        context.sink.input_received(n, disposition, queue.len());
                    }
                    let _ = self.sender.send(ReaderMessage::WorkQueued);
                }
            }
            // chela#726: ack before delivering, so the ack precedes every event the
            // decision causes (the gate runs the tool as soon as it is delivered).
            FrameKind::ApprovalAnswer => match self.context.approvals.accept(&frame.payload) {
                Ok(accepted) => {
                    ack(AckStatus::Accepted, None);
                    accepted.deliver();
                }
                Err(reason) => ack(AckStatus::Rejected, Some(reason)),
            },
            FrameKind::PlanDecision => match self.context.plans.decide(&frame.payload) {
                Ok(()) => ack(AckStatus::Accepted, None),
                Err(reason) => ack(AckStatus::Rejected, Some(reason)),
            },
        }
        true
    }
}

/// chela#51: who may send `set_model`. A switch changes spend and can send the
/// conversation to another provider, so it is the user's authority: the session
/// must have been started with `--approval-channel`, or with `--allow-set-model`,
/// where the frame MAC is the only check (the kernel process is not hardened).
/// Kept in one function so the rule can be changed without touching the routing.
fn set_model_permitted(human_channel: bool, allow_set_model: bool) -> bool {
    human_channel || allow_set_model
}

/// chela#761: the channel-less command allowlist, also sent in `process_start.commands`.
/// chela#782 adds the read-only `bg`, and `bg_stop`, which ends one monitor.
pub const CHAT_COMMAND_NAMES: [&str; 4] = ["compact", "goal", "bg", "bg_stop"];

/// Whether a human-channel frame is permitted, independently of its shape or phase.
/// The chat opt-in still needs a valid frame MAC, but does not harden the process.
#[must_use]
pub fn human_frame_permitted(
    human_channel: bool,
    allow_chat_commands: bool,
    kind: FrameKind,
    command: Option<&str>,
) -> bool {
    human_channel
        || allow_chat_commands
            && match kind {
                FrameKind::Steer => true,
                FrameKind::Command => {
                    command.is_some_and(|name| CHAT_COMMAND_NAMES.contains(&name))
                }
                _ => false,
            }
}

/// chela#51: a `set_model` name is 1 to 128 bytes, has no control character
/// and does not start with `-` (the REPL treats that as an option).
fn model_shape_ok(model: &str) -> bool {
    !model.trim().is_empty()
        && model.len() <= 128
        && !model.starts_with('-')
        && !model.chars().any(char::is_control)
}

/// chela#609: the commands a `command` frame may name; `process_start.commands` lists them.
pub const COMMAND_NAMES: [&str; 16] = [
    "status",
    "bg",
    "bg_stop",
    "skills",
    "model",
    "tasks",
    "orchestrate",
    "goal",
    "compact",
    "retry",
    "proactive",
    "proposals",
    "changes",
    "diff",
    "undo",
    "redo",
];

/// chela#609: `args` is one typed line ([`command_args_ok`]). `model` takes nothing or `--list`:
/// a switch is a `set_model` frame, with its own checks and result. `retry` takes nothing.
fn command_shape_ok(payload: &serde_json::Map<String, serde_json::Value>) -> bool {
    let text = |key: &str| payload.get(key).and_then(serde_json::Value::as_str);
    let (Some(name), Some(args)) = (text("name"), text("args")) else {
        return false;
    };
    COMMAND_NAMES.contains(&name)
        && command_args_ok(args)
        && (name != "model" || matches!(args.trim(), "" | "--list"))
        && (name != "retry" || args.trim().is_empty())
        && (name != "bg_stop" || parse_bg_stop_target(args).is_some())
}

/// One `bg_stop` target: `monitor:(session|bridge):<8 lowercase hex>:<unix ms>`,
/// at most 80 bytes after trimming surrounding spaces.
struct BgStopTarget<'a> {
    source: crate::BgStateSource,
    monitor_id: &'a str,
    started_ms: u64,
}

fn parse_bg_stop_target(args: &str) -> Option<BgStopTarget<'_>> {
    let target = args.trim();
    if target.len() > 80 {
        return None;
    }
    let mut parts = target.split(':');
    let (Some("monitor"), Some(source), Some(monitor_id), Some(started), None, None) = (
        parts.next(),
        parts.next(),
        parts.next(),
        parts.next(),
        parts.next(),
        parts.next(),
    ) else {
        return None;
    };
    let source = match source {
        "session" => crate::BgStateSource::Session,
        "bridge" => crate::BgStateSource::Bridge,
        _ => return None,
    };
    if monitor_id.len() != 8
        || !monitor_id
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return None;
    }
    if started.is_empty() || !started.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let started_ms = started.parse::<u64>().ok()?;
    Some(BgStopTarget {
        source,
        monitor_id,
        started_ms,
    })
}

/// chela#609: whether a `command` frame may carry `args`. chela-tui asks before it sends one.
#[must_use]
pub fn command_args_ok(args: &str) -> bool {
    args.len() <= 4096 && one_typed_line(args)
}

/// No line break of any kind (\r, \x0b, \x0c, U+0085, U+2028, U+2029) and no other control
/// character but a tab.
#[must_use]
pub fn one_typed_line(text: &str) -> bool {
    !text
        .chars()
        .any(|c| c.is_control() && c != '\t' || matches!(c, '\u{2028}' | '\u{2029}'))
}

/// chela#65 item 6: a skill name as `process_start.skills[].name` spells it:
/// `[a-z0-9][a-z0-9:_-]{0,63}`.
fn skill_name_ok(name: &str) -> bool {
    let mut chars = name.chars();
    chars
        .next()
        .is_some_and(|c| c.is_ascii_lowercase() || c.is_ascii_digit())
        && name.len() <= 64
        && chars
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, ':' | '_' | '-'))
}

/// chela#1330: a prompt's `attachments` is 1 to 10 distinct strings, each
/// non-blank, at most 4096 bytes, with no NUL.
fn attachments_shape_ok(value: &serde_json::Value) -> bool {
    let Some(items) = value.as_array() else {
        return false;
    };
    let mut seen = std::collections::HashSet::new();
    (1..=10).contains(&items.len())
        && items.iter().all(|item| {
            item.as_str().is_some_and(|path| {
                !path.trim().is_empty()
                    && path.len() <= 4096
                    && !path.contains('\0')
                    && seen.insert(path)
            })
        })
}

/// The bounded work FIFO (64): overflow is refused to the caller, which acks
/// it `queue_full` — nothing is dropped silently.
#[derive(Default)]
pub struct WorkQueue {
    queue: std::collections::VecDeque<Frame>,
    closed: bool,
    /// The supervisor popped one frame but has not reported its disposition yet.
    in_flight: bool,
    /// The steers the running turn accepted, oldest first, and whether each was applied.
    steers: Vec<(Frame, bool)>,
}

impl WorkQueue {
    /// Admit a work frame; `Err(frame)` when full.
    ///
    /// # Errors
    /// Returns the frame back when the queue holds `WORK_QUEUE_CAPACITY`.
    pub fn push(&mut self, frame: Frame) -> Result<(), Frame> {
        if self.queue.len() >= WORK_QUEUE_CAPACITY {
            return Err(frame);
        }
        self.queue.push_back(frame);
        Ok(())
    }

    pub fn pop(&mut self) -> Option<Frame> {
        self.queue.pop_front()
    }

    #[must_use]
    pub fn len(&self) -> usize {
        self.queue.len() + usize::from(self.in_flight)
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

/// The two ingress aggregates (plan 5a): each emits at most one event per
/// [`REJECT_AGGREGATE_INTERVAL`]; a pending batch goes out at the first poll
/// tick after the interval since that aggregate's previous emit, and any
/// remainder is flushed when the reader exits — the last batch is never lost.
#[derive(Default)]
pub struct RejectAggregator {
    unauthenticated: (u64, u64),
    stale_hellos: u64,
    last_input_rejected: Option<Instant>,
    last_attach_rejected: Option<Instant>,
}

impl RejectAggregator {
    pub fn record_unauthenticated(&mut self, bytes: u64) {
        self.unauthenticated.0 += 1;
        self.unauthenticated.1 += bytes;
    }

    pub fn record_stale_hello(&mut self) {
        self.stale_hellos += 1;
    }

    /// Emit whichever aggregate is pending and outside its rate window.
    pub fn flush_if_due(&mut self, sender: &Sender<ReaderMessage>) {
        let due =
            |last: Option<Instant>| last.is_none_or(|t| t.elapsed() >= REJECT_AGGREGATE_INTERVAL);
        if self.unauthenticated.0 > 0 && due(self.last_input_rejected) {
            self.emit_input_rejected(sender);
        }
        if self.stale_hellos > 0 && due(self.last_attach_rejected) {
            self.emit_attach_rejected(sender);
        }
    }

    /// Force out everything pending (reader exit).
    pub fn flush(&mut self, sender: &Sender<ReaderMessage>) {
        if self.unauthenticated.0 > 0 {
            self.emit_input_rejected(sender);
        }
        if self.stale_hellos > 0 {
            self.emit_attach_rejected(sender);
        }
    }

    fn emit_input_rejected(&mut self, sender: &Sender<ReaderMessage>) {
        let (count, bytes) = std::mem::take(&mut self.unauthenticated);
        let _ = sender.send(ReaderMessage::InputRejected { count, bytes });
        self.last_input_rejected = Some(Instant::now());
    }

    fn emit_attach_rejected(&mut self, sender: &Sender<ReaderMessage>) {
        let count = std::mem::take(&mut self.stale_hellos);
        let _ = sender.send(ReaderMessage::AttachRejected { count });
        self.last_attach_rejected = Some(Instant::now());
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::session_spool::input::{sign_frame, SessionKey};
    use std::sync::atomic::AtomicUsize;

    #[derive(Default)]
    struct RecordingSink {
        acks: Mutex<Vec<(String, AckStatus, Option<RejectReason>)>>,
        attach_changed: AtomicUsize,
        steers: Mutex<Vec<(u64, InputDisposition, usize)>>,
        bgs: Mutex<Vec<(String, Option<BgAnswer>)>>,
        stops: Mutex<Vec<(String, String, crate::BgStopOutcome)>>,
        calls: Mutex<Vec<String>>,
    }
    impl ReaderEventSink for RecordingSink {
        fn input_received(&self, n: u64, disposition: InputDisposition, waiting: usize) {
            self.steers.lock().unwrap().push((n, disposition, waiting));
        }
        fn input_ack(&self, id: &str, status: AckStatus, reason: Option<RejectReason>) {
            self.calls.lock().unwrap().push(format!("ack:{id}"));
            self.acks
                .lock()
                .unwrap()
                .push((id.to_string(), status, reason));
        }
        fn attach_changed(&self, _epoch: u64, _nonce: &str) {
            self.attach_changed.fetch_add(1, Ordering::SeqCst);
        }
        fn bg_answer(&self, input_id: &str, answer: Option<&BgAnswer>) {
            self.bgs
                .lock()
                .unwrap()
                .push((input_id.to_string(), answer.cloned()));
        }
        fn bg_stopped(&self, input_id: &str, target: &str, outcome: crate::BgStopOutcome) {
            self.calls
                .lock()
                .unwrap()
                .push(format!("bg_stopped:{input_id}"));
            self.stops
                .lock()
                .unwrap()
                .push((input_id.to_string(), target.to_string(), outcome));
        }
    }

    struct FixedQuery(BgAnswer);
    impl BackgroundQuery for FixedQuery {
        fn read(&self) -> BgAnswer {
            self.0.clone()
        }
        fn stop(&self, _: crate::BgStateSource, _: &str, _: u64) -> crate::BgStopOutcome {
            crate::BgStopOutcome::Unavailable
        }
    }

    struct StopQuery {
        outcome: crate::BgStopOutcome,
        calls: Mutex<Vec<(crate::BgStateSource, String, u64)>>,
    }
    impl StopQuery {
        fn new(outcome: crate::BgStopOutcome) -> Self {
            Self {
                outcome,
                calls: Mutex::new(Vec::new()),
            }
        }
    }
    impl BackgroundQuery for StopQuery {
        fn read(&self) -> BgAnswer {
            BgAnswer {
                items: Vec::new(),
                queued: 0,
                omitted: 0,
                reply: "Background: nothing running".to_string(),
            }
        }
        fn stop(
            &self,
            source: crate::BgStateSource,
            monitor_id: &str,
            started_ms: u64,
        ) -> crate::BgStopOutcome {
            self.calls
                .lock()
                .unwrap()
                .push((source, monitor_id.to_string(), started_ms));
            self.outcome
        }
    }

    struct PanicQuery;
    impl BackgroundQuery for PanicQuery {
        fn read(&self) -> BgAnswer {
            panic!("snapshot panic")
        }
        fn stop(&self, _: crate::BgStateSource, _: &str, _: u64) -> crate::BgStopOutcome {
            panic!("stop panic")
        }
    }

    #[derive(Default)]
    struct RecordingInterrupt(AtomicUsize);
    impl InterruptSink for RecordingInterrupt {
        fn interrupt_now(&self) {
            self.0.fetch_add(1, Ordering::SeqCst);
        }
    }

    struct Fixture {
        reader: Reader,
        receiver: Receiver<ReaderMessage>,
        sink: Arc<RecordingSink>,
        interrupt: Arc<RecordingInterrupt>,
        demux: Arc<Demux>,
    }

    fn fixture() -> Fixture {
        fixture_with(true)
    }

    fn fixture_with(human_channel: bool) -> Fixture {
        let (sender, receiver) = mpsc::channel();
        let sink = Arc::new(RecordingSink::default());
        let interrupt = Arc::new(RecordingInterrupt::default());
        let demux = Arc::new(Demux::default());
        let reader = Reader {
            context: ReaderContext {
                verifier: Arc::new(Mutex::new(FrameVerifier::new(SessionKey::new([3u8; 32])))),
                sink: sink.clone(),
                interrupt: interrupt.clone(),
                demux: demux.clone(),
                human_channel,
                on_human_input: None,
                input_events: false,
                allow_set_model: false,
                allow_chat_commands: false,
                background: None,
                approvals: Arc::new(super::super::approvals::Approvals::default()),
                plans: Arc::new(super::super::plans::Plans::new(
                    super::super::plans::PlanSink::new(
                        Box::new(|_| {}),
                        Box::new(|_| {}),
                        Box::new(|_| {}),
                    ),
                )),
            },
            sender,
            aggregate: RejectAggregator::default(),
        };
        Fixture {
            reader,
            receiver,
            sink,
            interrupt,
            demux,
        }
    }

    fn signed(value: serde_json::Value) -> BoundedLine {
        BoundedLine::Line(sign_frame(&SessionKey::new([3u8; 32]), &value))
    }

    fn work(kind: &str, id: &str, n: u64) -> BoundedLine {
        signed(serde_json::json!({"type": kind, "id": id, "epoch": 0, "n": n, "text": "hi"}))
    }

    fn acks(fixture: &Fixture) -> Vec<(String, AckStatus, Option<RejectReason>)> {
        fixture.sink.acks.lock().unwrap().clone()
    }

    #[test]
    fn prompts_are_admitted_and_acked_at_arrival_and_overflow_is_refused() {
        let mut f = fixture();
        for n in 1..=WORK_QUEUE_CAPACITY as u64 + 1 {
            assert!(f.reader.handle(work("prompt", &format!("p{n}"), n)));
        }
        let recorded = acks(&f);
        assert_eq!(recorded.len(), WORK_QUEUE_CAPACITY + 1);
        assert!(recorded[..WORK_QUEUE_CAPACITY]
            .iter()
            .all(|(_, status, _)| *status == AckStatus::Accepted));
        assert_eq!(
            recorded[WORK_QUEUE_CAPACITY],
            (
                format!("p{}", WORK_QUEUE_CAPACITY + 1),
                AckStatus::Rejected,
                Some(RejectReason::QueueFull)
            )
        );
        assert_eq!(f.demux.close_and_drain().len(), WORK_QUEUE_CAPACITY);
        assert!(matches!(
            f.receiver.try_recv(),
            Ok(ReaderMessage::WorkQueued)
        ));
        // After close, new work is refused as not_delivered, never accepted.
        f.reader.handle(work("prompt", "late", 999));
        assert_eq!(
            acks(&f).last().cloned(),
            Some((
                "late".to_string(),
                AckStatus::Rejected,
                Some(RejectReason::NotDelivered)
            ))
        );
    }

    #[test]
    fn prompt_without_text_is_rejected_not_accepted() {
        let mut f = fixture();
        f.reader.handle(signed(
            serde_json::json!({"type": "prompt", "id": "p1", "epoch": 0, "n": 1}),
        ));
        assert_eq!(
            acks(&f),
            vec![(
                "p1".to_string(),
                AckStatus::Rejected,
                Some(RejectReason::Malformed)
            )]
        );
        assert!(f.demux.pop(false).is_none());
    }

    /// chela#1330 (T20): a prompt's `attachments` must be 1 to 10 distinct,
    /// non-blank strings of at most 4096 bytes without NUL; anything else is
    /// rejected malformed and never queued, and a valid shape is accepted.
    #[test]
    fn prompt_attachments_shape_is_checked_at_ack_time() {
        let long = "a".repeat(4097);
        let eleven: Vec<String> = (0..11).map(|i| format!("f{i}")).collect();
        let bad = [
            serde_json::json!("notes.md"),
            serde_json::json!({"a": 1}),
            serde_json::json!(null),
            serde_json::json!([]),
            serde_json::json!(eleven),
            serde_json::json!([1]),
            serde_json::json!([null]),
            serde_json::json!([""]),
            serde_json::json!(["  "]),
            serde_json::json!(["a\u{0}b"]),
            serde_json::json!([long]),
            serde_json::json!(["a", "a"]),
        ];
        for (at, attachments) in bad.iter().enumerate() {
            let mut f = fixture();
            f.reader.handle(signed(serde_json::json!({
                "type": "prompt", "id": "p", "text": "hi", "attachments": attachments,
                "epoch": 0, "n": 1,
            })));
            assert_eq!(
                acks(&f),
                vec![(
                    "p".to_string(),
                    AckStatus::Rejected,
                    Some(RejectReason::Malformed)
                )],
                "bad shape #{at}: {attachments}"
            );
            assert!(f.demux.pop(false).is_none(), "bad shape #{at} was queued");
        }
        let ten: Vec<String> = (0..10).map(|i| format!("f{i}")).collect();
        for attachments in [
            serde_json::json!(["notes.md"]),
            serde_json::json!(ten),
            serde_json::json!(["a".repeat(4096)]),
        ] {
            let mut f = fixture();
            f.reader.handle(signed(serde_json::json!({
                "type": "prompt", "id": "p", "text": "hi", "attachments": attachments,
                "epoch": 0, "n": 1,
            })));
            assert_eq!(acks(&f), vec![("p".to_string(), AckStatus::Accepted, None)]);
            assert!(f.demux.pop(false).is_some(), "a valid shape is queued");
        }
    }

    #[test]
    fn prompt_files_shape_table() {
        use serde_json::json;

        let path = if cfg!(windows) { "C:/a.png" } else { "/a.png" };
        let sha = "ab".repeat(32);
        let file = json!({"path": path, "sha256": sha, "name": "a.png"});
        let files = json!([file]);
        let mut unknown_member = file.clone();
        unknown_member["bytes"] = json!(1);
        let mut nul_path = file.clone();
        nul_path["path"] = json!(format!("{path}\0"));
        for bad in [
            json!(null),
            json!([]),
            file.clone(),
            json!(vec![file.clone(); 11]),
            json!([[path, sha, "a.png"]]),
            json!([unknown_member]),
            json!([{"path": path, "sha256": sha}]),
            json!([{"path": path, "name": "a.png"}]),
            json!([{"sha256": sha, "name": "a.png"}]),
            json!([{"path": format!("{path}{}", "a".repeat(4096)), "sha256": sha, "name": "a"}]),
            json!([{"path": path, "sha256": sha, "name": "é".repeat(128)}]),
            json!([{"path": path, "sha256": sha, "name": 8}]),
            json!([{"path": path, "sha256": sha, "name": " "}]),
            json!([{"path": path, "sha256": 8, "name": "a"}]),
            json!([{"path": 1, "sha256": sha, "name": "a.png"}]),
            json!([{"path": "relative", "sha256": sha, "name": "a.png"}]),
            json!([nul_path]),
            json!([{"path": path, "sha256": "ab", "name": "a.png"}]),
            json!([{"path": path, "sha256": "zz".repeat(32), "name": "a.png"}]),
            json!([{"path": path, "sha256": sha.to_uppercase(), "name": "a.png"}]),
            json!([{"path": path, "sha256": sha, "name": "a\nb"}]),
        ] {
            let mut f = fixture_with(false);
            f.reader.handle(signed(json!({
                "type": "prompt", "id": "p", "epoch": 0, "n": 1, "text": "hi", "files": bad,
            })));
            assert_eq!(
                acks(&f),
                [(
                    "p".to_string(),
                    AckStatus::Rejected,
                    Some(RejectReason::Malformed),
                )],
                "{bad}"
            );
            assert!(f.demux.pop(false).is_none());
        }

        for (text, skill, accepted) in [
            (None, None, false),
            (Some(" \t"), None, false),
            (Some("look"), None, true),
            (None, Some("recap"), true),
        ] {
            let mut f = fixture_with(false);
            let mut prompt = json!({
                "type": "prompt", "id": "p", "epoch": 0, "n": 1, "files": files,
            });
            if let Some(text) = text {
                prompt["text"] = json!(text);
            }
            if let Some(skill) = skill {
                prompt["skill"] = json!(skill);
            }
            f.reader.handle(signed(prompt));
            if accepted {
                assert_eq!(acks(&f), [("p".to_string(), AckStatus::Accepted, None)]);
                assert_eq!(
                    serde_json::to_value(f.demux.pop(false).unwrap().files()).unwrap(),
                    files
                );
            } else {
                assert_eq!(
                    acks(&f),
                    [(
                        "p".to_string(),
                        AckStatus::Rejected,
                        Some(RejectReason::Malformed)
                    )]
                );
                assert!(f.demux.pop(false).is_none());
            }
        }

        let mut f = fixture();
        f.reader.handle(signed(json!({
            "type": "prompt", "id": "both", "epoch": 0, "n": 1,
            "text": "look", "files": files, "attachments": ["notes.md"],
        })));
        assert_eq!(acks(&f), [("both".to_string(), AckStatus::Accepted, None)]);
        assert_eq!(f.demux.pop(false).unwrap().files().len(), 1);

        for human_channel in [false, true] {
            for kind in ["steer", "command", "end"] {
                let mut f = fixture_with(human_channel);
                f.reader.handle(signed(json!({
                    "type": kind, "id": "x", "epoch": 0, "n": 1, "text": "look", "files": files,
                })));
                assert_eq!(
                    acks(&f),
                    [(
                        "x".to_string(),
                        AckStatus::Rejected,
                        Some(RejectReason::Malformed),
                    )],
                    "{kind}"
                );
                assert!(f.demux.pop(false).is_none());
            }
        }
    }

    /// chela#65 item 6 (test 1): a prompt may carry a string `skill` with empty or absent
    /// `text`; a non-string or badly shaped `skill` is malformed; a prompt without `skill`
    /// still needs non-blank text.
    #[test]
    fn prompt_skill_shape_is_checked_at_ack_time() {
        let long = "a".repeat(65);
        let accepted = [
            serde_json::json!({"skill": "recap", "text": ""}),
            serde_json::json!({"skill": "recap"}),
            serde_json::json!({"skill": "a:b_c-1", "text": "args"}),
            serde_json::json!({"skill": "a".repeat(64), "text": ""}),
        ];
        for (at, members) in accepted.iter().enumerate() {
            let mut f = fixture();
            let mut frame = serde_json::json!({"type": "prompt", "id": "p", "epoch": 0, "n": 1});
            frame
                .as_object_mut()
                .unwrap()
                .extend(members.as_object().unwrap().clone());
            f.reader.handle(signed(frame));
            assert_eq!(
                acks(&f),
                vec![("p".to_string(), AckStatus::Accepted, None)],
                "accepted #{at}"
            );
            assert!(
                f.demux.pop(false).is_some(),
                "accepted #{at} was not queued"
            );
        }
        let rejected = [
            serde_json::json!({"skill": 5, "text": "hi"}),
            serde_json::json!({"skill": null, "text": "hi"}),
            serde_json::json!({"skill": ["recap"], "text": "hi"}),
            serde_json::json!({"skill": "", "text": "hi"}),
            serde_json::json!({"skill": "Recap", "text": "hi"}),
            serde_json::json!({"skill": ":recap", "text": "hi"}),
            serde_json::json!({"skill": "re cap", "text": "hi"}),
            serde_json::json!({"skill": "../x", "text": "hi"}),
            serde_json::json!({"skill": "a.b", "text": "hi"}),
            serde_json::json!({"skill": "a/b", "text": "hi"}),
            serde_json::json!({"skill": long, "text": "hi"}),
            serde_json::json!({"skill": "recap", "text": 7}),
            serde_json::json!({"text": ""}),
        ];
        for (at, members) in rejected.iter().enumerate() {
            let mut f = fixture();
            let mut frame = serde_json::json!({"type": "prompt", "id": "p", "epoch": 0, "n": 1});
            frame
                .as_object_mut()
                .unwrap()
                .extend(members.as_object().unwrap().clone());
            f.reader.handle(signed(frame));
            assert_eq!(
                acks(&f),
                vec![(
                    "p".to_string(),
                    AckStatus::Rejected,
                    Some(RejectReason::Malformed)
                )],
                "rejected #{at}: {members}"
            );
            assert!(f.demux.pop(false).is_none(), "rejected #{at} was queued");
        }
    }

    /// chela#1330 (I2): a prompt that carries `attachments` needs the human channel
    /// (as `read_file` does), whatever the member holds; a prompt without it is
    /// unaffected. Mutant: drop the authority check (the first row is accepted).
    #[test]
    fn prompt_attachments_need_the_human_channel() {
        for (attachments, expected) in [
            (
                Some(serde_json::json!(["a.txt"])),
                Some(RejectReason::NoHumanChannel),
            ),
            (
                Some(serde_json::json!("not an array")),
                Some(RejectReason::NoHumanChannel),
            ),
            (None, None),
        ] {
            let mut f = fixture_with(false);
            let mut frame = serde_json::json!({
                "type": "prompt", "id": "p", "text": "hi", "epoch": 0, "n": 1,
            });
            if let Some(a) = &attachments {
                frame["attachments"] = a.clone();
            }
            f.reader.handle(signed(frame));
            let status = if expected.is_some() {
                AckStatus::Rejected
            } else {
                AckStatus::Accepted
            };
            assert_eq!(acks(&f), vec![("p".to_string(), status, expected)]);
            assert_eq!(f.demux.pop(false).is_some(), attachments.is_none());
        }
    }

    /// The interrupt is applied IN THE READER THREAD while a turn runs (the
    /// supervisor cannot drain messages mid-turn), and is acked either way.
    #[test]
    fn interrupt_cancels_only_while_a_turn_runs_and_is_always_acked() {
        let mut f = fixture();
        f.reader.handle(work("interrupt", "i1", 1));
        assert_eq!(f.interrupt.0.load(Ordering::SeqCst), 0);
        f.demux.set_turn_running(true);
        f.reader.handle(work("interrupt", "i2", 2));
        assert_eq!(f.interrupt.0.load(Ordering::SeqCst), 1);
        assert!(f.demux.end_turn(&*f.sink, || false).is_none());
        f.reader.handle(work("interrupt", "i3", 3));
        assert_eq!(f.interrupt.0.load(Ordering::SeqCst), 1);
        assert_eq!(
            acks(&f),
            vec![
                (
                    "i1".to_string(),
                    AckStatus::Rejected,
                    Some(RejectReason::NoTurnRunning)
                ),
                ("i2".to_string(), AckStatus::Accepted, None),
                (
                    "i3".into(),
                    AckStatus::Rejected,
                    Some(RejectReason::NoTurnRunning)
                ),
            ]
        );
    }

    #[test]
    fn interrupt_received_while_idle_does_not_cancel_a_turn_started_during_bookkeeping() {
        let mut f = fixture();
        f.reader.context.human_channel = true;
        let demux = f.demux.clone();
        f.reader.context.on_human_input = Some(Box::new(move || demux.set_turn_running(true)));
        f.reader.handle(work("interrupt", "late", 1));
        assert_eq!(f.interrupt.0.load(Ordering::SeqCst), 0);
        assert_eq!(
            acks(&f),
            [(
                "late".into(),
                AckStatus::Rejected,
                Some(RejectReason::NoTurnRunning)
            )]
        );
    }

    /// The turn cannot end while its interrupt is delivered, so the next one never gets it.
    #[test]
    fn an_interrupt_is_delivered_before_the_turn_can_end() {
        struct Slow(Arc<Demux>, AtomicBool);
        impl InterruptSink for Slow {
            fn interrupt_now(&self) {
                let (demux, (ended, wait)) = (self.0.clone(), mpsc::channel());
                std::thread::spawn(move || {
                    demux.set_turn_running(false);
                    let _ = ended.send(());
                });
                let ended = wait.recv_timeout(Duration::from_millis(200)).is_ok();
                self.1.store(ended, Ordering::SeqCst);
            }
        }
        let mut f = fixture();
        let slow = Arc::new(Slow(f.demux.clone(), AtomicBool::new(true)));
        f.reader.context.interrupt = slow.clone();
        f.demux.set_turn_running(true);
        f.reader.handle(work("interrupt", "i1", 1));
        assert!(!slow.1.load(Ordering::SeqCst));
        assert_eq!(acks(&f), [("i1".to_string(), AckStatus::Accepted, None)]);
    }

    /// `end` behind queued prompts is terminal for them too: the demux halts
    /// (the supervisor's pop returns None, so no queued turn starts) and every
    /// queued prompt is acked not_delivered after the `end` ack.
    #[test]
    fn end_halts_queued_work_and_acks_it_not_delivered() {
        let mut f = fixture();
        f.reader.handle(work("prompt", "q1", 1));
        f.reader.handle(work("prompt", "q2", 2));
        assert!(!f.reader.handle(work("end", "e1", 3)));
        assert!(f.demux.is_halted());
        assert!(
            f.demux.pop(false).is_none(),
            "no queued turn may start after end"
        );
        let tail: Vec<_> = acks(&f).into_iter().skip(2).collect();
        assert_eq!(
            tail,
            vec![
                ("e1".to_string(), AckStatus::Accepted, None),
                (
                    "q1".to_string(),
                    AckStatus::Rejected,
                    Some(RejectReason::NotDelivered)
                ),
                (
                    "q2".to_string(),
                    AckStatus::Rejected,
                    Some(RejectReason::NotDelivered)
                ),
            ]
        );
    }

    #[test]
    fn end_cancels_the_running_turn_and_stops_the_reader() {
        let mut f = fixture();
        assert!(!f.reader.handle(work("end", "e1", 1)));
        assert_eq!(f.interrupt.0.load(Ordering::SeqCst), 1);
        assert!(matches!(f.receiver.try_recv(), Ok(ReaderMessage::End)));
    }

    #[test]
    fn stale_hello_copies_aggregate_and_attach_changed_fires_once() {
        let mut f = fixture();
        let hello =
            signed(serde_json::json!({"type": "attach_hello", "epoch_seen": 0, "nonce_c": "n"}));
        for _ in 0..50 {
            assert!(f.reader.handle(hello.clone()));
        }
        assert_eq!(f.sink.attach_changed.load(Ordering::SeqCst), 1);
        assert!(acks(&f).is_empty(), "stale hellos get no per-line ack");
        f.reader.aggregate.flush_if_due(&f.reader.sender);
        assert!(matches!(
            f.receiver.try_recv(),
            Ok(ReaderMessage::AttachRejected { count: 49 })
        ));
    }

    #[test]
    fn unauthenticated_lines_aggregate_at_most_once_per_interval() {
        let mut f = fixture();
        f.reader.handle(BoundedLine::Line("garbage".to_string()));
        f.reader.handle(BoundedLine::Oversize(70_000));
        f.reader.aggregate.flush_if_due(&f.reader.sender);
        match f.receiver.try_recv() {
            Ok(ReaderMessage::InputRejected { count, bytes }) => {
                assert_eq!(count, 2);
                assert_eq!(bytes, 70_008);
            }
            other => panic!("expected InputRejected, got {other:?}"),
        }
        f.reader.handle(BoundedLine::Line("more".to_string()));
        f.reader.aggregate.flush_if_due(&f.reader.sender);
        assert!(
            f.receiver.try_recv().is_err(),
            "rate-limited within the interval"
        );
        f.reader.aggregate.flush(&f.reader.sender);
        assert!(matches!(
            f.receiver.try_recv(),
            Ok(ReaderMessage::InputRejected { count: 1, .. })
        ));
        assert!(acks(&f).is_empty());
    }

    #[test]
    fn plan_decisions_are_acked_by_the_plan_registry() {
        let mut f = fixture();
        f.reader.handle(work("plan_decision", "d1", 1));
        let steps = [super::super::plans::PlanStep {
            id: "s1".into(),
            title: "one".into(),
        }];
        let proposed = f
            .reader
            .context
            .plans
            .propose(&steps)
            .expect("open registry");
        let decision = |id: &str, n: u64, hash: &str| {
            signed(
                serde_json::json!({"type": "plan_decision", "id": id, "epoch": 0, "n": n,
                "plan_id": proposed.plan_id, "plan_hash": hash, "decisions": {"s1": "approve"}}),
            )
        };
        f.reader.handle(decision("d2", 2, "0"));
        f.reader.handle(decision("d3", 3, &proposed.plan_hash));
        f.reader.handle(decision("d4", 4, &proposed.plan_hash));
        let rejected = |id: &str, reason| (id.to_string(), AckStatus::Rejected, Some(reason));
        assert_eq!(
            acks(&f),
            vec![
                rejected("d1", RejectReason::Malformed),
                rejected("d2", RejectReason::ActionMismatch),
                ("d3".to_string(), AckStatus::Accepted, None),
                rejected("d4", RejectReason::UnknownRequest),
            ]
        );
        assert!(proposed.wake.try_recv().is_ok());
    }

    /// chela#651 P1d: lock order is verifier -> Plans -> emitter. `Plans`
    /// never takes the verifier, so a proposal and a close complete while the
    /// reader holds it (5 s watchdog); an `end` frame resolves a pending
    /// proposal `no_human` (B19), never `interrupted`.
    #[test]
    fn plans_never_wait_on_the_verifier_and_end_resolves_no_human() {
        let mut f = fixture();
        let plans = f.reader.context.plans.clone();
        let held = f.reader.context.verifier.lock().unwrap();
        let (done, finished) = mpsc::channel();
        let worker = plans.clone();
        std::thread::spawn(move || {
            let step = super::super::plans::PlanStep {
                id: "s1".into(),
                title: "one".into(),
            };
            let proposed = worker.propose(&[step]).expect("open registry");
            let _ = done.send(proposed);
        });
        let proposed = finished
            .recv_timeout(std::time::Duration::from_secs(5))
            .expect("propose must not wait on the verifier");
        drop(held);
        f.reader.handle(work("end", "e1", 1));
        assert_eq!(
            proposed.wake.try_recv(),
            Ok(super::super::plans::Resolution::NoHuman)
        );
        assert!(plans.propose(&[]).is_none(), "closed by end");
    }

    /// chela#651 P1c: `user_shell`, `share` and `external_edit` (3b) are work,
    /// queued in arrival order behind prompts; each needs its own non-blank
    /// field (`command`, `shell_id`, `path`).
    #[test]
    fn user_shell_and_share_are_queued_as_work_and_need_their_field() {
        let mut f = fixture();
        let frame = |kind: &str, id: &str, n: u64, field: &str, value: &str| {
            signed(serde_json::json!({"type": kind, "id": id, "epoch": 0, "n": n, field: value}))
        };
        f.reader
            .handle(frame("user_shell", "u1", 1, "command", "git status"));
        f.reader.handle(frame("share", "s1", 2, "shell_id", "u1"));
        f.reader
            .handle(frame("user_shell", "u2", 3, "text", "git status"));
        f.reader.handle(frame("share", "s2", 4, "shell_id", "  "));
        f.reader
            .handle(frame("external_edit", "e1", 5, "path", "src/a.rs"));
        f.reader.handle(frame("external_edit", "e2", 6, "path", ""));
        let malformed = Some(RejectReason::Malformed);
        assert_eq!(
            acks(&f),
            vec![
                ("u1".to_string(), AckStatus::Accepted, None),
                ("s1".to_string(), AckStatus::Accepted, None),
                ("u2".to_string(), AckStatus::Rejected, malformed),
                ("s2".to_string(), AckStatus::Rejected, malformed),
                ("e1".to_string(), AckStatus::Accepted, None),
                ("e2".to_string(), AckStatus::Rejected, malformed),
            ]
        );
        let queued: Vec<_> = f.demux.close_and_drain().iter().map(|w| w.kind).collect();
        assert_eq!(
            queued,
            vec![
                FrameKind::UserShell,
                FrameKind::Share,
                FrameKind::ExternalEdit
            ]
        );
    }

    /// chela#651 P1b: without `--approval-channel`, every frame that carries the
    /// user's authority is refused `no_human_channel`; other P1c types keep
    /// `unsupported_in_this_phase`.
    #[test]
    fn authority_frames_need_the_human_channel() {
        let mut f = fixture_with(false);
        f.reader.handle(work("user_shell", "u1", 1));
        f.reader.handle(work("plan_decision", "p1", 2));
        f.reader.handle(work("approval_answer", "a1", 3));
        f.reader.handle(work("read_file", "r1", 4));
        f.reader.handle(work("share", "s1", 5));
        f.reader.handle(work("external_edit", "e1", 6));
        f.reader.handle(command("c1", 7, "status", ""));
        f.reader.handle(work("steer", "s2", 8));
        let no_channel = Some(RejectReason::NoHumanChannel);
        assert_eq!(
            acks(&f),
            vec![
                ("u1".to_string(), AckStatus::Rejected, no_channel),
                ("p1".to_string(), AckStatus::Rejected, no_channel),
                ("a1".to_string(), AckStatus::Rejected, no_channel),
                ("r1".to_string(), AckStatus::Rejected, no_channel),
                ("s1".to_string(), AckStatus::Rejected, no_channel),
                ("e1".to_string(), AckStatus::Rejected, no_channel),
                ("c1".to_string(), AckStatus::Rejected, no_channel),
                ("s2".to_string(), AckStatus::Rejected, no_channel),
            ]
        );
    }

    /// chela#651 P1c (PSak L2 read_file timing amendment): a `read_file` sent
    /// while a turn runs is acked at once but only QUEUED — served at the next
    /// turn boundary, after earlier work (FIFO with a queued `user_shell`).
    /// Mutant: route `read_file` as an immediate control frame (the queue goes red).
    #[test]
    fn a_read_file_during_a_turn_is_acked_now_and_queued_in_order() {
        let mut f = fixture();
        f.demux.set_turn_running(true);
        let frame = |kind: &str, id: &str, n: u64, field: &str, value: &str| {
            signed(serde_json::json!({"type": kind, "id": id, "epoch": 0, "n": n, field: value}))
        };
        f.reader
            .handle(frame("user_shell", "u1", 1, "command", "ls"));
        f.reader
            .handle(frame("read_file", "r1", 2, "path", "README.md"));
        f.reader
            .handle(frame("read_file", "r2", 3, "max_bytes", "9"));
        assert_eq!(
            acks(&f),
            vec![
                ("u1".to_string(), AckStatus::Accepted, None),
                ("r1".to_string(), AckStatus::Accepted, None),
                (
                    "r2".to_string(),
                    AckStatus::Rejected,
                    Some(RejectReason::Malformed)
                ),
            ]
        );
        let queued: Vec<_> = f
            .demux
            .close_and_drain()
            .iter()
            .map(|w| (w.kind, w.id().map(str::to_string)))
            .collect();
        assert_eq!(
            queued,
            vec![
                (FrameKind::UserShell, Some("u1".to_string())),
                (FrameKind::ReadFile, Some("r1".to_string())),
            ]
        );
    }

    /// chela#51: a `set_model` with a well-formed name is acked at once and queued in order
    /// behind earlier work; a missing, blank, over-long, control-character or `-`-leading
    /// name is `malformed`; a full queue is `queue_full`. Mutant: skip the shape check.
    #[test]
    fn set_model_is_queued_after_a_prompt_and_a_bad_name_is_malformed() {
        let mut f = fixture();
        let frame = |id: &str, n: u64, model: serde_json::Value| {
            signed(
                serde_json::json!({"type": "set_model", "id": id, "epoch": 0, "n": n, "model": model}),
            )
        };
        f.reader.handle(work("prompt", "p1", 1));
        f.reader.handle(frame("m1", 2, "codex/example".into()));
        f.reader.handle(frame("m2", 3, "".into()));
        f.reader.handle(frame("m3", 4, "  ".into()));
        f.reader.handle(frame("m4", 5, "x".repeat(129).into()));
        f.reader.handle(frame("m5", 6, "a\nb".into()));
        f.reader.handle(frame("m6", 7, "-m".into()));
        f.reader.handle(frame("m7", 8, 7.into()));
        f.reader.handle(frame("m8", 9, "x".repeat(128).into()));
        f.reader.handle(signed(
            serde_json::json!({"type": "set_model", "id": "m9", "epoch": 0, "n": 10}),
        ));
        let malformed = Some(RejectReason::Malformed);
        let accepted = |id: &str| (id.to_string(), AckStatus::Accepted, None);
        let rejected = |id: &str| (id.to_string(), AckStatus::Rejected, malformed);
        assert_eq!(
            acks(&f),
            vec![
                accepted("p1"),
                accepted("m1"),
                rejected("m2"),
                rejected("m3"),
                rejected("m4"),
                rejected("m5"),
                rejected("m6"),
                rejected("m7"),
                accepted("m8"),
                rejected("m9"),
            ]
        );
        let queued: Vec<_> = f.demux.close_and_drain().iter().map(|w| w.kind).collect();
        assert_eq!(
            queued,
            vec![FrameKind::Prompt, FrameKind::SetModel, FrameKind::SetModel]
        );
    }

    /// chela#51: `set_model` needs the human channel; without it the ack names
    /// `not_permitted`, and nothing is queued. Mutant: drop the permission arm.
    #[test]
    fn set_model_without_the_human_channel_is_not_permitted() {
        let mut f = fixture_with(false);
        f.reader.handle(signed(
            serde_json::json!({"type": "set_model", "id": "m1", "epoch": 0, "n": 1, "model": "codex/example"}),
        ));
        assert_eq!(
            acks(&f),
            vec![(
                "m1".to_string(),
                AckStatus::Rejected,
                Some(RejectReason::NotPermitted)
            )]
        );
        assert!(f.demux.close_and_drain().is_empty());
    }

    /// `--allow-set-model` without the channel: a signed `set_model` is queued, every
    /// frame that carries the user's authority stays `no_human_channel`, and a bad MAC
    /// is still dropped. Mutant: fold the flag into `human_channel`.
    #[test]
    fn allow_set_model_admits_set_model_and_nothing_else() {
        let mut f = fixture_with(false);
        f.reader.context.allow_set_model = true;
        let refused = [
            "approval_answer",
            "user_shell",
            "read_file",
            "share",
            "external_edit",
            "plan_decision",
            "command",
            "steer",
        ];
        for (n, kind) in (1..).zip(refused) {
            f.reader.handle(work(kind, kind, n));
        }
        f.reader.handle(signed(serde_json::json!({
            "type": "prompt", "id": "att", "epoch": 0, "n": 9, "text": "hi", "attachments": ["a"]
        })));
        let mut expected: Vec<_> = refused
            .iter()
            .chain(&["att"])
            .map(|id| {
                (
                    (*id).to_string(),
                    AckStatus::Rejected,
                    Some(RejectReason::NoHumanChannel),
                )
            })
            .collect();
        assert_eq!(acks(&f), expected);

        let frame = serde_json::json!(
            {"type": "set_model", "id": "m1", "epoch": 0, "n": 10, "model": "codex/example"}
        );
        let forged = sign_frame(&SessionKey::new([4u8; 32]), &frame);
        f.reader.handle(BoundedLine::Line(forged));
        assert_eq!(acks(&f), expected, "a bad MAC is never acked");
        f.reader.handle(signed(frame));
        expected.push(("m1".to_string(), AckStatus::Accepted, None));
        assert_eq!(acks(&f), expected);
        let queued = f.demux.close_and_drain();
        assert_eq!(queued.len(), 1);
        assert_eq!(queued[0].kind, FrameKind::SetModel);
    }

    fn command(id: &str, n: u64, name: &str, args: &str) -> BoundedLine {
        signed(serde_json::json!(
            {"type": "command", "id": id, "epoch": 0, "n": n, "name": name, "args": args}
        ))
    }

    #[test]
    fn allow_chat_commands_opens_only_the_named_commands_and_steer() {
        use serde_json::json;
        use RejectReason::{Malformed, NoHumanChannel, NotPermitted};

        for (chat, model) in [(false, false), (false, true), (true, false), (true, true)] {
            let mut f = fixture_with(false);
            f.reader.context.allow_chat_commands = chat;
            f.reader.context.allow_set_model = model;
            // No background source: a `bg_stop` that is admitted has nothing to answer it.
            let no_background = f.reader.context.background.is_none();
            let mut n = 0;
            let mut check = |mut frame: serde_json::Value, reason: Option<RejectReason>| {
                n += 1;
                let id = format!("f{n}");
                frame["id"] = json!(id);
                frame["epoch"] = json!(0);
                frame["n"] = json!(n);
                assert!(f.reader.handle(signed(frame)));
                let status = if reason.is_some() {
                    AckStatus::Rejected
                } else {
                    AckStatus::Accepted
                };
                assert_eq!(acks(&f).last(), Some(&(id, status, reason)));
            };
            for name in COMMAND_NAMES
                .into_iter()
                .chain(["COMPACT", "goal ", "unknown"])
            {
                let (args, chat_ok) = if name == "bg_stop" {
                    ("monitor:session:0000000a:1767225600000", true)
                } else {
                    ("", matches!(name, "compact" | "goal" | "bg"))
                };
                let reason = if !(chat && chat_ok) {
                    Some(NoHumanChannel)
                } else if name == "bg_stop" && no_background {
                    Some(RejectReason::UnsupportedInThisPhase)
                } else {
                    None
                };
                check(
                    json!({"type": "command", "name": name, "args": args}),
                    reason,
                );
            }
            for frame in [
                json!({"type": "command", "args": ""}),
                json!({"type": "command", "name": 1, "args": ""}),
                json!({"type": "prompt", "text": "hi", "attachments": ["a"]}),
            ] {
                check(frame, Some(NoHumanChannel));
            }
            for kind in [
                "approval_answer",
                "user_shell",
                "read_file",
                "share",
                "external_edit",
                "plan_decision",
            ] {
                check(json!({"type": kind}), Some(NoHumanChannel));
            }
            check(
                json!({"type": "command", "name": "compact", "args": 1}),
                Some(if chat { Malformed } else { NoHumanChannel }),
            );
            check(
                json!({"type": "steer", "text": "hi", "attachments": []}),
                Some(if chat { Malformed } else { NoHumanChannel }),
            );
            check(
                json!({"type": "steer", "text": "hi"}),
                (!chat).then_some(NoHumanChannel),
            );
            check(
                json!({"type": "set_model", "model": "claude-sonnet-5"}),
                (!model).then_some(NotPermitted),
            );

            let queued: Vec<_> = f
                .demux
                .close_and_drain()
                .iter()
                .map(|frame| frame.kind)
                .collect();
            let mut expected = Vec::new();
            if chat {
                expected.extend([
                    FrameKind::Command,
                    FrameKind::Command,
                    FrameKind::Command,
                    FrameKind::Prompt,
                ]);
            }
            if model {
                expected.push(FrameKind::SetModel);
            }
            assert_eq!(queued, expected);
        }
    }

    /// chela#609: while a turn runs a `command` is acked at once and only queued, in arrival
    /// order with prompts; chela#782 answers a framed `bg` with empty args directly instead.
    #[test]
    fn every_command_is_queued_during_a_turn() {
        let mut f = fixture();
        f.reader.context.background = Some(Arc::new(FixedQuery(BgAnswer {
            items: Vec::new(),
            queued: 0,
            omitted: 0,
            reply: "Background: nothing running".to_string(),
        })));
        f.demux.set_turn_running(true);
        f.reader.handle(work("prompt", "p1", 1));
        for (n, name) in (2..).zip(COMMAND_NAMES) {
            let args = if name == "bg_stop" {
                "monitor:session:0000000a:1767225600000"
            } else {
                ""
            };
            f.reader.handle(command(name, n, name, args));
        }
        let after_names = 2 + COMMAND_NAMES.len();
        f.reader
            .handle(command("list", after_names as u64, "model", " --list "));
        f.reader.handle(command(
            "long",
            after_names as u64 + 1,
            "tasks",
            &"x".repeat(4096),
        ));
        assert!(acks(&f).iter().all(|(_, s, _)| *s == AckStatus::Accepted));
        let bgs = f.sink.bgs.lock().unwrap();
        assert_eq!(bgs.len(), 1);
        assert_eq!(bgs[0].0, "bg");
        drop(bgs);
        assert_eq!(f.sink.stops.lock().unwrap().len(), 1);
        let queued = f.demux.close_and_drain();
        let ids: Vec<_> = queued.iter().filter_map(|w| w.id()).collect();
        let expected: Vec<String> = std::iter::once("p1".to_string())
            .chain(
                COMMAND_NAMES
                    .iter()
                    .filter(|name| **name != "bg" && **name != "bg_stop")
                    .map(|name| (*name).to_string()),
            )
            .chain(["list".to_string(), "long".to_string()])
            .collect();
        assert_eq!(ids, expected);
        assert!(queued[1..].iter().all(|w| w.kind == FrameKind::Command));
        assert_eq!(f.interrupt.0.load(Ordering::SeqCst), 0);
    }

    /// chela#782: an empty `bg` is answered between turns too, without touching the queue,
    /// and its non-empty form keeps the queued path without an answer here.
    #[test]
    fn empty_bg_is_answered_directly_and_non_empty_bg_is_queued() {
        let mut f = fixture();
        let answer = BgAnswer {
            items: vec![crate::BgStateItem {
                kind: crate::BgStateItemKind::Monitor,
                source: Some(crate::BgStateSource::Session),
                id: "0000000a".into(),
                label: "watch tests".into(),
                age_secs: 3,
                idle_secs: None,
                target: Some("monitor:session:0000000a:1767225600000".into()),
            }],
            queued: 2,
            omitted: 0,
            reply: "Background (1)\n  monitor  0000000a watch tests".into(),
        };
        f.reader.context.background = Some(Arc::new(FixedQuery(answer.clone())));
        assert!(f.reader.handle(command("b1", 1, "bg", "")));
        assert_eq!(
            acks(&f),
            vec![("b1".to_string(), AckStatus::Accepted, None)]
        );
        assert_eq!(
            f.sink.bgs.lock().unwrap().clone(),
            vec![("b1".to_string(), Some(answer))]
        );
        assert!(f.demux.is_idle(), "the queue was not touched");
        assert!(
            matches!(f.receiver.try_recv(), Err(mpsc::TryRecvError::Empty)),
            "no queue wake was sent"
        );
        assert!(f.reader.handle(command("b2", 2, "bg", "now")));
        assert_eq!(f.sink.bgs.lock().unwrap().len(), 1);
        let queued = f.demux.close_and_drain();
        assert_eq!(queued.len(), 1);
        assert_eq!(queued[0].id(), Some("b2"));
    }

    /// chela#782: a list that cannot be read (panic) makes the whole answer unavailable.
    #[test]
    fn a_panicking_background_query_is_unavailable() {
        let mut f = fixture();
        f.reader.context.background = Some(Arc::new(PanicQuery));
        let hook = std::panic::take_hook();
        std::panic::set_hook(Box::new(|_| {}));
        let handled = f.reader.handle(command("b1", 1, "bg", ""));
        std::panic::set_hook(hook);
        assert!(handled);
        assert_eq!(
            acks(&f),
            vec![("b1".to_string(), AckStatus::Accepted, None)]
        );
        assert_eq!(
            f.sink.bgs.lock().unwrap().clone(),
            vec![("b1".to_string(), None::<BgAnswer>)]
        );
        assert!(f.demux.is_idle());
    }

    /// chela#782: many `bg` frames are answered one by one on the reader thread, so none
    /// waits in a queue that could grow.
    #[test]
    fn many_bg_frames_do_not_accumulate_in_the_queue() {
        let mut f = fixture();
        f.reader.context.background = Some(Arc::new(FixedQuery(BgAnswer {
            items: Vec::new(),
            queued: 0,
            omitted: 0,
            reply: "Background: nothing running".to_string(),
        })));
        f.demux.set_turn_running(true);
        for n in 1..=200 {
            assert!(f.reader.handle(command(&format!("b{n}"), n, "bg", "")));
            assert!(f.demux.is_idle());
        }
        assert_eq!(f.sink.bgs.lock().unwrap().len(), 200);
        assert_eq!(acks(&f).len(), 200);
    }

    /// chela#782: a valid `bg_stop` is acked, then reported to the sink with the
    /// trimmed target, without touching the work queue.
    #[test]
    fn bg_stop_acks_then_reports_the_trimmed_target() {
        use crate::BgStopOutcome;
        let mut f = fixture();
        let query = Arc::new(StopQuery::new(BgStopOutcome::Stopping));
        f.reader.context.background = Some(query.clone());
        assert!(f.reader.handle(command(
            "s1",
            1,
            "bg_stop",
            "  monitor:session:0000000a:1767225600000  ",
        )));
        assert_eq!(
            acks(&f),
            vec![("s1".to_string(), AckStatus::Accepted, None)]
        );
        assert_eq!(
            *f.sink.stops.lock().unwrap(),
            vec![(
                "s1".to_string(),
                "monitor:session:0000000a:1767225600000".to_string(),
                BgStopOutcome::Stopping
            )]
        );
        assert_eq!(
            *f.sink.calls.lock().unwrap(),
            vec!["ack:s1".to_string(), "bg_stopped:s1".to_string()]
        );
        assert_eq!(
            *query.calls.lock().unwrap(),
            vec![(
                crate::BgStateSource::Session,
                "0000000a".to_string(),
                1767225600000
            )]
        );
        assert!(f.demux.is_idle());
        assert!(matches!(
            f.receiver.try_recv(),
            Err(mpsc::TryRecvError::Empty)
        ));
    }

    /// chela#782: a session that has ended refuses `bg` and sends no list.
    #[test]
    fn a_halted_session_refuses_bg() {
        let mut f = fixture();
        f.reader.context.background = Some(Arc::new(PanicQuery));
        f.demux.halt();
        f.reader.handle(command("b1", 1, "bg", ""));
        assert_eq!(
            acks(&f),
            vec![(
                "b1".to_string(),
                AckStatus::Rejected,
                Some(RejectReason::NotDelivered)
            )]
        );
        assert!(f.sink.bgs.lock().unwrap().is_empty());
        assert!(f.demux.lock().queue.is_empty());
    }

    /// chela#782: a session that has ended stops nothing and queues nothing.
    #[test]
    fn a_halted_session_refuses_bg_stop() {
        use crate::BgStopOutcome;
        let mut f = fixture();
        let query = Arc::new(StopQuery::new(BgStopOutcome::Stopping));
        f.reader.context.background = Some(query.clone());
        f.demux.halt();
        let target = "monitor:session:0000000a:1767225600000";
        f.reader.handle(command("s1", 1, "bg_stop", target));
        assert_eq!(
            acks(&f),
            vec![(
                "s1".to_string(),
                AckStatus::Rejected,
                Some(RejectReason::NotDelivered)
            )]
        );
        assert!(query.calls.lock().unwrap().is_empty());
        assert!(f.sink.stops.lock().unwrap().is_empty());
        assert!(f.demux.lock().queue.is_empty());
    }

    /// chela#782: only a `command` frame may stop a monitor. A prompt needs no command
    /// permission, so one that carries the same members is still just a prompt.
    #[test]
    fn a_prompt_that_names_bg_stop_stays_a_prompt() {
        use crate::BgStopOutcome;
        let mut f = fixture_with(false);
        let query = Arc::new(StopQuery::new(BgStopOutcome::Stopping));
        f.reader.context.background = Some(query.clone());
        f.reader.handle(signed(serde_json::json!(
            {"type": "prompt", "id": "p1", "epoch": 0, "n": 1, "text": "hello",
             "name": "bg_stop", "args": "monitor:session:0000000a:1767225600000"}
        )));
        assert_eq!(
            acks(&f),
            vec![("p1".to_string(), AckStatus::Accepted, None)]
        );
        assert!(query.calls.lock().unwrap().is_empty());
        assert!(f.demux.pop(false).is_some());
    }

    /// chela#782: every malformed target is refused as `malformed` before the query is
    /// called, and nothing enters the queue.
    #[test]
    fn bg_stop_refuses_every_malformed_target() {
        use crate::BgStopOutcome;
        let mut f = fixture();
        let query = Arc::new(StopQuery::new(BgStopOutcome::Stopping));
        f.reader.context.background = Some(query.clone());
        // Zero-padded, so only the length limit can refuse it: the number itself parses.
        let long = format!("monitor:session:0000000a:{:0>60}", 1);
        let cases = [
            "".to_string(),
            "   ".to_string(),
            "agent:session:0000000a:1767225600000".to_string(),
            "monitor:session:0000000a".to_string(),
            "monitor:session:0000000a:1767225600000:extra".to_string(),
            "monitor:other:0000000a:1767225600000".to_string(),
            "monitor:session:0000000A:1767225600000".to_string(),
            "monitor:session:0000000:1767225600000".to_string(),
            "monitor:session:0000000g:1767225600000".to_string(),
            "monitor:session:0000000a:".to_string(),
            "monitor:session:0000000a:+1".to_string(),
            "monitor:session:0000000a:-1".to_string(),
            "monitor:session:0000000a:18446744073709551616".to_string(),
            "monitor:session:0000000a:1 2".to_string(),
            "monitor:session:0000000a:1 monitor:session:0000000b:2".to_string(),
            "monitor:session:0000000a:1\n".to_string(),
            long,
        ];
        for (i, args) in cases.iter().enumerate() {
            let id = format!("s{}", i + 1);
            assert!(f.reader.handle(command(&id, i as u64 + 1, "bg_stop", args)));
            assert_eq!(
                acks(&f).last().cloned(),
                Some((id, AckStatus::Rejected, Some(RejectReason::Malformed))),
                "{args:?}"
            );
        }
        assert!(query.calls.lock().unwrap().is_empty());
        assert!(f.sink.stops.lock().unwrap().is_empty());
        assert!(f.demux.is_idle());
        assert!(matches!(
            f.receiver.try_recv(),
            Err(mpsc::TryRecvError::Empty)
        ));
    }

    /// chela#782: without a background query (a work-queue receipt session) `bg_stop`
    /// is `unsupported_in_this_phase` and never queued.
    #[test]
    fn bg_stop_without_a_background_query_is_unsupported() {
        let mut f = fixture();
        f.reader.context.input_events = true;
        f.reader.context.background = None;
        assert!(f.reader.handle(command(
            "s1",
            1,
            "bg_stop",
            "monitor:session:0000000a:1767225600000",
        )));
        assert_eq!(
            acks(&f),
            vec![(
                "s1".to_string(),
                AckStatus::Rejected,
                Some(RejectReason::UnsupportedInThisPhase)
            )]
        );
        assert!(f.sink.stops.lock().unwrap().is_empty());
        assert!(f.demux.is_idle());
        assert!(matches!(
            f.receiver.try_recv(),
            Err(mpsc::TryRecvError::Empty)
        ));
    }

    /// chela#782: `bg_stop` needs `--allow-chat-commands` or the human channel; the
    /// query is not called when permission is refused.
    #[test]
    fn bg_stop_needs_the_chat_flag_or_the_human_channel() {
        use crate::BgStopOutcome;
        let target = "monitor:session:0000000a:1767225600000";
        let mut f = fixture_with(false);
        let query = Arc::new(StopQuery::new(BgStopOutcome::Stopping));
        f.reader.context.background = Some(query.clone());
        assert!(f.reader.handle(command("s1", 1, "bg_stop", target)));
        assert_eq!(
            acks(&f),
            vec![(
                "s1".to_string(),
                AckStatus::Rejected,
                Some(RejectReason::NoHumanChannel)
            )]
        );
        assert!(query.calls.lock().unwrap().is_empty());
        assert!(f.sink.stops.lock().unwrap().is_empty());

        f.reader.context.allow_chat_commands = true;
        assert!(f.reader.handle(command("s2", 2, "bg_stop", target)));
        assert_eq!(
            acks(&f).last().cloned(),
            Some(("s2".to_string(), AckStatus::Accepted, None))
        );
        assert_eq!(query.calls.lock().unwrap().len(), 1);
        assert_eq!(f.sink.stops.lock().unwrap().len(), 1);

        let mut f = fixture();
        let query = Arc::new(StopQuery::new(BgStopOutcome::AlreadyFinished));
        f.reader.context.background = Some(query.clone());
        assert!(f.reader.handle(command("s3", 1, "bg_stop", target)));
        assert_eq!(
            acks(&f),
            vec![("s3".to_string(), AckStatus::Accepted, None)]
        );
        assert_eq!(query.calls.lock().unwrap().len(), 1);
        assert_eq!(
            f.sink.stops.lock().unwrap()[0].2,
            BgStopOutcome::AlreadyFinished
        );
    }

    /// chela#782: a replayed `bg_stop` frame id is refused and does not stop twice.
    #[test]
    fn a_replayed_bg_stop_id_is_refused() {
        use crate::BgStopOutcome;
        let mut f = fixture();
        let query = Arc::new(StopQuery::new(BgStopOutcome::Stopping));
        f.reader.context.background = Some(query.clone());
        let target = "monitor:session:0000000a:1767225600000";
        assert!(f.reader.handle(command("s1", 1, "bg_stop", target)));
        assert!(f.reader.handle(command("s1", 2, "bg_stop", target)));
        assert_eq!(
            acks(&f).last().cloned(),
            Some((
                "s1".to_string(),
                AckStatus::Rejected,
                Some(RejectReason::Duplicate)
            ))
        );
        assert_eq!(query.calls.lock().unwrap().len(), 1);
        assert_eq!(f.sink.stops.lock().unwrap().len(), 1);
        assert!(f.demux.is_idle());
    }

    /// chela#782: a panic while stopping still acks and reports `unavailable`.
    #[test]
    fn a_panicking_bg_stop_query_is_unavailable() {
        use crate::BgStopOutcome;
        let mut f = fixture();
        f.reader.context.background = Some(Arc::new(PanicQuery));
        let hook = std::panic::take_hook();
        std::panic::set_hook(Box::new(|_| {}));
        let handled = f.reader.handle(command(
            "s1",
            1,
            "bg_stop",
            "monitor:session:0000000a:1767225600000",
        ));
        std::panic::set_hook(hook);
        assert!(handled);
        assert_eq!(
            acks(&f),
            vec![("s1".to_string(), AckStatus::Accepted, None)]
        );
        assert_eq!(
            f.sink.stops.lock().unwrap()[0].2,
            BgStopOutcome::Unavailable
        );
        assert!(f.demux.is_idle());
    }

    #[test]
    fn proactive_commands_are_valid_signed_work() {
        let mut f = fixture();
        for (n, name) in [(1, "proactive"), (2, "proposals")] {
            f.reader.handle(command(name, n, name, ""));
            assert_eq!(
                f.demux.pop(false).as_ref().and_then(|frame| frame.id()),
                Some(name)
            );
        }
    }

    #[test]
    fn queued_frame_wins_the_same_tick_as_a_wake() {
        let mut f = fixture();
        assert!(f.demux.pop(false).is_none());
        f.reader.handle(work("prompt", "p", 1));
        assert!(!f.demux.is_idle());
        assert!(f.demux.pop(false).is_some());
        assert!(f.demux.is_idle());
        f.demux.halt();
        assert!(!f.demux.is_idle());
    }

    #[test]
    fn human_activity_is_reported_for_work_and_side_channel_frames() {
        let mut f = fixture();
        let count = Arc::new(AtomicUsize::new(0));
        let seen = count.clone();
        f.reader.context.on_human_input = Some(Box::new(move || {
            seen.fetch_add(1, Ordering::SeqCst);
        }));
        for (i, kind) in [
            "prompt",
            "steer",
            "command",
            "approval_answer",
            "plan_decision",
            "interrupt",
            "end",
        ]
        .into_iter()
        .enumerate()
        {
            let mut frame =
                serde_json::json!({"type":kind,"epoch":0,"n":i+1,"id":kind,"text":"hi"});
            frame["name"] = "status".into();
            frame["args"] = "".into();
            f.reader.handle(signed(frame));
            assert_eq!(count.load(Ordering::SeqCst), i + 1, "{kind}");
        }
    }

    /// An unknown name or a wrong shape is `malformed` and never queued. A model name is one
    /// too: it needs a `set_model` frame.
    #[test]
    fn a_command_of_another_shape_is_malformed() {
        let mut f = fixture();
        let mut bad: Vec<serde_json::Value> = [
            ("", ""),
            ("Status", ""),
            ("status ", ""),
            ("/status", ""),
            ("stat\u{200b}us", ""),
            ("st\u{430}tus", ""),
            ("steer", ""),
            ("exit", ""),
            ("retry", "now"),
            ("model", "codex/example"),
            ("model", "--list x"),
            ("model", "\u{200b}"),
            ("tasks", "list\nmore"),
            ("tasks", &"x".repeat(4097)),
        ]
        .iter()
        .map(|(name, args)| serde_json::json!({"name": name, "args": args}))
        .collect();
        bad.extend([
            serde_json::json!({}),
            serde_json::json!({"name": "status"}),
            serde_json::json!({"args": ""}),
            serde_json::json!({"name": "status", "args": null}),
            serde_json::json!({"name": "status", "args": ["x"]}),
            serde_json::json!({"name": ["status"], "args": ""}),
            serde_json::json!({"command": "status", "args": ""}),
        ]);
        let total = bad.len();
        for (n, mut frame) in (1u64..).zip(bad) {
            (frame["type"], frame["id"]) = ("command".into(), format!("c{n}").into());
            (frame["epoch"], frame["n"]) = (0.into(), n.into());
            f.reader.handle(signed(frame.clone()));
            let last = acks(&f).pop().expect("an ack");
            assert_eq!(last.2, Some(RejectReason::Malformed), "{frame}");
        }
        assert_eq!(acks(&f).len(), total);
        assert!(f.demux.close_and_drain().is_empty());
    }

    /// Seed 609, 2000 rounds: random `args` are taken only when no character in them breaks a
    /// line or controls a terminal; the invisible ones that do neither pass as typed.
    #[test]
    fn command_args_are_one_line_whatever_they_hold() {
        const BREAKS: [char; 12] = [
            '\0', '\n', '\r', '\u{b}', '\u{c}', '\u{1b}', '\u{7f}', '\u{85}', '\u{9b}', '\u{2028}',
            '\u{2029}', '\u{8}',
        ];
        const FINE: [char; 12] = [
            'a',
            ' ',
            '\t',
            '-',
            'ก',
            '\u{200b}',
            '\u{202e}',
            '\u{ad}',
            '\u{600}',
            '\u{605}',
            '\u{e0041}',
            '\u{feff}',
        ];
        let mut state = 609u64;
        let mut next = |bound: usize| {
            state = state
                .wrapping_mul(6_364_136_223_846_793_005)
                .wrapping_add(1_442_695_040_888_963_407);
            (state >> 33) as usize % bound
        };
        for round in 0..2000 {
            let mut args: Vec<char> = (0..next(40)).map(|_| FINE[next(12)]).collect();
            let broken = round % 2 == 1;
            if broken {
                args.insert(next(args.len() + 1), BREAKS[next(12)]);
            }
            let args: String = args.into_iter().collect();
            let frame = serde_json::json!({"name": "tasks", "args": args});
            let taken = command_shape_ok(frame.as_object().expect("an object"));
            assert_eq!(taken, !broken, "round {round}: {args:?}");
        }
    }

    /// Wrong keys get no ack; replayed numbers, used ids and stale epochs are refused.
    #[test]
    fn a_forged_or_replayed_command_or_steer_never_runs() {
        for (kind, in_turn) in [("command", false), ("steer", false), ("steer", true)] {
            only_the_good_frame_runs(kind, in_turn);
        }
    }

    fn only_the_good_frame_runs(kind: &str, in_turn: bool) {
        let (mut f, inbox) = steered();
        if !in_turn {
            inbox.close();
        }
        let frame = |id: &str, epoch: u64, n: u64| serde_json::json!({"type": kind, "id": id, "epoch": epoch, "n": n, "name": "tasks", "args": "approve 1", "text": "x"});
        f.reader
            .handle(BoundedLine::Line(frame("c0", 0, 1).to_string()));
        let other = SessionKey::new([4u8; 32]);
        f.reader
            .handle(BoundedLine::Line(sign_frame(&other, &frame("c0", 0, 1))));
        assert!(acks(&f).is_empty(), "an unsigned frame is never acked");
        f.reader.handle(signed(frame("c1", 0, 1)));
        f.reader.handle(signed(frame("c2", 0, 1)));
        f.reader.handle(signed(frame("c1", 0, 2)));
        f.reader.handle(signed(frame("c3", 7, 3)));
        let got = acks(&f);
        assert_eq!(got[0], ("c1".to_string(), AckStatus::Accepted, None));
        let reasons: Vec<_> = got[1..].iter().map(|a| a.2).collect();
        assert_eq!(
            reasons,
            [
                Some(RejectReason::Replay),
                Some(RejectReason::Duplicate),
                Some(RejectReason::StaleAttach)
            ]
        );
        assert_eq!(f.demux.close_and_drain().len(), usize::from(!in_turn));
        assert_eq!(inbox.close().len(), usize::from(in_turn));
    }

    /// An inbox that is open between `open` and `close`, as the kernel's is.
    #[derive(Default)]
    struct Inbox(Mutex<(bool, Vec<usize>)>);
    impl SteerInbox for Inbox {
        fn open(&self) {
            self.0.lock().unwrap().0 = true;
        }
        fn offer(&self, _text: &str, slot: usize) -> bool {
            let mut inbox = self.0.lock().unwrap();
            if inbox.0 {
                inbox.1.push(slot);
            }
            inbox.0
        }
        fn close(&self) -> Vec<usize> {
            std::mem::take(&mut *self.0.lock().unwrap()).1
        }
    }

    fn steered() -> (Fixture, Arc<Inbox>) {
        let (mut f, inbox) = (fixture(), Arc::new(Inbox::default()));
        f.demux = Arc::new(Demux::with_steering(inbox.clone()));
        f.reader.context.demux = f.demux.clone();
        f.demux.set_turn_running(true);
        f.demux.open_steering();
        (f, inbox)
    }

    fn steer(id: &str, n: u64) -> BoundedLine {
        signed(serde_json::json!({"type": "steer", "id": id, "epoch": 0, "n": n, "text": id}))
    }

    fn scoped_steer(n: u64) -> BoundedLine {
        signed(
            serde_json::json!({"type": "steer", "id": "scoped", "epoch": 0, "n": n,
            "text": "this reply", "only_this_reply": true}),
        )
    }

    fn assert_scoped_steer_refused(f: &mut Fixture, n: u64) {
        f.reader.handle(scoped_steer(n));
        assert_eq!(
            acks(f).pop().unwrap(),
            (
                "scoped".into(),
                AckStatus::Rejected,
                Some(RejectReason::SteerUnavailable),
            )
        );
        assert!(f.demux.pop(false).is_none());
    }

    #[test]
    fn a_scoped_steer_is_refused_when_idle() {
        let (mut f, _) = steered();
        assert!(f.demux.end_turn(&*f.sink, || false).is_none());
        assert_scoped_steer_refused(&mut f, 1);
    }

    #[test]
    fn a_scoped_steer_is_refused_once_the_session_is_closing() {
        let (mut f, _) = steered();
        f.demux.close_and_drain();
        assert_scoped_steer_refused(&mut f, 1);
    }

    #[test]
    fn a_scoped_steer_is_refused_when_the_inbox_is_full() {
        let (mut f, inbox) = steered();
        let cap = WORK_QUEUE_CAPACITY as u64;
        for n in 1..=cap {
            f.reader.handle(steer(&format!("s{n}"), n));
        }
        assert_scoped_steer_refused(&mut f, cap + 1);
        assert_eq!(inbox.close().len(), WORK_QUEUE_CAPACITY);
    }

    /// A reattach restarts the frame numbers inside one turn; the ids still tell steers apart.
    #[test]
    fn applied_steers_keep_their_ids_across_a_reattach() {
        let (mut f, _) = steered();
        f.reader.handle(steer("old", 2));
        f.reader.context.verifier.lock().unwrap().accept_hello();
        f.reader.handle(signed(
            serde_json::json!({"type":"steer", "id":"new", "epoch":1, "n":2, "text":"hi"}),
        ));
        let mut told = Vec::new();
        f.demux.steer_applied(&[0], |ids| told.push(ids));
        f.demux.steer_applied(&[0, 1], |ids| told.push(ids));
        f.demux.steer_applied(&[0, 1], |ids| told.push(ids));
        assert_eq!(told, [["old"], ["new"]]);
    }

    #[test]
    fn false_scope_keeps_the_idle_steer_fallback() {
        let (mut f, _) = steered();
        assert!(f.demux.end_turn(&*f.sink, || false).is_none());
        f.reader.handle(signed(
            serde_json::json!({"type":"steer", "id":"s", "epoch":0,
            "n":1, "text":"hi", "only_this_reply":false}),
        ));
        assert_eq!(f.demux.pop(false).unwrap().kind, FrameKind::Prompt);
    }

    #[test]
    fn only_this_reply_must_be_a_boolean() {
        let (mut f, inbox) = steered();
        f.reader.handle(signed(
            serde_json::json!({"type":"steer", "id":"s", "epoch":0,
            "n":1, "text":"hi", "only_this_reply":"true"}),
        ));
        assert_eq!(acks(&f)[0].2, Some(RejectReason::Malformed));
        assert!(inbox.close().is_empty());
    }

    /// chela#609: what the turn did not read is ONE prompt before the queued work, and every one
    /// of its ids is answered when it does not run.
    #[test]
    fn leftover_steers_are_the_next_prompt_or_are_all_reported() {
        let (mut f, inbox) = steered();
        f.reader.context.input_events = true;
        f.reader.handle(work("prompt", "p1", 1));
        f.reader.handle(steer("read", 2));
        inbox.0.lock().unwrap().1.clear(); // the turn read it
        f.reader.handle(steer("a", 3));
        f.reader.handle(steer("b", 4));
        assert!(f.demux.end_turn(&*f.sink, || false).is_none());
        f.reader.handle(steer("late", 5));
        let used = InputDisposition::Steer;
        assert_eq!(
            *f.sink.steers.lock().unwrap(),
            [
                (1, InputDisposition::Queue, 1),
                (2, used, 1),
                (3, used, 1),
                (4, used, 1),
                (5, InputDisposition::SteerAsPrompt, 3)
            ]
        );
        let next = f.demux.pop(false).expect("the leftovers");
        assert_eq!((next.kind, next.n()), (FrameKind::Steer, 3));
        assert_eq!(next.payload["text"], "a\n\nb");
        let mut prompt = f.demux.pop(false).unwrap();
        prompt
            .payload
            .insert(STEER_IDS.into(), serde_json::json!(["not-p1"]));
        let mut queue = f.demux.lock();
        queue.queue.push_front(prompt);
        queue.queue.push_front(next);
        drop(queue);
        f.reader.handle(work("end", "e1", 6));
        let refused: Vec<_> = acks(&f)[6..].iter().map(|a| (a.0.clone(), a.2)).collect();
        let lost = Some(RejectReason::NotDelivered);
        assert_eq!(
            refused,
            ["a", "b", "p1", "late"].map(|id| (id.to_string(), lost))
        );
    }

    /// chela#609: a stopped turn and a session that ended give the leftovers back; nothing is
    /// queued. A steer past the bound of one turn is a prompt.
    #[test]
    fn leftover_steers_of_a_stopped_turn_never_run() {
        let lost = Some(RejectReason::NotDelivered);
        for (stopped, halted) in [(true, false), (false, true)] {
            let (mut f, _) = steered();
            f.reader.handle(steer("a", 1));
            f.reader.handle(steer("b", 2));
            if halted {
                f.demux.halt();
                f.reader.handle(steer("c", 3));
                assert_eq!(acks(&f)[2].2, Some(RejectReason::NotDelivered));
            }
            let dropped = f
                .demux
                .end_turn(&*f.sink, || stopped)
                .expect("the leftovers");
            not_delivered(&*f.sink, [&dropped]);
            let refused = ["a", "b"].map(|id| (id.to_string(), AckStatus::Rejected, lost));
            assert_eq!(acks(&f)[if halted { 3 } else { 2 }..], refused);
            assert!(f.demux.close_and_drain().is_empty());
        }
        let (mut f, inbox) = steered();
        let cap = WORK_QUEUE_CAPACITY as u64;
        for n in 1..=2 * cap + 1 {
            f.reader.handle(steer(&format!("s{n}"), n));
        }
        assert_eq!(inbox.close().len(), WORK_QUEUE_CAPACITY);
        let first = f.demux.pop(false).unwrap();
        assert_eq!((first.kind, first.n()), (FrameKind::Prompt, cap + 1));
        let receipts = f.sink.steers.lock().unwrap();
        assert_eq!(
            receipts[cap as usize],
            (cap + 1, InputDisposition::SteerAsPrompt, 1)
        );
        assert_eq!(receipts.len() as u64, 2 * cap);
        let got = acks(&f);
        let (id, status, reason) = got.last().unwrap();
        assert_eq!(id, &format!("s{}", 2 * cap + 1));
        let full = (AckStatus::Rejected, Some(RejectReason::QueueFull));
        assert_eq!((*status, *reason), full);
        assert!(matches!(
            f.receiver.try_recv(),
            Ok(ReaderMessage::WorkQueued)
        ));
    }

    #[test]
    fn a_steer_needs_text_and_takes_no_prompt_extras() {
        let (mut f, inbox) = steered();
        for (n, extra) in (1..).zip([
            serde_json::json!({}),
            serde_json::json!({"text": "  "}),
            serde_json::json!({"text": 5}),
            serde_json::json!({"text": "x", "skill": "recap"}),
            serde_json::json!({"text": "x", "attachments": ["a"]}),
            serde_json::json!({"text": "x", "steer_ids": null}),
        ]) {
            let mut frame =
                serde_json::json!({"type": "steer", "id": format!("s{n}"), "epoch": 0, "n": n});
            let extra = extra.as_object().unwrap().clone();
            frame.as_object_mut().unwrap().extend(extra);
            f.reader.handle(signed(frame));
            let ack = acks(&f).pop().unwrap();
            assert_eq!(ack.2, Some(RejectReason::Malformed), "{n}");
        }
        assert_eq!(inbox.close().len(), 0);
        assert!(f.demux.close_and_drain().is_empty());
    }

    #[test]
    fn waiting_includes_a_popped_prompt_until_taken() {
        let mut f = fixture();
        f.reader.context.input_events = true;
        f.reader.handle(work("prompt", "p1", 1));
        assert_eq!(f.demux.pop(true).unwrap().n(), 1);
        f.reader.handle(work("prompt", "p2", 2));
        assert_eq!(
            *f.sink.steers.lock().unwrap(),
            [
                (1, InputDisposition::Queue, 1),
                (2, InputDisposition::Queue, 2)
            ]
        );
        f.demux.with_waiting(|waiting| assert_eq!(waiting, 1));
        assert_eq!(f.demux.pop(true).unwrap().n(), 2);
        f.demux.with_waiting(|waiting| assert_eq!(waiting, 0));
    }

    #[test]
    fn waiting_drops_a_popped_prompt_when_not_delivered() {
        let mut f = fixture();
        f.reader.context.input_events = true;
        f.reader.handle(work("prompt", "p1", 1));
        let dropped = f.demux.pop(true).unwrap();
        f.reader.handle(work("prompt", "p2", 2));
        f.demux
            .with_waiting(|_| not_delivered(&*f.sink, [&dropped]));
        assert_eq!(acks(&f)[2].2, Some(RejectReason::NotDelivered));
        f.reader.handle(work("prompt", "p3", 3));
        assert_eq!(
            *f.sink.steers.lock().unwrap(),
            [
                (1, InputDisposition::Queue, 1),
                (2, InputDisposition::Queue, 2),
                (3, InputDisposition::Queue, 2),
            ]
        );
    }

    #[test]
    fn waiting_counts_popped_merged_steers_as_one_until_taken() {
        let (mut f, _) = steered();
        f.reader.context.input_events = true;
        f.reader.handle(steer("a", 1));
        f.reader.handle(steer("b", 2));
        assert!(f.demux.end_turn(&*f.sink, || false).is_none());
        let merged = f.demux.pop(true).unwrap();
        assert_eq!((merged.kind, merged.n()), (FrameKind::Steer, 1));
        assert_eq!(merged.payload[STEER_IDS], serde_json::json!(["a", "b"]));
        f.reader.handle(work("prompt", "p3", 3));
        assert_eq!(
            *f.sink.steers.lock().unwrap(),
            [
                (1, InputDisposition::Steer, 0),
                (2, InputDisposition::Steer, 0),
                (3, InputDisposition::Queue, 2),
            ]
        );
        f.demux.with_waiting(|waiting| assert_eq!(waiting, 1));
    }

    #[test]
    fn waiting_keeps_queued_work_until_end_rejects_it() {
        struct AtEndAck(Arc<Demux>);
        impl ReaderEventSink for AtEndAck {
            fn input_ack(&self, id: &str, _: AckStatus, _: Option<RejectReason>) {
                if id == "end" {
                    // The supervisor passed its start check before end and can still report a take.
                    self.0.with_waiting(|waiting| assert_eq!(waiting, 1));
                }
            }
            fn attach_changed(&self, _: u64, _: &str) {}
            fn input_received(&self, _: u64, _: InputDisposition, _: usize) {}
            fn bg_answer(&self, _: &str, _: Option<&BgAnswer>) {}
            fn bg_stopped(&self, _: &str, _: &str, _: crate::BgStopOutcome) {}
        }
        let mut f = fixture();
        f.reader.context.input_events = true;
        f.reader.handle(work("prompt", "p1", 1));
        assert_eq!(f.demux.pop(true).unwrap().n(), 1);
        f.reader.handle(work("prompt", "p2", 2));
        f.reader.context.sink = Arc::new(AtEndAck(f.demux.clone()));
        assert!(!f.reader.handle(work("end", "end", 3)));
        assert!(f.demux.lock().is_empty());
    }

    #[test]
    fn queued_work_receipts_follow_ack_under_the_queue_lock() {
        struct AtAck(Arc<Demux>, InputDisposition, AtomicUsize);
        impl ReaderEventSink for AtAck {
            fn input_ack(&self, _: &str, status: AckStatus, reason: Option<RejectReason>) {
                assert_eq!((status, reason), (AckStatus::Accepted, None));
                assert!(self.0.queue.try_lock().is_err());
                assert_eq!(self.2.fetch_add(1, Ordering::SeqCst), 0);
            }
            fn attach_changed(&self, _: u64, _: &str) {}
            fn input_received(&self, n: u64, disposition: InputDisposition, waiting: usize) {
                assert_eq!(n, 1);
                assert_eq!(waiting, usize::from(self.1 != InputDisposition::Steer));
                assert_eq!(disposition, self.1);
                assert!(self.0.queue.try_lock().is_err());
                assert_eq!(self.2.fetch_add(1, Ordering::SeqCst), 1);
            }
            fn bg_answer(&self, _: &str, _: Option<&BgAnswer>) {}
            fn bg_stopped(&self, _: &str, _: &str, _: crate::BgStopOutcome) {}
        }
        use InputDisposition::{Queue, Steer, SteerAsPrompt};
        for (disposition, channel, opt_in, expected) in [
            (Steer, true, true, 2),
            (SteerAsPrompt, true, true, 2),
            (Queue, true, true, 2),
            (Queue, true, false, 1),
            (Queue, false, true, 1),
        ] {
            let running = disposition == Steer;
            let (mut f, _) = steered();
            f.reader.context.human_channel = channel;
            f.reader.context.input_events = opt_in;
            if !running {
                assert!(f.demux.end_turn(&*f.sink, || false).is_none());
            }
            let sink = Arc::new(AtAck(f.demux.clone(), disposition, AtomicUsize::new(0)));
            f.reader.context.sink = sink.clone();
            f.reader.handle(match disposition {
                Queue if channel => command("a", 1, "compact", ""),
                Queue => work("prompt", "a", 1),
                _ => steer("a", 1),
            });
            assert_eq!(sink.2.load(Ordering::SeqCst), expected);
            assert_eq!(f.demux.end_turn(&*f.sink, || true).is_some(), running);
        }
    }

    #[test]
    fn a_full_queue_refuses_set_model_queue_full() {
        let mut f = fixture();
        for n in 1..=WORK_QUEUE_CAPACITY as u64 {
            f.reader.handle(work("prompt", &format!("p{n}"), n));
        }
        let n = WORK_QUEUE_CAPACITY as u64 + 1;
        f.reader.handle(signed(
            serde_json::json!({"type": "set_model", "id": "m1", "epoch": 0, "n": n, "model": "codex/example"}),
        ));
        assert_eq!(
            acks(&f).last().cloned(),
            Some((
                "m1".to_string(),
                AckStatus::Rejected,
                Some(RejectReason::QueueFull)
            ))
        );
    }

    #[test]
    fn no_human_channel_is_the_wire_name() {
        assert_eq!(
            serde_json::to_value(RejectReason::NoHumanChannel).expect("json"),
            "no_human_channel"
        );
    }

    /// chela#651 P1b: with the human channel, an `approval_answer` reaches the pending
    /// request it names and is acked; a mismatched one is acked with its reason.
    #[test]
    fn approval_answers_are_routed_to_the_pending_request() {
        let mut f = fixture();
        let receiver = f.reader.context.approvals.register("req-1", "hash-1", true);
        let answer = |id: &str, n: u64, hash: &str| {
            signed(serde_json::json!({
                "type": "approval_answer", "id": id, "epoch": 0, "n": n,
                "request_id": "req-1", "action_hash": hash, "decision": "allow"
            }))
        };
        f.reader.handle(answer("a1", 1, "wrong"));
        f.reader.handle(answer("a2", 2, "hash-1"));
        f.reader.handle(answer("a3", 3, "hash-1"));
        assert_eq!(
            acks(&f),
            vec![
                (
                    "a1".to_string(),
                    AckStatus::Rejected,
                    Some(RejectReason::ActionMismatch)
                ),
                ("a2".to_string(), AckStatus::Accepted, None),
                (
                    "a3".to_string(),
                    AckStatus::Rejected,
                    Some(RejectReason::UnknownRequest)
                ),
            ]
        );
        assert_eq!(
            receiver.try_recv(),
            Ok(super::super::approvals::Decision::Allow)
        );
    }

    /// chela#726 invariant: the `input_ack` is written before the decision reaches
    /// the gate. A gate thread wakes on delivery and counts the acks it can see
    /// then; the ack must already be there.
    #[test]
    fn an_approval_answer_is_acked_before_its_decision_is_delivered() {
        let mut f = fixture();
        let receiver = f.reader.context.approvals.register("req-1", "hash-1", true);
        let sink = f.sink.clone();
        let gate = std::thread::spawn(move || {
            let decision = receiver.recv().expect("delivered");
            (decision, sink.acks.lock().unwrap().len())
        });
        f.reader.handle(signed(serde_json::json!({
            "type": "approval_answer", "id": "a1", "epoch": 0, "n": 1,
            "request_id": "req-1", "action_hash": "hash-1", "decision": "allow"
        })));
        let (decision, acks_seen) = gate.join().unwrap();
        assert_eq!(decision, super::super::approvals::Decision::Allow);
        assert_eq!(acks_seen, 1, "the ack must precede delivery");
    }
}
