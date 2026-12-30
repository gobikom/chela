//! chela#386: the live, redacted tail of a running `bash` call, for the `tool_progress` event.
//!
//! Invariant: no byte the final redacted `tool_result` output would mask is ever handed to the
//! sink, and enabling progress never changes the child's lifecycle or the final output. The
//! rule that carries it is structural, not a list of shapes: **progress text is read back from
//! the document the final output is made of.** At each drain the worker builds the document a
//! clean exit would produce from both streams so far (`bash::progress_document`: the call's own
//! redaction, the one serialisation, the wire's display redaction), reads the redacted `stdout`
//! and `stderr` strings back out of it, and emits only
//!
//! * complete lines,
//! * behind a hold-back: a cut is used only if appending a worst-case continuation (blank
//!   lines, then a credential-looking value) leaves the redacted text before it unchanged,
//!   and a tail that could still grow into a known value is held,
//! * that are identical in two consecutive snapshots (two with different sequence numbers:
//!   new input arrived between them; a re-run of the same snapshot is never a second look)
//!   and in the full snapshot.
//!
//! Fail closed: if a line already emitted later redacts differently, or the document cannot be
//! read back (a mask ran across a stream boundary), the whole call's progress stops for good;
//! so it does on a line over [`LINE_CAP`], more than [`RAW_CAP`] bytes, or a panic in the tap.
//!
//! Off the capture loop: the loop only appends to a buffer and hands a bounded copy (at most
//! [`RAW_CAP`] bytes) to a worker thread, at most once per [`MIN_INTERVAL`] (the clock advances
//! on every attempt, delivered or dropped). Redaction and the sink run on the worker, which
//! holds no pipe fds. A writer can check the same closed flag under its event lock: the
//! worker's own check is not enough once the tap's drop has waited [`CLOSE_WAIT`].

use chela_context::redactor::{SecretRedactor, PROBE_GAPS, PROBE_LINES, PROBE_VALUES};
use std::cell::RefCell;
use std::collections::HashMap;
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{sync_channel, SyncSender, TrySendError};
use std::sync::{Arc, Mutex, PoisonError, TryLockError};
use std::time::{Duration, Instant};

/// `(call id, redacted chunk, call closed)`. Runs on the tap worker thread. A sink that
/// serializes events can recheck `closed` under its writer lock before publishing.
pub type ProgressSink = Arc<dyn Fn(&str, &str, &AtomicBool) + Send + Sync>;

/// At most one snapshot, so one event, per call in this window.
pub const MIN_INTERVAL: Duration = Duration::from_secs(1);
/// A chunk is at most this long, cut on a char boundary after redaction.
pub const MAX_CHUNK_BYTES: usize = 1024;
const TAIL_LINES: usize = 3;
/// Raw bytes both streams together may feed before progress stops (the final result still
/// arrives). Also the most one snapshot copies.
const RAW_CAP: usize = 256 * 1024;
/// A line longer than this without a newline stops progress.
const LINE_CAP: usize = 64 * 1024;
/// How much of a stream's tail a hold-back probe re-redacts.
const PROBE_WINDOW: usize = 16 * 1024;
/// How long dropping the tap waits for a delivery that is already running.
const CLOSE_WAIT: Duration = Duration::from_millis(250);

/// Which pipe a read came from.
#[derive(Clone, Copy, Debug)]
pub enum Stream {
    Out,
    Err,
}

const HEAD: &str = "{\n  \"stdout\": \"";
const MID: &str = "\",\n  \"stderr\": \"";
const END: &str = "\",\n  \"rawOutputPath\"";

/// `(stdout, stderr)` of a redacted document, as text. `None` when a mask ran across the
/// fields, so the two strings cannot be told apart: nothing from that snapshot is safe.
fn split_document(doc: &str) -> Option<(String, String)> {
    let (out, rest) = doc.strip_prefix(HEAD)?.split_once(MID)?;
    let (err, _) = rest.split_once(END)?;
    Some((unescape(out), unescape(err)))
}

/// A JSON string body back to text. Lenient: a mask can leave a broken escape, which stays as
/// it is (display only, and it was already redacted).
fn unescape(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut chars = text.chars();
    while let Some(c) = chars.next() {
        if c != '\\' {
            out.push(c);
            continue;
        }
        let rest = chars.as_str();
        let (used, ch) = match rest.chars().next() {
            Some('n') => (1, '\n'),
            Some('r') => (1, '\r'),
            Some('t') => (1, '\t'),
            Some('b') => (1, '\u{8}'),
            Some('f') => (1, '\u{c}'),
            Some(q @ ('"' | '\\' | '/')) => (1, q),
            Some('u') => match rest.get(1..5).and_then(|h| u32::from_str_radix(h, 16).ok()) {
                Some(code) => (5, char::from_u32(code).unwrap_or('\u{fffd}')),
                None => (0, '\\'),
            },
            _ => (0, '\\'),
        };
        out.push(ch);
        chars = rest[used..].chars();
    }
    out
}

/// The longest common prefix of `a` and `b`, cut after its last line break.
fn common_lines<'a>(a: &'a str, b: &str) -> &'a str {
    let len = a
        .char_indices()
        .zip(b.chars())
        .find(|((_, x), y)| x != y)
        .map_or_else(|| a.len().min(b.len()), |((i, _), _)| i);
    let len = len.min(a.len());
    &a[..a[..len].rfind('\n').map_or(0, |at| at + 1)]
}

/// `text` up to its last line break.
fn complete_lines(bytes: &[u8]) -> &[u8] {
    &bytes[..bytes
        .iter()
        .rposition(|b| *b == b'\n')
        .map_or(0, |at| at + 1)]
}

/// The line-start index at or before `at`.
fn line_start(text: &str, at: usize) -> usize {
    text[..at].rfind('\n').map_or(0, |i| i + 1)
}

/// `(sequence number, stdout, stderr)`: the complete lines of each stream so far.
type Snapshot = (u64, Vec<u8>, Vec<u8>);

/// The worker's state: what each stream has shown, and whether progress has stopped.
struct Progress {
    redactor: Option<SecretRedactor>,
    wire: SecretRedactor,
    prev: [String; 2],
    emitted: [String; 2],
    /// The sequence number of the last snapshot run. A line is stable only across snapshots
    /// with different numbers, that is, when new input arrived between them.
    seq: u64,
    dead: bool,
}

impl Progress {
    fn new(redactor: Option<SecretRedactor>, wire: SecretRedactor) -> Self {
        Self {
            redactor,
            wire,
            prev: Default::default(),
            emitted: Default::default(),
            seq: 0,
            dead: false,
        }
    }

    /// The redacted `(stdout, stderr)` of the document the final output would be.
    fn view(&self, out: &str, err: &str) -> Option<(String, String)> {
        let doc = crate::bash::progress_document(&self.redactor, &self.wire, out, err)?;
        split_document(&doc)
    }

    fn region(&self, lane: usize, text: &str) -> Option<String> {
        let (out, err) = match lane {
            0 => self.view(text, "")?,
            _ => self.view("", text)?,
        };
        Some(if lane == 0 { out } else { err })
    }

    /// Whether appending any worst-case continuation to `text[..cut]` leaves what is shown for
    /// it unchanged.
    fn stable(&self, lane: usize, text: &str, cut: usize) -> bool {
        let mut from = cut.saturating_sub(PROBE_WINDOW);
        while !text.is_char_boundary(from) {
            from += 1;
        }
        if from > 0 {
            from = text[from..cut].find('\n').map_or(from, |at| from + at + 1);
        }
        let context = &text[from..cut];
        let Some(base) = self.region(lane, context) else {
            return false;
        };
        PROBE_GAPS.iter().all(|gap| {
            PROBE_VALUES.iter().all(|value| {
                self.region(lane, &format!("{context}{gap}{value}\n"))
                    .is_some_and(|shown| shown.starts_with(&base))
            })
        })
    }

    /// The last line start of `text` (complete lines only) that is behind the hold-back: no
    /// tail of it can still grow into a known value, and a continuation cannot change it.
    fn hold(&self, lane: usize, text: &str) -> usize {
        let mut cut = text.len();
        for _ in 0..(3 * PROBE_LINES) {
            if cut == 0 {
                return 0;
            }
            if let Some(held) = self.wire.folded_overlap_start(&text[..cut]) {
                let next = line_start(text, held.min(cut));
                if next < cut {
                    cut = next;
                    continue;
                }
            }
            if !self.grows_in_json(&text[..cut]) && self.stable(lane, text, cut) {
                return cut;
            }
            cut = line_start(text, cut - 1);
        }
        0
    }

    /// Whether the tail of `text`, as the document spells it, can still grow into a known value.
    /// A key kept with a literal `\n` for each line break matches only in that spelling.
    fn grows_in_json(&self, text: &str) -> bool {
        serde_json::to_string(text).map_or(true, |json| {
            let body = &json[1..json.len() - 1];
            self.wire.folded_overlap_start(body).is_some()
        })
    }

    fn stop(&mut self) -> Option<String> {
        self.dead = true;
        None
    }

    /// The snapshot cannot be read back. Nothing is sent from it; if something was sent
    /// before, what it showed can no longer be checked, so progress stops for good.
    fn lose(&mut self) -> Option<String> {
        self.prev = Default::default();
        if self.emitted.iter().any(|e| !e.is_empty()) {
            return self.stop();
        }
        None
    }

    /// One snapshot (the complete lines of each stream so far): the chunk now safe to send.
    /// A snapshot with the number of the last one adds no input, so it is never a second look.
    fn run(&mut self, seq: u64, out: &str, err: &str) -> Option<String> {
        if self.dead || seq == self.seq {
            return None;
        }
        self.seq = seq;
        let Some(full) = self.view(out, err) else {
            return self.lose();
        };
        let cuts = [self.hold(0, out), self.hold(1, err)];
        let Some(cut) = self.view(&out[..cuts[0]], &err[..cuts[1]]) else {
            return self.lose();
        };
        let (full, cut) = ([full.0, full.1], [cut.0, cut.1]);
        let mut fresh = [String::new(), String::new()];
        for lane in 0..2 {
            let shown = common_lines(&cut[lane], &full[lane]).to_string();
            if !shown.starts_with(&self.emitted[lane]) {
                // A line already sent now redacts differently (or is held): never patch it.
                return self.stop();
            }
            let stable = common_lines(&shown, &self.prev[lane]).to_string();
            if stable.len() > self.emitted[lane].len() {
                fresh[lane] = stable[self.emitted[lane].len()..].to_string();
                self.emitted[lane] = stable;
            }
            self.prev[lane] = shown;
        }
        let mut text = std::mem::take(&mut fresh[0]);
        text.push_str(&fresh[1]);
        tail(&text)
    }
}

/// The per-call state the capture loop feeds.
pub struct ProgressTap {
    id: String,
    sink: ProgressSink,
    redactor: Option<SecretRedactor>,
    wire: SecretRedactor,
    out: Vec<u8>,
    err: Vec<u8>,
    line: [usize; 2],
    /// A line break arrived since the last attempt.
    fresh: bool,
    dead: bool,
    last: Option<Instant>,
    tx: Option<SyncSender<Snapshot>>,
    /// Numbers the snapshots: each one holds input the one before did not.
    seq: u64,
    closed: Arc<AtomicBool>,
    gate: Arc<Mutex<()>>,
    #[cfg(test)]
    boom: bool,
}

impl ProgressTap {
    fn new(sink: ProgressSink, id: &str, redactor: Option<&SecretRedactor>) -> Self {
        Self {
            id: id.to_string(),
            sink,
            redactor: redactor.cloned(),
            wire: redactor
                .cloned()
                .unwrap_or_else(|| SecretRedactor::new(&HashMap::new())),
            out: Vec::new(),
            err: Vec::new(),
            line: [0; 2],
            fresh: false,
            dead: false,
            last: None,
            tx: None,
            seq: 0,
            closed: Arc::new(AtomicBool::new(false)),
            gate: Arc::new(Mutex::new(())),
            #[cfg(test)]
            boom: false,
        }
    }

    /// One read from the child. Cheap: appends, and every [`MIN_INTERVAL`] hands a copy to the
    /// worker. A panic here stops progress; it never reaches the capture loop.
    pub fn feed(&mut self, stream: Stream, bytes: &[u8], now: Instant) {
        let fed = catch_unwind(AssertUnwindSafe(|| {
            self.append(stream, bytes);
            self.snapshot(now)
        }));
        match fed {
            Ok(Some(snapshot)) => self.queue(snapshot),
            Ok(None) => {}
            Err(_) => self.stop(),
        }
    }

    fn append(&mut self, stream: Stream, bytes: &[u8]) {
        #[cfg(test)]
        assert!(!self.boom, "tap panic under test");
        if self.dead {
            return;
        }
        let lane = usize::from(matches!(stream, Stream::Err));
        for (i, part) in bytes.split(|b| *b == b'\n').enumerate() {
            if i > 0 {
                self.line[lane] = 0;
                self.fresh = true;
            }
            self.line[lane] += part.len();
            if self.line[lane] > LINE_CAP {
                return self.stop();
            }
        }
        if self.out.len() + self.err.len() + bytes.len() > RAW_CAP {
            return self.stop();
        }
        match stream {
            Stream::Out => self.out.extend_from_slice(bytes),
            Stream::Err => self.err.extend_from_slice(bytes),
        }
    }

    fn stop(&mut self) {
        self.dead = true;
        self.out = Vec::new();
        self.err = Vec::new();
    }

    /// A copy of the complete lines of both streams, when one is due.
    fn snapshot(&mut self, now: Instant) -> Option<Snapshot> {
        if self.dead || !self.fresh {
            return None;
        }
        if self
            .last
            .is_some_and(|at| now.saturating_duration_since(at) < MIN_INTERVAL)
        {
            return None;
        }
        // Delivered or dropped, this was an attempt.
        self.last = Some(now);
        self.fresh = false;
        self.seq += 1;
        Some((
            self.seq,
            complete_lines(&self.out).to_vec(),
            complete_lines(&self.err).to_vec(),
        ))
    }

    fn queue(&mut self, snapshot: Snapshot) {
        if self.tx.is_none() {
            let (tx, rx) = sync_channel::<Snapshot>(1);
            let mut work = Progress::new(self.redactor.clone(), self.wire.clone());
            let (sink, id) = (self.sink.clone(), self.id.clone());
            let (closed, gate) = (self.closed.clone(), self.gate.clone());
            let spawned = std::thread::Builder::new()
                .name("chela-tool-progress".into())
                .spawn(move || {
                    while !closed.load(Ordering::Acquire) {
                        let Ok((seq, out, err)) = rx.recv() else {
                            break;
                        };
                        let (out, err) = (
                            String::from_utf8_lossy(&out).into_owned(),
                            String::from_utf8_lossy(&err).into_owned(),
                        );
                        let step = catch_unwind(AssertUnwindSafe(|| work.run(seq, &out, &err)));
                        let Ok(chunk) = step else {
                            work.stop();
                            break;
                        };
                        if let Some(chunk) = chunk {
                            let _gate = gate.lock().unwrap_or_else(PoisonError::into_inner);
                            if closed.load(Ordering::Acquire) {
                                break;
                            }
                            let _ = catch_unwind(AssertUnwindSafe(|| sink(&id, &chunk, &closed)));
                        }
                    }
                });
            if spawned.is_err() {
                return self.stop();
            }
            self.tx = Some(tx);
        }
        if let Some(tx) = &self.tx {
            if let Err(TrySendError::Disconnected(_)) = tx.try_send(snapshot) {
                self.stop();
            }
        }
    }
}

impl Drop for ProgressTap {
    /// The call is over: no new delivery starts, and a delivery already running is waited
    /// for at most [`CLOSE_WAIT`].
    fn drop(&mut self) {
        self.closed.store(true, Ordering::Release);
        let until = Instant::now() + CLOSE_WAIT;
        loop {
            match self.gate.try_lock() {
                Ok(_) | Err(TryLockError::Poisoned(_)) => break,
                Err(TryLockError::WouldBlock) if Instant::now() < until => {
                    std::thread::sleep(Duration::from_millis(2));
                }
                Err(TryLockError::WouldBlock) => break,
            }
        }
    }
}

/// The last [`TAIL_LINES`] non-blank lines of `text`, cut to [`MAX_CHUNK_BYTES`].
fn tail(text: &str) -> Option<String> {
    let lines: Vec<&str> = text.lines().filter(|l| !l.trim().is_empty()).collect();
    let from = lines.len().saturating_sub(TAIL_LINES);
    let joined = lines[from..].join("\n");
    (!joined.is_empty()).then(|| truncate_chunk(&joined))
}

/// `text` cut to [`MAX_CHUNK_BYTES`] on a char boundary.
#[must_use]
pub fn truncate_chunk(text: &str) -> String {
    let mut end = text.len().min(MAX_CHUNK_BYTES);
    while !text.is_char_boundary(end) {
        end -= 1;
    }
    text[..end].to_string()
}

thread_local! {
    static SLOT: RefCell<Option<ProgressTap>> = const { RefCell::new(None) };
}

/// Holds the tap for the bash call run on this thread; clears it when the call returns.
pub struct ProgressScope(());

/// Arms progress for the next `bash` capture on this thread. Only that capture takes the tap.
#[must_use]
pub fn install(sink: ProgressSink, id: &str, redactor: Option<&SecretRedactor>) -> ProgressScope {
    let tap = ProgressTap::new(sink, id, redactor);
    SLOT.with(|slot| *slot.borrow_mut() = Some(tap));
    ProgressScope(())
}

impl Drop for ProgressScope {
    fn drop(&mut self) {
        SLOT.with(|slot| slot.borrow_mut().take());
    }
}

pub(crate) fn take() -> Option<ProgressTap> {
    SLOT.with(|slot| slot.borrow_mut().take())
}

#[cfg(test)]
mod tests;
