//! chela#836: the plain `--interactive` stdin reader thread. It owns fd 0
//! (single-reader invariant, AC-8): lines arrive on an mpsc channel in input
//! order, and an exact trimmed `STOP`/`/stop` acts like a first Ctrl-C at
//! read time — cancelling the running turn or hinting when idle — without
//! reaching the model or counting toward the 2-SIGINT window.
//! chela#839: an exact `/steer <text>` line goes into the turn's
//! [`SteeringInbox`] instead; while idle it is sent on the channel as an
//! ordinary prompt. The stderr acks are tty-only, so a FIFO session is silent.
//! chela#876 PR-A: one bracketed paste (terminal mode 2004) is ONE prompt
//! with its newlines kept, and while a turn runs the kernel's ECHO is off so
//! pasted bytes never interleave with turn output — chela's own
//! `chela: queued (N)` stderr ack is the only visible confirmation. Invariant:
//! every byte of input that reaches a tty session during a busy turn is
//! delivered exactly once, in arrival order, as the next turn(s); a
//! non-tty session behaves exactly as before.

use std::collections::VecDeque;
use std::io::{BufRead as _, Write};
use std::sync::atomic::{AtomicBool, AtomicU8, AtomicUsize, Ordering};
use std::sync::mpsc::{self, Receiver, Sender};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

use chela_kernel::interrupt::CancellationToken;
use chela_kernel::steering::SteeringInbox;
use chela_transport::{Event, InputDisposition, InputKind, InputSource, StreamEmitter};

use crate::interactive_signals::cancel_running_turn_or_hint;

/// chela#1013: where the line the REPL just took came from.
#[derive(Clone, Copy)]
pub(crate) enum Taken {
    /// The next line on the channel.
    Line,
    /// The steers left over from a turn, run as the next prompt; the seq of
    /// the first of them.
    Steer(u64),
}

pub(crate) use crate::proactive::PlainInput;

/// chela#999 PR-1: the wake thread holds a second sender, so a reader that
/// dies by panic no longer closes the channel; send `Eof` on unwind instead.
struct EofOnPanic(Sender<PlainInput>);

impl Drop for EofOnPanic {
    fn drop(&mut self) {
        if std::thread::panicking() {
            let _ = self.0.send(PlainInput::Eof);
        }
    }
}

/// chela#1013: the opt-in `input_received` / `input_taken` stream-json events.
/// One lock covers the seq counter, the queue of enqueued seqs, the seqs of
/// accepted steers and every emit. An enqueue (push, send, emit) and a steer
/// (offer, record, emit) each run under one hold, and so does the REPL's inbox
/// close: `waiting` is the queue length, the leftover steers are exactly the
/// newest recorded seqs, and a line's `input_taken` is never written before its
/// `input_received`. Events wait for [`InputEvents::start`] (called right after
/// `process_start`), as the reader starts first. Invariant: one
/// `input_received` per routed line (none when the REPL is gone), at most one
/// `input_taken` per line; `input_seq` 0 means no known seq (not expected).
pub(crate) struct InputEvents {
    emitter: StreamEmitter,
    state: Mutex<EventState>,
}

#[derive(Default)]
struct EventState {
    /// `process_start` is out; until then events are held in `held`.
    started: bool,
    held: Vec<Event>,
    last_seq: u64,
    /// Seqs sent on the channel and not yet taken by the REPL.
    queued: VecDeque<u64>,
    /// Seqs of the `/steer` lines accepted into the running turn's inbox.
    steers: Vec<u64>,
}

impl InputEvents {
    pub(crate) fn new(emitter: StreamEmitter) -> Self {
        Self {
            emitter,
            state: Mutex::new(EventState::default()),
        }
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, EventState> {
        self.state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// `process_start` was emitted: writes the held events, in order.
    pub(crate) fn start(&self) {
        let mut state = self.lock();
        state.started = true;
        for event in std::mem::take(&mut state.held) {
            self.emitter.emit_lossy(&event);
        }
    }

    fn emit(&self, state: &mut EventState, event: Event) {
        if state.started {
            self.emitter.emit_lossy(&event);
        } else {
            state.held.push(event);
        }
    }

    fn next_seq(&self) -> u64 {
        let mut state = self.lock();
        state.last_seq += 1;
        state.last_seq
    }

    fn emit_received(&self, state: &mut EventState, seq: u64, disposition: InputDisposition) {
        let waiting = state.queued.len();
        let event = Event::InputReceived {
            input_seq: seq,
            disposition,
            waiting,
        };
        self.emit(state, event);
    }

    /// A line routed without reaching the channel (stop, steer, refused steer).
    fn received(&self, seq: u64, disposition: InputDisposition) {
        let mut state = self.lock();
        self.emit_received(&mut state, seq, disposition);
    }

    /// Sends line `seq` to the REPL and reports it; nothing is reported when
    /// the send fails (the REPL is gone).
    fn send(
        &self,
        sender: &mpsc::Sender<PlainInput>,
        seq: u64,
        text: String,
        disposition: InputDisposition,
    ) -> bool {
        let mut state = self.lock();
        state.queued.push_back(seq);
        if sender.send(PlainInput::Line(text)).is_err() {
            state.queued.pop_back();
            return false;
        }
        self.emit_received(&mut state, seq, disposition);
        true
    }

    /// Offers steer `seq` to the inbox; when accepted, records its seq and
    /// reports it in the same hold, so the REPL's [`Self::close_inbox`] sees
    /// either both or neither.
    fn offer_steer(&self, seq: u64, offer: impl FnOnce() -> bool) -> bool {
        let mut state = self.lock();
        let accepted = offer();
        if accepted {
            state.steers.push(seq);
            self.emit_received(&mut state, seq, InputDisposition::Steer);
        }
        accepted
    }

    /// The REPL ends a turn: closes `inbox` under the events lock and returns
    /// its leftover steers with the seq of the first of them (0 when none).
    /// The inbox drains in order, so the leftovers are the newest records.
    pub(crate) fn close_inbox(&self, inbox: &SteeringInbox) -> (Vec<String>, u64) {
        let mut state = self.lock();
        let leftover = inbox.close();
        let steers = std::mem::take(&mut state.steers);
        // chela#1058 M1: unreachable: every accepted steer is recorded in `steers` under
        // this lock (`offer_steer`) and the inbox only drains, so the leftovers are the
        // newest records. The `checked_sub` below stays as the release-build fallback.
        debug_assert!(
            steers.len() >= leftover.len(),
            "leftover steers {} > recorded {}",
            leftover.len(),
            steers.len()
        );
        let first = steers
            .len()
            .checked_sub(leftover.len())
            .filter(|_| !leftover.is_empty())
            .map_or(0, |at| steers[at]);
        (leftover, first)
    }

    /// The REPL took a line, before running anything it causes.
    pub(crate) fn taken(&self, from: Taken, kind: InputKind) {
        let mut state = self.lock();
        let (seq, source) = match from {
            Taken::Steer(seq) => (seq, InputSource::Steer),
            Taken::Line => {
                // chela#1058 M2: 0 = no known seq; unreachable on the REPL path because
                // every `Line` taken was sent through `InputEvents::send` (a wake turn's
                // line never reaches `taken`, see `note_take` in main.rs).
                debug_assert!(
                    !state.queued.is_empty(),
                    "input_taken for a line never sent"
                );
                (state.queued.pop_front().unwrap_or(0), InputSource::User)
            }
        };
        let waiting = state.queued.len();
        let event = Event::InputTaken {
            input_seq: seq,
            source,
            kind,
            waiting,
        };
        self.emit(&mut state, event);
    }
}

/// Only an exact trimmed `STOP` or `/stop` counts (AC-6); case-insensitive
/// matching needs PSak's OK first (plan).
pub(crate) fn is_stop_word(trimmed: &str) -> bool {
    trimmed == "STOP" || trimmed == "/stop"
}

/// chela#839 (B11): only an exact trimmed `/steer` (empty text) or a
/// `/steer` followed by whitespace counts — `/steering` and `/steerx` are ordinary
/// lines. chela#876 review R2: a multi-line input is a paste, never a steer — a
/// pasted doc starting with `/steer ` must reach the model as the prompt it is,
/// not be consumed as steering instructions.
fn steer_text(trimmed: &str) -> Option<String> {
    if trimmed.contains('\n') {
        return None;
    }
    if trimmed == "/steer" {
        return Some(String::new());
    }
    let rest = trimmed.strip_prefix("/steer")?;
    rest.starts_with(char::is_whitespace)
        .then(|| rest.trim().to_string())
}

/// chela#876 PR-A: the queued-line ack preview — the first 80 chars of the
/// queued input, newlines and tabs flattened so the stderr ack stays ONE
/// line, other control bytes (ESC included — a pasted payload must not be
/// able to drive the terminal through chela's own ack line) dropped, `…`
/// only when the text was actually cut.
fn ack_preview(text: &str) -> String {
    const PREVIEW_CHARS: usize = 80;
    let trimmed = text.trim();
    let mut flat = String::with_capacity(trimmed.len());
    let mut cut = false;
    for ch in trimmed.chars() {
        if flat.chars().count() >= PREVIEW_CHARS {
            cut = true;
            break;
        }
        match ch {
            '\n' | '\r' | '\t' => flat.push(' '),
            c if c.is_control() => {}
            c => flat.push(c),
        }
    }
    if cut {
        flat.push('…');
    }
    flat
}

/// chela#1345: prints a note above the pinned block (`None`: a line was typed at the
/// idle prompt, so the block is pinned anew below it); `false` = not done.
pub(crate) type NoteHook = Box<dyn Fn(Option<&str>) -> bool + Send + Sync>;

/// chela#1011 UX6: lines sent on the input channel and not yet taken by the REPL.
/// Invariant: `depth` is that count, moved only under the previews lock.
#[derive(Default)]
pub(crate) struct InputQueue {
    depth: AtomicUsize,
    previews: Mutex<VecDeque<String>>,
    /// Whether `/queue` is available (stdin and stderr are both terminals).
    keep_previews: bool,
    /// The session redactor also enables exit previews when input or output is piped.
    redactor: Option<chela_context::redactor::SecretRedactor>,
    /// chela#1078 M2: called after every depth change, outside the previews lock (the
    /// REPL installs a non-blocking status-block refresh).
    on_change: std::sync::OnceLock<Box<dyn Fn() + Send + Sync>>,
    /// chela#1345: prints a stdin-thread note above the pinned block; `false` = not
    /// printed (the renderer was busy), so `note` writes it to stderr itself.
    on_note: std::sync::OnceLock<NoteHook>,
    /// chela#1349: an `/exit` or `/quit` typed while a turn ran — the REPL stops
    /// dispatching queued lines when the turn ends and reports each as not run.
    exit_requested: AtomicBool,
    stdin_closed: AtomicBool,
    /// The draft that the last terminal Ctrl-C cleared, until a line is entered.
    cleared_draft: Mutex<Option<(Instant, String)>>,
}

impl InputQueue {
    pub(crate) fn new(
        keep_previews: bool,
        redactor: Option<chela_context::redactor::SecretRedactor>,
    ) -> Self {
        Self {
            keep_previews,
            redactor,
            ..Self::default()
        }
    }

    pub(crate) fn keep_cleared_draft(&self, draft: Option<&str>) {
        *(self.cleared_draft.lock()).unwrap_or_else(PoisonError::into_inner) =
            draft.map(|draft| (Instant::now(), draft.to_string()));
    }

    /// Snapshot only already-masked, bounded previews; never wait on the reader.
    /// A cleared draft is told only inside the window of the Ctrl-C that cleared it.
    pub(crate) fn forced_exit_report(&self, draft: &str) -> String {
        let mut rows = Vec::new();
        let cleared = self.cleared_draft.try_lock().ok();
        let cleared = (cleared.iter().filter_map(|kept| kept.as_ref()))
            .filter(|(at, _)| at.elapsed() < crate::interactive_signals::DOUBLE_SIGNAL_WINDOW)
            .map(|(_, draft)| draft.as_str());
        for draft in cleared.chain([draft]) {
            // Whitespace, control characters and paste framing alone are not a draft.
            let body = draft
                .trim_start()
                .trim_start_matches(PASTE_START)
                .trim_end_matches(PASTE_END);
            if !body.chars().all(|c| c.is_whitespace() || c.is_control()) {
                rows.push(format!("not sent: {}", self.preview(draft)));
            }
        }
        if let Ok(previews) = self.previews.try_lock() {
            rows.extend(previews.iter().take(10).map(|text| {
                let text = if text.is_empty() { "(blank)" } else { text };
                format!("not run (quit): {text}")
            }));
            if previews.len() > 10 {
                rows.push(format!("not run (quit): +{} more", previews.len() - 10));
            }
        } else if let depth @ 1.. = self.depth() {
            rows.push(format!(
                "not run (quit): {depth} queued (previews unavailable)"
            ));
        }
        rows.join("\n")
    }

    pub(crate) fn preview(&self, text: &str) -> String {
        // Keep leading space when it could be part of a registered value.
        let head = if self.redactor.as_ref().is_some_and(|r| !r.is_empty()) {
            text
        } else {
            text.trim_start()
        };
        // Even the first 80 chars can contain URL user info whose `@` falls past
        // 4 KiB, or the start of a cut registered value. Hide the whole row.
        if head.len() > 4096 {
            return format!("(input too long to preview: {} bytes)…", text.len());
        }
        self.redactor.as_ref().map_or_else(
            || ack_preview(head),
            |redactor| {
                let masked = redactor.one_line_safe(head);
                ack_preview(&chela_transport::scrub::final_mask(&masked))
            },
        )
    }

    /// Lines waiting; an atomic load, cheap enough for the render path.
    pub(crate) fn depth(&self) -> usize {
        self.depth.load(Ordering::SeqCst)
    }

    /// chela#1078 M2: install the change hook (once; a second call is ignored).
    pub(crate) fn set_on_change(&self, hook: Box<dyn Fn() + Send + Sync>) {
        let _ = self.on_change.set(hook);
    }

    /// chela#1345: install the note hook (once; a second call is ignored).
    pub(crate) fn set_on_note(&self, hook: NoteHook) {
        let _ = self.on_note.set(hook);
    }

    /// chela#1345: a stdin-thread note (queued, STOP, paste warning) through the renderer's
    /// note path. `false` = the hook refused (renderer busy), so the caller writes it itself.
    /// A stdin-thread note: through the renderer when the hook is set, else stderr.
    pub(crate) fn note(&self, line: &str) {
        self.note_or(line, &|line| elog!("{line}"));
    }

    /// [`note`](Self::note) with the caller's fallback for a refused or missing hook: the
    /// signal thread's hint uses the bounded writer (chela#60 item 3).
    pub(crate) fn note_or(&self, line: &str, fallback: &dyn Fn(&str)) {
        if !self.on_note.get().is_some_and(|hook| hook(Some(line))) {
            fallback(line);
        }
    }

    /// chela#1349: record an `/exit` typed while a turn ran (never enqueued).
    pub(crate) fn request_exit(&self) {
        self.exit_requested.store(true, Ordering::SeqCst);
    }

    /// chela#1349: whether the reader saw `/exit` during the turn.
    pub(crate) fn exit_requested(&self) -> bool {
        self.exit_requested.load(Ordering::SeqCst)
    }

    pub(crate) fn input_ending(&self) -> bool {
        self.exit_requested() || self.stdin_closed.load(Ordering::SeqCst)
    }

    /// A newline was echoed at the idle prompt, so the cursor left the prompt row
    /// (the hook only marks it, lock-free; the renderer re-pins at its next write).
    fn left_prompt(&self) {
        if let Some(hook) = self.on_note.get() {
            hook(None);
        }
    }

    /// `edit` the previews and move the depth one step, under one lock; the change
    /// hook runs after the lock is released.
    fn step(&self, up: bool, edit: impl FnOnce(&mut VecDeque<String>)) -> usize {
        let depth = {
            let mut previews = self.previews.lock().unwrap_or_else(PoisonError::into_inner);
            edit(&mut previews);
            let depth = (self.depth() + usize::from(up)).saturating_sub(usize::from(!up));
            self.depth.store(depth, Ordering::SeqCst);
            depth
        };
        if let Some(hook) = self.on_change.get() {
            hook();
        }
        depth
    }

    /// A line is about to be sent: returns the new depth.
    fn push(&self, text: &str) -> usize {
        let preview = (self.keep_previews || self.redactor.is_some()).then(|| self.preview(text));
        self.step(true, |previews| previews.extend(preview))
    }

    pub(crate) fn pop_front(&self) {
        self.step(false, |previews| drop(previews.pop_front()));
    }

    /// The first `max` previews in arrival order, and the depth, under one lock.
    fn previews(&self, max: usize) -> (Vec<String>, usize) {
        let previews = self.previews.lock().unwrap_or_else(PoisonError::into_inner);
        (previews.iter().take(max).cloned().collect(), self.depth())
    }
}

/// chela#1011 UX6: `/queue` — `queue empty`, or up to 10 previews and `+K more`.
fn queue_list_lines(queue: &InputQueue) -> Vec<String> {
    let (shown, depth) = queue.previews(10);
    if depth == 0 {
        return vec!["chela: queue empty".to_string()];
    }
    let rows = shown
        .iter()
        .enumerate()
        .map(|(at, preview)| match preview.as_str() {
            "" => format!("  {}. (blank)", at + 1),
            preview => format!("  {}. {preview}", at + 1),
        });
    let more = depth.saturating_sub(shown.len());
    let more = (more > 0).then(|| format!("  +{more} more"));
    let head = format!("chela: queued ({depth}):");
    std::iter::once(head).chain(rows).chain(more).collect()
}

// --- Bracketed-paste assembly (chela#876 PR-A) -------------------------------

const PASTE_START: &str = "\x1b[200~";
const PASTE_END: &str = "\x1b[201~";
/// Case 7 of the plan: a paste that grows past this cap is discarded whole,
/// through its end marker, with a stderr warning (chela#965): nothing of it
/// is sent, and none of its remaining lines is dispatched without Enter.
const MAX_PASTE_BYTES: usize = 1024 * 1024;
/// The one warning a paste over [`MAX_PASTE_BYTES`] gets (chela#965).
const CAP_WARNING: &str =
    "chela: paste exceeded 1 MiB — discarded through its end; nothing of it was sent";

/// What one raw kernel line turns into under [`PasteAssembler::feed`].
#[derive(Debug)]
struct Fed {
    /// Effective input lines, in arrival order (empty while inside an
    /// unterminated paste; one per ordinary line; several when typed text
    /// precedes a paste or a tail follows its end marker on one kernel line).
    lines: Vec<String>,
    /// stderr warnings the reader prints (case 7: capped or EOF'd paste).
    warnings: Vec<&'static str>,
    /// chela#965: the paste crossed the cap and is being discarded; the tty
    /// reader drops the rest of it through its end marker.
    discard_rest: bool,
}

/// chela#876 PR-A: turns raw kernel lines into effective input lines so one
/// bracketed paste arrives as ONE prompt. Pure and tty-free, so the plan's
/// boundary table (cases 1-4, 7, 8) is unit-tested without a terminal. With
/// `enabled == false` every byte passes through unchanged — a non-tty
/// session (FIFO/pipe) must not change, plan case 8. Invariant: `lines`
/// non-empty exactly while inside a paste. A start marker is recognised
/// anywhere in a kernel line (typed text can precede a paste), and the tail
/// after an end marker is re-scanned, so back-to-back pastes on one kernel
/// line stay clean prompts (review R1).
struct PasteAssembler {
    enabled: bool,
    /// Accumulated paste body lines; non-empty exactly while inside a paste.
    lines: Vec<String>,
    bytes: usize,
    /// chela#965: dropping a capped paste's lines up to its end marker.
    discarding: bool,
}

impl PasteAssembler {
    fn new(enabled: bool) -> Self {
        Self {
            enabled,
            lines: Vec::new(),
            bytes: 0,
            discarding: false,
        }
    }

    /// Outside a paste: scan for a start marker anywhere in the line. Text
    /// before it is its own effective line; the tail after an end marker is
    /// re-scanned (it may hold another paste). A marker-free line is an
    /// ordinary line (blank included — the REPL skips those). A start marker
    /// inside a paste body is body text: the kernel never nests pastes.
    fn scan_outside(&mut self, raw: &str, fed: &mut Fed) {
        let mut rest = raw;
        loop {
            match rest.find(PASTE_START) {
                None => {
                    fed.lines.push(rest.to_string());
                    return;
                }
                Some(idx) => {
                    let before = &rest[..idx];
                    if !before.is_empty() {
                        fed.lines.push(before.to_string());
                    }
                    let body = &rest[idx + PASTE_START.len()..];
                    match body.split_once(PASTE_END) {
                        Some((text, after)) => {
                            // chela#965 R1: every arm checks the total.
                            if text.len() > MAX_PASTE_BYTES {
                                fed.warnings.push(CAP_WARNING);
                            } else {
                                fed.lines.push(text.to_string());
                            }
                            rest = after;
                            if rest.is_empty() {
                                return;
                            }
                        }
                        None if body.len() + 1 > MAX_PASTE_BYTES => {
                            self.discard(fed);
                            return;
                        }
                        None => {
                            self.lines.push(body.to_string());
                            self.bytes = body.len() + 1;
                            return;
                        }
                    }
                }
            }
        }
    }

    fn feed(&mut self, raw: &str) -> Fed {
        let mut fed = Fed {
            lines: Vec::new(),
            warnings: Vec::new(),
            discard_rest: false,
        };
        if !self.enabled {
            fed.lines.push(raw.to_string());
            return fed;
        }
        if self.discarding {
            // chela#965: a capped paste is dropped through its end marker;
            // only the tail after the marker is input again.
            if let Some(idx) = raw.find(PASTE_END) {
                self.discarding = false;
                let after = &raw[idx + PASTE_END.len()..];
                if !after.is_empty() {
                    self.scan_outside(after, &mut fed);
                }
            }
            return fed;
        }
        if self.lines.is_empty() {
            self.scan_outside(raw, &mut fed);
            return fed;
        }
        // Inside a paste: accumulate until the end marker shows up.
        match raw.find(PASTE_END) {
            Some(idx) => {
                let after = raw[idx + PASTE_END.len()..].to_string();
                // chela#965 R1: the closing segment can carry the total past
                // the cap too; then nothing of the paste is sent. The end
                // marker is here, so there is no rest to drop.
                if self.bytes + idx > MAX_PASTE_BYTES {
                    fed.warnings.push(CAP_WARNING);
                } else {
                    self.lines.push(raw[..idx].to_string());
                    fed.lines.push(self.lines.join("\n"));
                }
                self.lines.clear();
                self.bytes = 0;
                if !after.is_empty() {
                    // Re-scan the tail: it may hold typed text or another
                    // paste start (review R1). It can reopen a paste on
                    // `self`, which then holds again until its own end.
                    self.scan_outside(&after, &mut fed);
                }
                fed
            }
            None => {
                self.bytes += raw.len() + 1;
                self.lines.push(raw.to_string());
                if self.bytes > MAX_PASTE_BYTES {
                    self.discard(&mut fed);
                }
                fed
            }
        }
    }

    /// Case 7, cap arm (chela#965): the whole paste is discarded through its
    /// end marker, with one warning. Flushing a part and passing the rest
    /// through would dispatch every remaining pasted line as a prompt without
    /// Enter; a truncated prompt is not what was pasted either. Never buffered
    /// without bound, never dropped silently.
    fn discard(&mut self, fed: &mut Fed) {
        fed.warnings.push(CAP_WARNING);
        fed.discard_rest = true;
        self.lines.clear();
        self.bytes = 0;
        self.discarding = true;
    }

    /// End of the input stream: flush an unterminated paste (case 7, EOF
    /// arm). `None` when there is nothing held.
    /// Drop an unfinished paste (Ctrl-C): nothing of it is delivered.
    fn reset(&mut self) {
        self.lines.clear();
        self.bytes = 0;
        self.discarding = false;
    }

    fn flush(&mut self) -> Option<Fed> {
        if self.lines.is_empty() {
            return None;
        }
        let mut fed = Fed {
            lines: Vec::new(),
            warnings: Vec::new(),
            discard_rest: false,
        };
        fed.warnings
            .push("chela: input stream ended mid-paste — flushed what arrived");
        fed.lines.push(self.lines.join("\n"));
        self.lines.clear();
        self.bytes = 0;
        Some(fed)
    }
}

// --- tty control (chela#876 PR-A) --------------------------------------------

static SAVED_TERMIOS: Mutex<Option<libc::termios>> = Mutex::new(None);
/// chela#1444 M4: the tty ownership state. A forced exit that finds a restore already
/// RESTORING must still apply its own idempotent restore, not assume the other finished.
static TTY_STATE: AtomicU8 = AtomicU8::new(TTY_NOT_OWNED);
const TTY_NOT_OWNED: u8 = 0;
const TTY_OWNED: u8 = 1;
const TTY_RESTORING: u8 = 2;
const TTY_RESTORED: u8 = 3;
/// chela#60 item 4: a restore whose apply failed; the next restorer retries it.
const TTY_RESTORE_FAILED: u8 = 4;
/// The saved termios kept after the first restore takes it, for a racing forced exit.
static RESTORE_COPY: Mutex<Option<libc::termios>> = Mutex::new(None);
/// chela#60 item 4: serialises every termios change with the TTY_STATE transition it
/// belongs to. Never held across a stderr write.
static TTY_LOCK: Mutex<()> = Mutex::new(());

fn tty_mode_owned() -> bool {
    TTY_STATE.load(Ordering::SeqCst) == TTY_OWNED
}

/// [`TTY_LOCK`]; a forced exit waits at most ~100 ms for it, then goes on without it.
fn tty_lock(forced: bool) -> Option<std::sync::MutexGuard<'static, ()>> {
    let deadline = Instant::now() + Duration::from_millis(100);
    loop {
        match TTY_LOCK.try_lock() {
            Ok(guard) => return Some(guard),
            Err(std::sync::TryLockError::Poisoned(p)) => return Some(p.into_inner()),
            Err(_) if !forced => return Some(TTY_LOCK.lock().unwrap_or_else(|p| p.into_inner())),
            Err(_) if Instant::now() >= deadline => return None,
            Err(_) => std::thread::sleep(Duration::from_millis(5)),
        }
    }
}

/// chela#60 item 4: run a termios change under [`TTY_LOCK`], only while the session owns
/// the tty — never during or after a restore.
fn while_owned<T>(change: impl FnOnce() -> T) -> Option<T> {
    let _tty = tty_lock(false);
    tty_mode_owned().then(change)
}

fn stdin_is_tty() -> bool {
    #[cfg(test)]
    if FAKE_TTY.with(|f| f.get().is_some()) {
        return true;
    }
    // SAFETY: isatty only inspects the fd.
    unsafe { libc::isatty(0) == 1 }
}

/// tcgetattr on fd 0.
fn tty_get(t: &mut libc::termios) -> bool {
    #[cfg(test)]
    if FAKE_TTY.with(|f| f.get().is_some()) {
        return true;
    }
    // SAFETY: termios only; on a non-tty fd 0 it fails with ENOTTY.
    unsafe { libc::tcgetattr(0, t) == 0 }
}

/// tcsetattr(TCSANOW) on fd 0.
fn tty_set(t: &libc::termios) -> bool {
    #[cfg(test)]
    if FAKE_TTY.with(|f| f.get().is_some()) {
        FAKE_TTY.with(|f| f.set(f.get().map(|sets| sets + 1)));
        return true;
    }
    // SAFETY: termios only; changes or restores the flags of the session's own tty.
    unsafe { libc::tcsetattr(0, libc::TCSANOW, t) == 0 }
}

#[cfg(test)]
thread_local! {
    /// Test support: `Some(n)` makes this thread's fd 0 a fake tty whose tcsetattr calls
    /// are counted in `n`.
    static FAKE_TTY: std::cell::Cell<Option<usize>> = const { std::cell::Cell::new(None) };
}

/// The mode-2004 escape sequences, factored out so a unit test can assert the
/// exact bytes without a terminal (plan case 10, writer abstraction).
fn write_enable_sequence(w: &mut impl Write) -> std::io::Result<()> {
    w.write_all(b"\x1b[?2004h")
}

fn write_restore_sequence(w: &mut impl Write) -> std::io::Result<()> {
    w.write_all(b"\x1b[?2004l")
}

/// chela#876 PR-A: enable bracketed paste (mode 2004) for the tty session —
/// the terminal interprets the mode-2004 bytes instead of echoing them. A
/// no-op on a non-tty stdin (plan case 8): FIFO/pipe sessions change nothing.
/// ECHOCTL is NOT touched here (chela#876 review R2, security pass): the
/// caret-notation mitigation stays on while idle and is cleared per turn by
/// [`BusyEcho::begin`], so a paste typed while idle cannot drive the
/// terminal through the kernel's own echo. The saved termios registers here
/// for [`restore_tty_with`] (the drop, best-effort and forced restores).
pub(crate) fn enable_paste_mode() -> Result<(), String> {
    if !stdin_is_tty()
        || SAVED_TERMIOS
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .is_some()
    {
        return Ok(());
    }
    // SAFETY: a zeroed termios is a plain value; tcgetattr fills it.
    let mut t: libc::termios = unsafe { std::mem::zeroed() };
    if !tty_get(&mut t) {
        return Err(format!(
            "tcgetattr failed ({})",
            std::io::Error::last_os_error()
        ));
    }
    if !claim_tty(t, &tty_set) {
        return Err(format!(
            "tcsetattr failed ({})",
            std::io::Error::last_os_error()
        ));
    }
    // chela#876 review R2 (silent-failure pass): a failed enable write means
    // the terminal never enters mode 2004 — every multi-line paste silently
    // degrades to one-prompt-per-line. Surface it; do not fail startup.
    // chela#80 item 5: the write and the report are bounded like the restore's, so a
    // wedged terminal cannot hold startup (the signal thread is already running).
    if !sequence_bounded(
        chela_policy::bounded_stderr::stderr_writer(),
        RESTORE_WRITE_WAIT,
        write_enable_sequence,
        |error| ENABLE_FAILED.replace("{}", &error.to_string()),
    ) {
        chela_policy::bounded_stderr::bounded_stderr_line(
            &ENABLE_FAILED.replace("{}", "the terminal did not take the write in time"),
            RESTORE_WRITE_WAIT,
        );
    }
    Ok(())
}

/// chela#60 item 4: apply the raw mode and publish OWNED with the saved copy in one
/// [`TTY_LOCK`] section, so a restorer sees the untouched terminal or OWNED, never a
/// changed terminal it does not know it owns.
fn claim_tty(saved: libc::termios, apply: &dyn Fn(&libc::termios) -> bool) -> bool {
    let _tty = tty_lock(false);
    let mut t = saved;
    // chela#950: non-canonical with ISIG kept (Ctrl-C unchanged): the
    // kernel holds no partial line, so an Escape can be told from an
    // escape sequence by the bytes already delivered. The reader edits
    // the line and echoes it itself; `saved` restores everything.
    t.c_lflag &= !(libc::ICANON | libc::ECHO);
    t.c_cc[libc::VMIN] = 1;
    t.c_cc[libc::VTIME] = 0;
    // VINTR off (ISIG stays for quit and suspend): Ctrl-C arrives as byte
    // 0x03 in order with the text around it, never out of band.
    t.c_cc[libc::VINTR] = 0;
    if !apply(&t) {
        return false;
    }
    *SAVED_TERMIOS.lock().unwrap_or_else(|p| p.into_inner()) = Some(saved);
    TTY_STATE.store(TTY_OWNED, Ordering::SeqCst);
    true
}

/// chela#1438: longest a forced exit waits for the restore escape write (chela#80 item 5:
/// and startup for the enable write).
const RESTORE_WRITE_WAIT: Duration = chela_policy::bounded_stderr::FORCE_EXIT_STDERR_WAIT;

/// The enable-failure report; `{}` is the reason (an io error with its errno, or a stall).
const ENABLE_FAILED: &str =
    "chela: bracketed paste could not be enabled ({}); multi-line pastes arrive line-by-line";

/// Write a mode-2004 sequence on a helper thread and wait at most `wait`; false when the
/// writer stalled or the thread failed to spawn (the thread is then abandoned). A write
/// error is reported through `failure` on the same caller-resolved writer, never the real
/// stderr directly (chela#60 M2); a spawn failure through the bounded line (chela#80
/// item 11).
fn sequence_bounded<W: Write + Send + 'static>(
    mut w: W,
    wait: Duration,
    write_sequence: fn(&mut W) -> std::io::Result<()>,
    failure: fn(&std::io::Error) -> String,
) -> bool {
    let (done, finished) = std::sync::mpsc::channel();
    let spawned = std::thread::Builder::new().spawn(move || {
        if let Err(error) = write_sequence(&mut w) {
            let _ = writeln!(w, "{}", failure(&error));
        }
        let _ = w.flush();
        let _ = done.send(());
    });
    match spawned {
        Ok(_) => finished.recv_timeout(wait).is_ok(),
        Err(error) => {
            chela_policy::bounded_stderr::bounded_stderr_line(
                &format!("chela: could not start the terminal-sequence writer ({error})"),
                wait,
            );
            false
        }
    }
}

/// [`sequence_bounded`] for the mode-2004-off bytes. chela#876 review R2 (silent-failure
/// pass): a failed restore write leaves the terminal in mode 2004 — the user's shell then
/// receives bracket markers around every future paste, so the failure is reported with
/// its errno, like the tcsetattr failure.
fn restore_sequence_bounded<W: Write + Send + 'static>(w: W, wait: Duration) -> bool {
    sequence_bounded(w, wait, write_restore_sequence, |error| {
        format!("chela: could not restore bracketed-paste mode ({error}); run `reset` if pastes echo escape text")
    })
}

/// Restore whatever [`enable_paste_mode`] changed (mode 2004 off, saved
/// termios back). Idempotent, best-effort on purpose: it runs on drop, where a
/// failed restore must not turn a shutdown into a panic. The force-exit `_exit`s
/// call [`restore_tty_forced`] instead.
pub(crate) fn restore_tty_best_effort() {
    restore_tty_with(&tty_set, false);
}

/// The forced-exit restore: never waits more than ~100 ms on another termios change, and at
/// most 600 ms in all with a stalled stderr (lock 100 + escape 200 + lock 100 + one report
/// line 200). chela#80 item 7: it reports a restore that ran without the lock.
pub(crate) fn restore_tty_forced() {
    restore_tty_with(&tty_set, true);
}

/// [`restore_tty_best_effort`] with the termios apply injectable. Every stderr write is
/// bounded (chela#1444 I1) and made outside [`TTY_LOCK`]; a restore that finds another one
/// RESTORING (chela#1444 M4), or a forced one that cannot get the lock in time, still does
/// its own idempotent apply from the kept copy. A failed apply publishes RESTORE_FAILED, so
/// the next restorer retries it (chela#60 item 4). A forced restore that ran without the
/// lock leaves the state as it found it (the process is exiting) and says so, in the same
/// bounded line as a failed apply (chela#80 item 7).
pub(crate) fn restore_tty_with(apply: &dyn Fn(&libc::termios) -> bool, forced: bool) {
    let tty = tty_lock(forced);
    let locked = tty.is_some();
    if let Some(t) = *SAVED_TERMIOS.lock().unwrap_or_else(|p| p.into_inner()) {
        *RESTORE_COPY.lock().unwrap_or_else(|p| p.into_inner()) = Some(t);
    }
    let state = TTY_STATE.load(Ordering::SeqCst);
    let first = locked && matches!(state, TTY_OWNED | TTY_RESTORE_FAILED);
    if first {
        TTY_STATE.store(TTY_RESTORING, Ordering::SeqCst);
    } else if !matches!(state, TTY_OWNED | TTY_RESTORING | TTY_RESTORE_FAILED) {
        return;
    }
    drop(tty);
    // chela#1438: the escape write can stall on a wedged terminal and this runs right
    // before the force-exit `_exit`; bound it. tcsetattr below never blocks.
    restore_sequence_bounded(
        chela_policy::bounded_stderr::stderr_writer(),
        RESTORE_WRITE_WAIT,
    );
    let tty = if locked { tty_lock(forced) } else { None };
    let saved = SAVED_TERMIOS
        .lock()
        .unwrap_or_else(|p| p.into_inner())
        .take();
    let saved = saved.or(*RESTORE_COPY.lock().unwrap_or_else(|p| p.into_inner()));
    // Best-effort by design (no panic on drop / before _exit), but not silent: a failed
    // restore leaves ECHOCTL cleared.
    let failed = saved.is_some_and(|t| !apply(&t));
    let errno = std::io::Error::last_os_error();
    let mut report = Vec::new();
    if !locked {
        report.push("chela: terminal restore ran without the tty lock".to_string());
    }
    if failed {
        report.push(format!("chela: could not restore terminal settings ({errno}); run `reset` if the terminal misbehaves"));
    }
    if first {
        let done = if failed {
            TTY_RESTORE_FAILED
        } else {
            TTY_RESTORED
        };
        TTY_STATE.store(done, Ordering::SeqCst);
    }
    drop(tty);
    // One bounded line for both reports, so the worst case stays one 200 ms write.
    if !report.is_empty() {
        chela_policy::bounded_stderr::bounded_stderr_line(&report.join("\n"), RESTORE_WRITE_WAIT);
    }
}

/// Test support: serialises tests that touch the process-wide tty state, and a writer that
/// stalls like a wedged terminal.
#[cfg(test)]
pub(crate) fn tty_test_lock() -> std::sync::MutexGuard<'static, ()> {
    static LOCK: Mutex<()> = Mutex::new(());
    LOCK.lock().unwrap_or_else(|p| p.into_inner())
}

/// Test support: pretend `enable_paste_mode` ran and saved a termios whose `c_lflag` is
/// `lflag`, so a restore reaches its apply (chela#61 item 7). Call under [`tty_test_lock`].
#[cfg(test)]
pub(crate) fn test_seed_tty(lflag: libc::tcflag_t) {
    // SAFETY: a zeroed termios is a plain value; nothing applies it to a real tty.
    let mut t: libc::termios = unsafe { std::mem::zeroed() };
    t.c_lflag = lflag;
    *SAVED_TERMIOS.lock().unwrap_or_else(|p| p.into_inner()) = Some(t);
    TTY_STATE.store(TTY_OWNED, Ordering::SeqCst);
}

/// Test support: no saved termios, no kept copy, not owned.
#[cfg(test)]
pub(crate) fn test_reset_tty() {
    *SAVED_TERMIOS.lock().unwrap_or_else(|p| p.into_inner()) = None;
    *RESTORE_COPY.lock().unwrap_or_else(|p| p.into_inner()) = None;
    TTY_STATE.store(TTY_NOT_OWNED, Ordering::SeqCst);
}

/// Test support: holds [`TTY_LOCK`] on another thread until dropped, so a forced restore
/// meets a lock it cannot take (chela#80 item 4, item 7).
#[cfg(test)]
pub(crate) struct TtyLockHold {
    release: Option<std::sync::mpsc::Sender<()>>,
    holder: Option<std::thread::JoinHandle<()>>,
}

#[cfg(test)]
pub(crate) fn test_hold_tty_lock() -> TtyLockHold {
    let (held, holding) = std::sync::mpsc::channel();
    let (release, released) = std::sync::mpsc::channel::<()>();
    let holder = std::thread::spawn(move || {
        let _guard = TTY_LOCK.lock().unwrap_or_else(|p| p.into_inner());
        let _ = held.send(());
        let _ = released.recv_timeout(Duration::from_secs(10));
    });
    holding.recv().expect("the holder took TTY_LOCK");
    TtyLockHold {
        release: Some(release),
        holder: Some(holder),
    }
}

#[cfg(test)]
impl Drop for TtyLockHold {
    fn drop(&mut self) {
        drop(self.release.take());
        if let Some(holder) = self.holder.take() {
            let _ = holder.join();
        }
    }
}

#[cfg(test)]
pub(crate) struct StalledWriter(pub(crate) Duration);

#[cfg(test)]
impl Write for StalledWriter {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        std::thread::sleep(self.0);
        Ok(buf.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// Held for the whole `run_interactive` so a normal exit, `/exit`, EOF, a
/// stdin error or an unwind through the REPL all restore the tty (plan case
/// 10); the signal force-exit paths call [`restore_tty_forced`] directly, since `_exit`
/// runs no destructors.
pub(crate) struct TtyRestoreOnDrop;

impl Drop for TtyRestoreOnDrop {
    fn drop(&mut self) {
        restore_tty_best_effort();
    }
}

/// While a turn runs, clear ECHO and ECHOCTL on fd 0 so bytes typed or
/// pasted during the turn are confirmed by chela's own `chela: queued`
/// stderr ack instead of echoing raw over the running turn's output
/// (chela#876: no interleave). ECHOCTL goes with ECHO (chela#876 review R2,
/// security pass): with the caret-notation mitigation cleared only while a
/// turn runs, an idle paste's control bytes echo as inert `^[` text instead
/// of literal escapes. Restores both bits on drop. A no-op on a non-tty
/// stdin.
pub(crate) struct BusyEcho {
    saved_lflag: Option<libc::tcflag_t>,
}

impl BusyEcho {
    /// Clears echo for one turn. Silent by design when the session does not own the tty
    /// (non-tty stdin, never claimed, or already restored): `while_owned` returns `None`
    /// and there is nothing to change or restore (chela#80 item 11).
    pub(crate) fn begin() -> Self {
        if !stdin_is_tty() {
            return Self { saved_lflag: None };
        }
        // chela#60 item 4: only while the session owns the tty, never after a restore.
        let changed = while_owned(|| {
            // SAFETY: a zeroed termios is a plain value; tcgetattr fills it.
            let mut t: libc::termios = unsafe { std::mem::zeroed() };
            if !tty_get(&mut t) {
                return Err(std::io::Error::last_os_error());
            }
            let saved = t.c_lflag;
            t.c_lflag &= !(libc::ECHO | libc::ECHOCTL);
            tty_set(&t)
                .then_some(saved)
                .ok_or_else(std::io::Error::last_os_error)
        });
        if let Some(Err(error)) = &changed {
            elog!("chela: could not disable tty echo for this turn ({error}); typed input may interleave with the output");
        }
        Self {
            saved_lflag: changed.and_then(Result::ok),
        }
    }
}

impl Drop for BusyEcho {
    fn drop(&mut self) {
        let Some(saved) = self.saved_lflag else {
            return;
        };
        // The force-exit path may already have restored the whole session
        // snapshot; re-applying our begin-time word after it would leave
        // the restored session flags overwritten by stale values. Checked and
        // applied under TTY_LOCK (chela#60 item 4).
        let failed = while_owned(|| {
            // Best-effort restore of only the ECHO and ECHOCTL bits begin()
            // cleared, so any other lflag change in between survives.
            // SAFETY: a zeroed termios is a plain value; tcgetattr fills it.
            let mut t: libc::termios = unsafe { std::mem::zeroed() };
            if !tty_get(&mut t) {
                return Some(std::io::Error::last_os_error());
            }
            let both = libc::ECHO | libc::ECHOCTL;
            t.c_lflag = (t.c_lflag & !both) | (saved & both);
            (!tty_set(&t)).then(std::io::Error::last_os_error)
        });
        // chela#876 review R2 (silent-failure pass): a failed restore
        // leaves echo off — sticky for the whole session (the next
        // begin() saves the already-silenced word), the user types
        // blind at idle prompts with no diagnostics. Same warning
        // family as begin()/restore_tty_best_effort.
        if let Some(Some(error)) = failed {
            elog!(
                "chela: could not re-enable tty echo ({error}); run `reset` if typing is invisible"
            );
        }
    }
}

/// chela#876 PR-A: route ONE effective input line (a raw kernel line or an
/// assembled paste) through the stop/steer/queue handling. Returns `false`
/// when the REPL is gone (channel send failed) and the reader must exit.
#[allow(clippy::too_many_arguments)] // chela#1013: + the optional event sink
fn route_line(
    text: &str,
    sender: &mpsc::Sender<PlainInput>,
    token: &CancellationToken,
    turn_running: &AtomicBool,
    steering: &SteeringInbox,
    ack: bool,
    queue: &InputQueue,
    events: Option<&InputEvents>,
) -> bool {
    queue.keep_cleared_draft(None);
    let seq = events.map_or(0, InputEvents::next_seq);
    // chela#1013: every enqueue goes through `send`, so a queued line is
    // reported exactly when it reached the channel. chela#1011 UX6: and counted
    // there, undone on a failed send (`None`: the REPL is gone).
    let send = |text: String, disposition| {
        let depth = queue.push(&text);
        let sent = match events {
            Some(events) => events.send(sender, seq, text, disposition),
            None => sender.send(PlainInput::Line(text)).is_ok(),
        };
        if !sent {
            queue.step(false, |previews| drop(previews.pop_back()));
        }
        sent.then_some(depth)
    };
    let report = |disposition| {
        if let Some(events) = events {
            events.received(seq, disposition);
        }
    };
    let trimmed = text.trim();
    if is_stop_word(trimmed) {
        // The note only fires for a running turn; an idle STOP shows the same hint an
        // idle Ctrl-C does. chela#1345 r4: cancel first — the note may wait on rendering,
        // the cancel never does (it goes above whichever block is pinned when it lands).
        if cancel_running_turn_or_hint(token, turn_running, &|line| queue.note(line)) {
            queue.note("chela: STOP received — cancelling turn");
        }
        report(InputDisposition::Stop);
        return true;
    }
    if !trimmed.contains('\n') {
        if let Some(why) = chela_transport::text::steer_refusal(trimmed) {
            if ack {
                queue.note(&format!("chela: {why}"));
            }
            report(InputDisposition::SteerRejected);
            return true;
        }
    }
    if let Some(text) = steer_text(trimmed) {
        if text.is_empty() {
            if ack {
                queue.note("chela: usage: /steer <text>");
                report(InputDisposition::SteerRejected);
            } else {
                // chela#839 (review R1): a piped session has no stderr —
                // surface the bare /steer by letting it flow through as an
                // ordinary prompt instead of dropping it silently.
                if send(trimmed.to_string(), InputDisposition::Queue).is_none() {
                    return false;
                }
            }
            return true;
        }
        let mut pending = 0;
        let mut offer = || {
            steering
                .offer(text.clone())
                .map(|count| pending = count)
                .is_ok()
        };
        let accepted = match events {
            Some(events) => events.offer_steer(seq, offer),
            None => offer(),
        };
        if accepted {
            if ack {
                queue.note(&format!(
                    "chela: steering: will apply at next step ({pending})"
                ));
            }
        } else {
            // No turn running (B6): an ordinary prompt.
            if ack {
                queue.note("chela: no turn running; sent as a prompt");
            }
            if send(text, InputDisposition::SteerAsPrompt).is_none() {
                return false;
            }
        }
        return true;
    }
    // chela#1011 UX6: stdin+stderr tty only, never with `InputEvents`.
    if ack && queue.keep_previews && events.is_none() && trimmed == "/queue" {
        for line in queue_list_lines(queue) {
            queue.note(&line);
        }
        return true;
    }
    let running = turn_running.load(Ordering::SeqCst);
    // chela#1349: `/exit`/`/quit` typed while a turn runs jumps the queue — record the
    // request and wake a REPL already waiting on the channel; the line is never enqueued.
    // When the turn ends the REPL dispatches nothing more and reports what it skipped.
    if running && matches!(trimmed, "/exit" | "/quit") {
        queue.request_exit();
        let _ = sender.send(PlainInput::Eof);
        return true;
    }
    // A failed send: the REPL loop is gone; nothing left to feed.
    if send(text.to_string(), InputDisposition::Queue).is_none() {
        return false;
    }
    if running && ack {
        queue.note(&queued_ack(queue, text));
    }
    true
}

/// chela#1078 M3: the ack for a queued line, with the depth read after the send (the
/// REPL may have taken lines since): a lower bound, never above the live depth. At 0
/// it names no number.
fn queued_ack(queue: &InputQueue, text: &str) -> String {
    let depth = queue.depth();
    let count = if depth == 0 {
        String::new()
    } else {
        format!(" ({depth})")
    };
    let preview = queue.preview(text);
    if preview.is_empty() {
        format!("chela: queued{count}")
    } else {
        format!("chela: queued{count}: {preview}")
    }
}

/// chela#950: the terminal Ctrl-C decision, registered by the signal thread.
/// The tty has VINTR off, so Ctrl-C is an in-band byte. The reader passes its
/// draft to the same first/second policy an external SIGINT gets, then clears
/// its state before routing any later byte.
type TerminalInterrupt = Box<dyn Fn(&str) + Send + Sync>;
static TERMINAL_INTERRUPT: std::sync::OnceLock<TerminalInterrupt> = std::sync::OnceLock::new();

pub(crate) fn set_terminal_interrupt(decide: TerminalInterrupt) {
    let _ = TERMINAL_INTERRUPT.set(decide);
}

/// chela#337: the signal thread's off-thread hint sink, for the reader's own notes. The reader
/// is the only reader of the tty's `0x03`: a note that blocks on a stalled stderr would keep a
/// second Ctrl-C from being read.
type NoteSink = std::sync::Arc<dyn Fn(&str) + Send + Sync>;
static READER_NOTE: std::sync::OnceLock<NoteSink> = std::sync::OnceLock::new();

pub(crate) fn set_reader_note(sink: NoteSink) {
    let _ = READER_NOTE.set(sink);
}

/// The sink when registered, else the queue's own note path (no signal thread, no forced exit).
fn reader_note(queue: &InputQueue, line: &str) {
    READER_NOTE
        .get()
        .map_or_else(|| queue.note(line), |sink| sink(line));
}

const ESC: u8 = 0x1b;
const ETX: u8 = 0x03;
/// A typed line is bounded like the kernel's canonical 4096 bytes; a paste line
/// by the paste budget. An overlong line is discarded whole, never truncated.
const MAX_LINE_BYTES: usize = 4096;
/// chela#950: how long an Esc must stand alone to count as the Escape key and
/// not the start of an escape sequence (a terminal sends one in one write).
const ESC_SEQUENCE_WAIT_MS: i32 = 100;
/// A discarded paste with no end marker stops waiting for it after this much
/// idle input; the discard then lasts through the next Enter (chela#965 R1).
const PASTE_IDLE_MS: i32 = 2000;

/// One byte of fd 0 (`wait_ms < 0` blocks); `Ok(None)` is EOF, a `TimedOut`
/// error is "nothing arrived in time".
fn read_byte(wait_ms: i32) -> std::io::Result<Option<u8>> {
    use std::io::{Error, ErrorKind};
    #[cfg(test)]
    if let Some(scripted) = tests::scripted_byte() {
        return scripted;
    }
    let (mut fd, mut b) = (
        libc::pollfd {
            fd: 0,
            events: libc::POLLIN,
            revents: 0,
        },
        0u8,
    );
    loop {
        // SAFETY: poll and a one-byte read on fd 0 with valid pointers.
        let polled = if wait_ms < 0 {
            1
        } else {
            unsafe { libc::poll(&mut fd, 1, wait_ms) }
        };
        let got = match polled {
            0 => return Err(ErrorKind::TimedOut.into()),
            1.. => unsafe { libc::read(0, (&mut b as *mut u8).cast(), 1) },
            _ => -1,
        };
        match got {
            0 => return Ok(None),
            1 => return Ok(Some(b)),
            _ => match Error::last_os_error() {
                e if e.kind() == ErrorKind::Interrupted => {}
                e => return Err(e),
            },
        }
    }
}

/// chela#950: the tty line reader, the one owner of fd 0 on a tty. Replaces
/// the kernel's canonical editing (erase, word-erase, kill, Ctrl-D) for the
/// bytes it reads, and echoes while idle. Escape discrimination uses only
/// bytes already delivered: ESC with nothing following within the wait is a
/// lone Escape (cancels a running turn, else dropped; pending text stays
/// editable); ESC `[` or `O` starts a sequence that is consumed whole, so an
/// arrow never cancels. A bracketed-paste start marker is kept verbatim for
/// [`PasteAssembler`] and its body is literal until the end marker.
#[derive(Default)]
struct TtyLine {
    buf: Vec<u8>,
    in_paste: bool,
    /// Set by a Ctrl-C; the thread drops its paste assembler on seeing it.
    interrupted: bool,
    /// Dropping an overlong line (or paste) up to its delimiter.
    discarding: bool,
    /// ^D already flushed pending text: the next ^D is EOF, as on a tty.
    eof_armed: bool,
    /// A byte read ahead that belongs to ground-state input (see `nested`).
    pending: Option<u8>,
    /// chela#1020: bytes other than a newline dropped since the paste idle
    /// warning (`None` before it). Counted, never kept.
    idle_dropped: Option<usize>,
}

/// What the Enter that ends a discard prints: `dropped` bytes were typed on
/// that line after the idle warning and are gone (chela#1020).
fn recovery_notice(dropped: usize) -> String {
    match dropped {
        0 => "chela: input discarded (overlong or cancelled paste)".into(),
        n => format!(
            "chela: discarded the line typed before Enter ({n} byte{}); input resumed — type it again",
            if n == 1 { "" } else { "s" }
        ),
    }
}

impl TtyLine {
    fn erase_char(&mut self, echo: &impl Fn(&[u8])) {
        while let Some(last) = self.buf.pop() {
            if last & 0xC0 != 0x80 {
                echo(b"\x08 \x08");
                break;
            }
        }
    }

    /// The next byte of an escape sequence. A Ctrl-C ends the sequence: it is
    /// kept in `pending` for ground-state input and `Ok(None)` ends it.
    fn nested(&mut self) -> std::io::Result<Option<u8>> {
        let b = read_byte(ESC_SEQUENCE_WAIT_MS)?;
        // A control byte (Ctrl-C, newline, ESC) ends the sequence unconsumed.
        if b.is_some_and(|c| c < 0x20) {
            self.pending = b;
            return Ok(None);
        }
        Ok(b)
    }

    fn sequence(&mut self) -> std::io::Result<()> {
        // Only the paste marker needs its bytes: later ones are skipped, not kept.
        let (mut seq, mut long) = (Vec::new(), false);
        loop {
            let b = match self.nested() {
                Ok(Some(b)) => b,
                // A sequence that stalls or ends is dropped; the REPL goes on.
                Ok(None) => break,
                Err(e) if e.kind() == std::io::ErrorKind::TimedOut => break,
                Err(e) => return Err(e),
            };
            if seq.len() < 8 {
                seq.push(b);
            } else {
                long = true;
            }
            if (0x40..=0x7e).contains(&b) {
                if !long && seq == b"200~" {
                    self.buf.extend_from_slice(PASTE_START.as_bytes());
                    self.in_paste = true;
                }
                break;
            }
        }
        Ok(())
    }

    /// One line (with its `\n`), like `read_line`: `Ok(0)` only at EOF.
    fn read_line(
        &mut self,
        line: &mut String,
        on_lone_escape: &impl Fn(),
        echo: &impl Fn(&[u8]),
        note: &impl Fn(&str),
    ) -> std::io::Result<usize> {
        loop {
            // A paste being discarded waits for its end marker, but not forever:
            // after the idle bound it is still discarded, through the next
            // Enter, so nothing that arrived (or arrives) in it is sent
            // (chela#965 R1). Only the line after that Enter is input again.
            let wait = if self.discarding && self.in_paste {
                PASTE_IDLE_MS
            } else {
                -1
            };
            let byte = match self.pending.take() {
                Some(b) => Some(b),
                None => match read_byte(wait) {
                    Err(e) if e.kind() == std::io::ErrorKind::TimedOut && wait >= 0 => {
                        self.buf.clear();
                        self.in_paste = false;
                        self.interrupted = true;
                        self.idle_dropped = Some(0);
                        note("chela: paste end marker not seen after 2s; press Enter to resume (input until then is discarded)");
                        continue;
                    }
                    other => other?,
                },
            };
            let Some(b) = byte else {
                if self.discarding {
                    self.buf.clear(); // a discard tail is never delivered
                }
                break; // EOF: a held partial line is delivered, then Ok(0)
            };
            if b == ETX {
                // Decide before resetting so the forced exit can report this draft.
                if let Some(decide) = TERMINAL_INTERRUPT.get() {
                    let draft = if self.discarding { &[][..] } else { &self.buf };
                    decide(&String::from_utf8_lossy(draft));
                }
                self.buf.clear();
                // Inside a bracketed paste the rest of it is dropped through
                // its end marker: no pasted line is dispatched without Enter.
                self.discarding = self.in_paste;
                self.idle_dropped = None; // a count never outlives its discard
                if self.discarding {
                    note("chela: discarding the rest of the cancelled paste (through its end, or the Enter after 2s idle)");
                }
                self.interrupted = true;
                continue;
            }
            if b != 0x04 {
                self.eof_armed = false;
            }
            if self.discarding {
                self.buf.push(b);
                let keep = self.buf.len().saturating_sub(PASTE_END.len());
                self.buf.drain(..keep); // only the end marker's width is kept
                                        // Paste markers are tracked in discard too: a paste that starts
                                        // here is discarded through its own end marker.
                if !self.in_paste && self.buf.ends_with(PASTE_START.as_bytes()) {
                    self.in_paste = true;
                    continue;
                }
                let done = if self.in_paste {
                    self.buf.ends_with(PASTE_END.as_bytes())
                } else {
                    b == b'\n' || b == b'\r'
                };
                if done {
                    // Only an Enter ends a typed line; a paste end marker does not.
                    let typed = if self.in_paste {
                        None
                    } else {
                        self.idle_dropped
                    };
                    self.idle_dropped = None;
                    self.buf.clear();
                    self.in_paste = false;
                    self.discarding = false;
                    self.interrupted = true; // the assembler drops its partial paste
                    note(&recovery_notice(typed.unwrap_or(0)));
                } else if b != b'\n' && b != b'\r' {
                    if let Some(dropped) = self.idle_dropped.as_mut() {
                        *dropped += 1;
                    }
                }
                continue;
            }
            let limit = if self.in_paste {
                MAX_PASTE_BYTES
            } else {
                MAX_LINE_BYTES
            };
            if self.buf.len() >= limit && (b >= 0x20 || b == b'\t' || self.in_paste) {
                self.buf.clear();
                self.discarding = true;
                self.idle_dropped = None;
                continue;
            }
            if self.in_paste {
                self.buf.push(b);
                self.in_paste = !self.buf.ends_with(PASTE_END.as_bytes());
                if b == b'\n' || b >= 0x20 {
                    echo(&[b]);
                }
                if b == b'\n' {
                    break;
                }
                continue;
            }
            match b {
                b'\n' | b'\r' => {
                    echo(b"\n");
                    self.buf.push(b'\n');
                    break;
                }
                ESC => match self.nested() {
                    Err(e) if e.kind() == std::io::ErrorKind::TimedOut => on_lone_escape(),
                    Err(e) => return Err(e),
                    Ok(Some(b'[')) => self.sequence()?,
                    Ok(Some(b'O')) => {
                        let _ = self.nested();
                    }
                    Ok(Some(next)) => self.pending = Some(next), // Alt+key: plain input
                    Ok(None) => {}
                },
                0x7f | 0x08 => self.erase_char(echo),
                0x15 => {
                    while !self.buf.is_empty() {
                        self.erase_char(echo);
                    }
                }
                0x17 => {
                    while self.buf.last() == Some(&b' ') {
                        self.erase_char(echo);
                    }
                    while self.buf.last().is_some_and(|c| *c != b' ') {
                        self.erase_char(echo);
                    }
                }
                0x04 if self.buf.is_empty() || self.eof_armed => break,
                0x04 => self.eof_armed = true,
                b'\t' | 0x20..=0x7e | 0x80..=0xff => {
                    self.buf.push(b);
                    echo(&[b]);
                }
                _ => {}
            }
        }
        *line = String::from_utf8(std::mem::take(&mut self.buf))
            .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;
        Ok(line.len())
    }
}

/// A writable, non-blocking handle on the terminal behind fd 0 for echo: its
/// own open file description, so fd 0's flags (and a read-only stdin) are
/// untouched. No handle means no echo, said once.
fn open_echo_tty() -> Option<std::fs::File> {
    use std::os::unix::fs::OpenOptionsExt;
    // SAFETY: ttyname returns null or a NUL-terminated path in static storage.
    let name = unsafe { libc::ttyname(0).as_ref() }.map(|c| {
        unsafe { std::ffi::CStr::from_ptr(c) }
            .to_string_lossy()
            .into_owned()
    });
    let opened = name.and_then(|n| {
        std::fs::OpenOptions::new()
            .write(true)
            .custom_flags(libc::O_NONBLOCK | libc::O_NOCTTY)
            .open(n)
            .ok()
    });
    if opened.is_none() {
        elog!("chela: cannot open the terminal for echo; typed text will not be shown");
    }
    opened
}

/// Echo typed bytes while no turn runs. Non-blocking and best-effort: a stalled
/// terminal output queue never holds up input or Ctrl-C. chela#1345 r4: an echoed
/// newline moved the cursor below the pinned block — the one exact signal for it
/// (a check at dispatch could race the turn starting or ending), so it is marked here.
fn echo_idle(mut tty: impl Write, bytes: &[u8], turn_running: &AtomicBool, queue: &InputQueue) {
    if turn_running.load(Ordering::SeqCst) {
        return;
    }
    let wrote = tty.write(bytes);
    if bytes.contains(&b'\n') && wrote.is_ok_and(|n| n == bytes.len()) {
        queue.left_prompt();
    }
}

/// Whether the reader echoes typed bytes itself. Not when stream-json writes to the same
/// terminal: the echo comes from this thread, so it can land inside a JSON line that is
/// written in several pieces. With stdout piped the echo is on its own and stays.
fn hand_echo(tty_input: bool, json_on_tty: bool) -> bool {
    tty_input && !json_on_tty
}

/// A lone Escape mid-turn: cancel, then the note (the note may wait on rendering).
fn escape_cancel(token: &CancellationToken, turn_running: &AtomicBool, queue: &InputQueue) {
    if turn_running.load(Ordering::SeqCst) {
        token.cancel();
        queue.note("chela: Escape received — cancelling turn");
    }
}

/// Spawn the detached reader thread (never joined; exit works as today).
/// `ack` gates the stderr acks (tty-only), never the dropped-steer warning.
/// chela#999 PR-1: also returns a sender for the `chela-wake` thread.
pub(crate) fn spawn_plain_input_thread(
    token: CancellationToken,
    turn_running: Arc<AtomicBool>,
    steering: Arc<SteeringInbox>,
    ack: bool,
    queue: Arc<InputQueue>,
    events: Option<Arc<InputEvents>>,
    json_on_tty: bool,
) -> Result<(Receiver<PlainInput>, Sender<PlainInput>), String> {
    let (sender, receiver) = mpsc::channel();
    let wake_sender = sender.clone();
    let paste_assembly = stdin_is_tty();
    std::thread::Builder::new()
        .name("chela-stdin".to_string())
        .spawn(move || {
            let _eof_on_panic = EofOnPanic(sender.clone());
            let stdin = std::io::stdin();
            let mut line = String::new();
            let mut assembler = PasteAssembler::new(paste_assembly);
            let mut tty_line = TtyLine::default();
            let echo_tty = hand_echo(paste_assembly, json_on_tty)
                .then(open_echo_tty)
                .flatten();
            let deliver = |text: &str| -> bool {
                route_line(
                    text,
                    &sender,
                    &token,
                    &turn_running,
                    &steering,
                    ack,
                    &queue,
                    events.as_deref(),
                )
            };
            loop {
                line.clear();
                let read = if paste_assembly {
                    tty_line.read_line(
                        &mut line,
                        &|| escape_cancel(&token, &turn_running, &queue),
                        &|bytes: &[u8]| {
                            if let Some(tty) = echo_tty.as_ref() {
                                echo_idle(tty, bytes, &turn_running, &queue);
                            }
                        },
                        &|line: &str| reader_note(&queue, line),
                    )
                } else {
                    stdin.lock().read_line(&mut line)
                };
                if std::mem::take(&mut tty_line.interrupted) {
                    assembler.reset();
                }
                match read {
                    Ok(0) => {
                        // chela#1349: EOF keeps main's meaning — every line queued before it
                        // still runs; only an explicit /exit//quit jumps the queue, so
                        // `chela --interactive < script.txt` delivers its lines and then exits.
                        // Case 7, EOF arm: an unterminated paste is flushed as
                        // one prompt with a warning, never dropped silently.
                        if let Some(fed) = assembler.flush() {
                            for warning in fed.warnings {
                                queue.note(warning);
                            }
                            for text in fed.lines {
                                if !deliver(&text) {
                                    return;
                                }
                            }
                        }
                        queue.stdin_closed.store(true, Ordering::SeqCst);
                        let _ = sender.send(PlainInput::Eof);
                        return;
                    }
                    Ok(_) => {
                        let raw = line.trim_end_matches(['\n', '\r']);
                        let fed = assembler.feed(raw);
                        if fed.discard_rest {
                            // chela#965: the reader drops the rest of a capped
                            // paste through its end marker (or the Enter after 2 s idle), then
                            // resets the assembler via `interrupted`.
                            tty_line.discarding = tty_line.in_paste;
                            tty_line.idle_dropped = None;
                        }
                        for warning in fed.warnings {
                            queue.note(warning);
                        }
                        for text in fed.lines {
                            if !deliver(&text) {
                                return;
                            }
                        }
                    }
                    Err(error) => {
                        // Case 7, Err arm: mirror the EOF arm — a held
                        // (unterminated) paste flushes with its warning
                        // before the error is surfaced, never dropped
                        // silently (chela#876 review R2, silent-failure
                        // pass).
                        if let Some(fed) = assembler.flush() {
                            for warning in fed.warnings {
                                queue.note(warning);
                            }
                            for text in fed.lines {
                                if !deliver(&text) {
                                    return;
                                }
                            }
                        }
                        let _ = sender.send(PlainInput::Err(error));
                        return;
                    }
                }
            }
        })
        .map_err(|error| format!("spawn stdin reader thread: {error}"))?;
    Ok((receiver, wake_sender))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::RefCell;
    use std::collections::VecDeque;
    use std::time::Instant;

    thread_local! {
        /// A scripted fd-0 for the tty line reader: `None` outside a script,
        /// else the bytes (or a timeout) it yields; an empty script is EOF.
        static SCRIPT: RefCell<Option<VecDeque<Option<u8>>>> = const { RefCell::new(None) };
    }

    /// `read_byte`'s test hook: `Some(None)` in the script is a timeout.
    pub(super) fn scripted_byte() -> Option<std::io::Result<Option<u8>>> {
        SCRIPT.with(|s| {
            let mut s = s.borrow_mut();
            let q = s.as_mut()?;
            Some(match q.pop_front() {
                Some(Some(b)) => Ok(Some(b)),
                Some(None) => Err(std::io::ErrorKind::TimedOut.into()),
                None => Ok(None),
            })
        })
    }

    /// Run `read_line` of `tty` over a script (`None` = idle timeout).
    fn run_script(tty: &mut TtyLine, script: Vec<Option<u8>>) {
        SCRIPT.with(|s| *s.borrow_mut() = Some(script.into()));
        let mut line = String::new();
        let n = tty.read_line(&mut line, &|| {}, &|_| {}, &|_| {});
        SCRIPT.with(|s| *s.borrow_mut() = None);
        assert_eq!(n.expect("scripted read"), 0, "no line may be delivered");
        assert!(line.is_empty(), "nothing of a discard is delivered");
    }

    fn discarding_paste() -> TtyLine {
        TtyLine {
            discarding: true,
            in_paste: true,
            ..TtyLine::default()
        }
    }

    /// chela#1020 positive: idle timeout, five typed bytes: the count is 5.
    #[test]
    fn idle_dropped_counts_bytes_typed_after_the_idle_warning() {
        let mut tty = discarding_paste();
        let mut script = vec![None];
        script.extend(b"abcde".iter().map(|b| Some(*b)));
        run_script(&mut tty, script);
        assert_eq!(tty.idle_dropped, Some(5));
        run_script(&mut tty, vec![Some(b'\r')]);
        assert_eq!(tty.idle_dropped, None, "the Enter ends the discard");
    }

    /// chela#1020 R1: a count never survives the discard that armed it. A
    /// Ctrl-C ends the discard; a later over-cap line starts another one.
    /// Perturbation: drop the two resets and the second notice says "(5 bytes)".
    #[test]
    fn idle_dropped_does_not_outlive_its_discard() {
        let mut tty = discarding_paste();
        let mut script = vec![None];
        script.extend(b"abcde".iter().map(|b| Some(*b)));
        script.push(Some(ETX));
        run_script(&mut tty, script);
        assert!(!tty.discarding, "Ctrl-C after the idle timeout ends it");
        assert_eq!(tty.idle_dropped, None, "the ended discard leaves no count");
        let over_cap = vec![Some(b'a'); MAX_LINE_BYTES + 3];
        run_script(&mut tty, over_cap);
        assert_eq!(tty.idle_dropped, None, "a new discard starts at zero");
    }

    /// chela#999 PR-1: with a second sender alive, a reader that panics
    /// still ends the REPL (Eof), and a normal exit sends nothing extra.
    #[test]
    fn reader_panic_sends_eof_while_wake_sender_lives() {
        let (sender, receiver) = mpsc::channel();
        let _wake_sender = sender.clone();
        let reader = sender.clone();
        let joined = std::thread::spawn(move || {
            let _guard = EofOnPanic(reader);
            panic!("reader died");
        })
        .join();
        assert!(joined.is_err());
        assert!(matches!(receiver.try_recv(), Ok(PlainInput::Eof)));
        {
            let _guard = EofOnPanic(sender);
        }
        assert!(receiver.try_recv().is_err(), "no Eof on a normal drop");
    }

    // --- chela#876 PR-A boundary table (plan cases 1-4, 7, 8) ----------------

    /// Case 1: a single-line bracketed paste is ONE prompt with the markers
    /// stripped (a tmux paste-buffer paste, one line, then Enter).
    #[test]
    fn case1_single_line_paste_is_one_prompt() {
        let mut a = PasteAssembler::new(true);
        let fed = a.feed("\x1b[200~hello world\x1b[201~");
        assert_eq!(fed.lines, vec!["hello world".to_string()]);
        assert!(fed.warnings.is_empty());
    }

    /// Case 2: a 3-line bracketed paste is ONE prompt with the newlines kept,
    /// not three prompts (the today-behaviour regression this PR fixes).
    #[test]
    fn case2_multiline_paste_is_one_prompt_with_newlines_kept() {
        let mut a = PasteAssembler::new(true);
        assert!(
            a.feed("\x1b[200~line one").lines.is_empty(),
            "open paste holds"
        );
        assert!(a.feed("line two").lines.is_empty(), "inside paste holds");
        let fed = a.feed("line three\x1b[201~");
        assert_eq!(
            fed.lines,
            vec!["line one\nline two\nline three".to_string()]
        );
        assert!(fed.warnings.is_empty());
    }

    /// Case 3: two pastes during one turn are two prompts, FIFO.
    #[test]
    fn case3_two_pastes_deliver_fifo() {
        let mut a = PasteAssembler::new(true);
        let first = a.feed("\x1b[200~first\x1b[201~");
        assert_eq!(first.lines, vec!["first".to_string()]);
        let second = a.feed("\x1b[200~second\x1b[201~");
        assert_eq!(second.lines, vec!["second".to_string()]);
    }

    /// Case 4 (stream-level half): a paste whose end marker has not arrived
    /// delivers NOTHING — it stays held until the marker (or EOF, case 7),
    /// never submitted half-done. The kernel half (a paste without Enter
    /// stays pending, delivered by the next Enter) is cooked-mode tty
    /// behaviour, documented in docs/interactive.md rather than unit-tested.
    #[test]
    fn case4_unterminated_paste_stays_held() {
        let mut a = PasteAssembler::new(true);
        assert!(a.feed("\x1b[200~partial line").lines.is_empty());
        assert!(a.feed("more of it").lines.is_empty());
    }

    /// Case 7, EOF arm: a stream that ends mid-paste flushes what arrived as
    /// one prompt WITH a warning — never dropped silently.
    #[test]
    fn case7_eof_mid_paste_flushes_with_warning() {
        let mut a = PasteAssembler::new(true);
        a.feed("\x1b[200~kept one");
        a.feed("kept two");
        let fed = a.flush().expect("an unterminated paste must flush");
        assert_eq!(fed.lines, vec!["kept one\nkept two".to_string()]);
        assert_eq!(fed.warnings.len(), 1, "EOF arm must warn");
    }

    /// chela#1020: the Enter that ends a discard says so when it dropped a
    /// typed line; with nothing typed the message is the one from before.
    /// Perturbation: print the old line for any count and the user's lost
    /// line goes unannounced.
    #[test]
    fn recovery_notice_names_a_dropped_line_and_is_unchanged_without_one() {
        assert_eq!(
            recovery_notice(0),
            "chela: input discarded (overlong or cancelled paste)"
        );
        assert_eq!(
            recovery_notice(5),
            "chela: discarded the line typed before Enter (5 bytes); input resumed — type it again"
        );
        assert_eq!(
            recovery_notice(1),
            "chela: discarded the line typed before Enter (1 byte); input resumed — type it again"
        );
    }

    /// Case 7, cap arm (chela#965): a paste crossing the 1 MiB cap is
    /// discarded whole with one warning, and the reader is asked to drop the
    /// rest; no line of it is delivered, through its end marker. The tail
    /// after the marker is input again. Perturbation: restore the old flush
    /// and `EVIL` arrives as a prompt.
    #[test]
    fn case7_cap_discards_the_paste_and_asks_the_reader_to_drop_the_rest() {
        // chela#965 R1: the closing segment that carries the total past the
        // cap sends nothing (old code delivered the whole paste), and a
        // one-line paste over the cap is dropped too; the tail stays input.
        let mut a = PasteAssembler::new(true);
        let under = "x".repeat(MAX_PASTE_BYTES - 1);
        assert!(a.feed(&format!("\x1b[200~{under}")).lines.is_empty());
        let closing = a.feed("EVIL\x1b[201~typed");
        assert_eq!(closing.lines, vec!["typed".to_string()], "{closing:?}");
        assert_eq!(closing.warnings.len(), 1);
        assert!(!closing.discard_rest, "the end marker was seen");
        let big = "x".repeat(MAX_PASTE_BYTES + 1);
        let one = a.feed(&format!("\x1b[200~{big}\x1b[201~next"));
        assert_eq!(one.lines, vec!["next".to_string()], "{one:?}");
        assert_eq!(one.warnings.len(), 1);

        let mut a = PasteAssembler::new(true);
        let big = "x".repeat(MAX_PASTE_BYTES);
        assert!(a.feed("\x1b[200~first").lines.is_empty());
        let fed = a.feed(&big);
        assert!(fed.lines.is_empty(), "nothing of a capped paste is sent");
        assert!(fed.discard_rest, "the reader must drop the rest");
        assert_eq!(fed.warnings.len(), 1, "the cap arm must warn");
        let more = a.feed("EVIL");
        assert!(more.lines.is_empty() && more.warnings.is_empty() && !more.discard_rest);
        let after = a.feed("still pasted\x1b[201~typed");
        assert_eq!(after.lines, vec!["typed".to_string()]);
        assert_eq!(a.feed("FRESH").lines, vec!["FRESH".to_string()]);
        // A first line already over the cap is discarded at once.
        let first = a.feed(&format!("\x1b[200~{big}"));
        assert!(first.lines.is_empty() && first.discard_rest, "{first:?}");
        assert!(a.feed("tail").lines.is_empty());
        a.reset();
        assert_eq!(a.feed("next").lines, vec!["next".to_string()]);
        assert!(a.flush().is_none(), "nothing held after a discard");
    }

    /// Case 8: with the assembler disabled (non-tty stdin) marker bytes pass
    /// through unchanged — a FIFO/pipe session must behave exactly as before.
    #[test]
    fn case8_non_tty_passthrough_unchanged() {
        let mut a = PasteAssembler::new(false);
        let fed = a.feed("\x1b[200~raw\x1b[201~");
        assert_eq!(fed.lines, vec!["\x1b[200~raw\x1b[201~".to_string()]);
        let fed = a.feed("\x1b[200~multi");
        assert_eq!(fed.lines, vec!["\x1b[200~multi".to_string()]);
    }

    /// Text typed after an end marker on the same kernel line (a paste with
    /// no trailing newline, then the human types more before Enter) is
    /// delivered exactly once, in arrival order, in the same feed —
    /// invariant: every byte delivered.
    #[test]
    fn tail_after_end_marker_is_delivered_once() {
        let mut a = PasteAssembler::new(true);
        let fed = a.feed("\x1b[200~pasted\x1b[201~typed more");
        assert_eq!(
            fed.lines,
            vec!["pasted".to_string(), "typed more".to_string()],
            "paste first, then the typed tail, FIFO"
        );
        let fed = a.feed("next kernel line");
        assert_eq!(fed.lines, vec!["next kernel line".to_string()]);
    }

    /// Typed text before a paste on one kernel line ("type a prefix, then
    /// paste, then Enter") is its own prompt and the paste is ONE clean
    /// prompt — no raw marker bytes reach the model (review R1).
    #[test]
    fn typed_prefix_then_paste_is_clean_prompts() {
        let mut a = PasteAssembler::new(true);
        let fed = a.feed("analyze: \x1b[200~line one");
        assert_eq!(fed.lines, vec!["analyze: ".to_string()], "prefix first");
        let fed = a.feed("line two\x1b[201~");
        assert_eq!(
            fed.lines,
            vec!["line one\nline two".to_string()],
            "the paste is one prompt without marker bytes"
        );
    }

    /// Two back-to-back pastes with no Enter between them (the second start
    /// marker sits in the tail of the first) are two clean prompts (review
    /// R1: the tail must be re-scanned for start markers).
    #[test]
    fn back_to_back_pastes_on_one_kernel_line_are_clean() {
        let mut a = PasteAssembler::new(true);
        let fed = a.feed("\x1b[200~one\x1b[201~\x1b[200~two");
        assert_eq!(fed.lines, vec!["one".to_string()]);
        let fed = a.feed("B\x1b[201~");
        assert_eq!(
            fed.lines,
            vec!["two\nB".to_string()],
            "the second paste stays one clean prompt"
        );
    }

    /// An end-marker byte sequence inside paste text terminates the paste
    /// early (first marker wins — inherent mode-2004 ambiguity) and the real
    /// end marker passes through as ordinary text; locked so any change is
    /// deliberate.
    #[test]
    fn embedded_end_marker_first_wins_and_the_rest_passes_through() {
        let mut a = PasteAssembler::new(true);
        let fed = a.feed("\x1b[200~a\x1b[201~b\x1b[201~");
        assert_eq!(fed.lines.len(), 2);
        assert_eq!(fed.lines[0], "a");
        assert_eq!(
            fed.lines[1], "b\x1b[201~",
            "the real end marker leaks as text; delivery stays exactly-once"
        );
    }

    /// A paste that ends exactly at the end marker (no tail) delivers just
    /// the paste — no trailing empty line is invented.
    #[test]
    fn paste_ending_at_marker_delivers_no_extra_empty_line() {
        let mut a = PasteAssembler::new(true);
        let fed = a.feed("\x1b[200~hello world\x1b[201~");
        assert_eq!(fed.lines, vec!["hello world".to_string()]);
    }

    /// An empty paste delivers one empty line (the REPL's classify_line
    /// skips it) — bytes accounted, nothing invented.
    #[test]
    fn empty_paste_delivers_one_empty_line() {
        let mut a = PasteAssembler::new(true);
        let fed = a.feed("\x1b[200~\x1b[201~");
        assert_eq!(fed.lines, vec![String::new()]);
    }

    /// A blank kernel line while busy is acked as queued but produces no
    /// turn (classify_line -> Skip); Task 0 of chela#876 observed this live.
    #[test]
    fn blank_line_while_busy_is_acked_and_still_sent() {
        let token = CancellationToken::new();
        let running = AtomicBool::new(true);
        let steering = SteeringInbox::default();
        let (sender, receiver) = mpsc::channel();
        let queue = InputQueue::new(true, None);
        assert!(route_line(
            "", &sender, &token, &running, &steering, true, &queue, None
        ));
        assert_eq!(queue.depth(), 1, "a busy blank line counts as queued");
        assert!(
            matches!(receiver.try_recv(), Ok(PlainInput::Line(_))),
            "the blank line still flows to the REPL, which skips it"
        );
    }

    // --- route_line -----------------------------------------------------------

    /// A stop word cancels the running turn and never reaches the channel.
    #[test]
    fn stop_word_while_busy_cancels_without_a_channel_send() {
        let token = CancellationToken::new();
        let running = AtomicBool::new(true);
        let steering = SteeringInbox::default();
        let (sender, receiver) = mpsc::channel();
        let queue = InputQueue::new(true, None);
        assert!(route_line(
            "STOP", &sender, &token, &running, &steering, true, &queue, None
        ));
        assert!(token.is_cancelled());
        assert!(
            receiver_has_no_lines(&receiver),
            "STOP must not become a prompt"
        );
    }

    /// A multi-line paste containing a STOP line inside it is prompt TEXT,
    /// not a stop word — only an exact STOP line cancels (the paste is ONE
    /// prompt with its newlines kept).
    #[test]
    fn stop_inside_a_multiline_paste_is_text_not_a_stop() {
        let token = CancellationToken::new();
        let running = AtomicBool::new(true);
        let steering = SteeringInbox::default();
        let (sender, receiver) = mpsc::channel();
        let queue = InputQueue::new(true, None);
        let text = "line one\nSTOP\nline three";
        assert!(route_line(
            text, &sender, &token, &running, &steering, true, &queue, None
        ));
        assert!(
            !token.is_cancelled(),
            "a pasted STOP inside a prompt is text"
        );
        match receiver.try_recv() {
            Ok(PlainInput::Line(received)) => assert_eq!(received, text),
            Ok(_) => panic!("expected the paste as one Line, got a different PlainInput"),
            Err(error) => panic!("channel error: {error:?}"),
        }
    }

    /// T27 (B27, AC1): three busy lines count 1,2,3; each REPL take counts
    /// down to 0 and never below (the chela#839 idle reset is gone: the
    /// depth is the lines waiting, not a per-burst counter).
    #[test]
    fn queue_depth_counts_up_on_sends_and_down_on_takes() {
        let token = CancellationToken::new();
        let steering = SteeringInbox::default();
        let (sender, receiver) = mpsc::channel();
        let queue = InputQueue::new(true, None);
        let busy = AtomicBool::new(true);
        for (text, depth) in [("one", 1), ("two", 2), ("three", 3)] {
            assert!(route_line(
                text, &sender, &token, &busy, &steering, true, &queue, None
            ));
            assert_eq!(queue.depth(), depth);
        }
        for depth in [2, 1, 0] {
            assert!(matches!(receiver.try_recv(), Ok(PlainInput::Line(_))));
            queue.pop_front();
            assert_eq!(queue.depth(), depth);
        }
        queue.pop_front();
        assert_eq!(queue.depth(), 0, "a take on an empty queue stays at 0");
        assert_eq!(queue.previews(10), (Vec::new(), 0));
    }

    /// A dead REPL (receiver dropped) makes route_line report false so the
    /// reader thread exits instead of spinning on failed sends.
    #[test]
    fn dead_repl_tells_the_reader_to_exit() {
        let token = CancellationToken::new();
        let running = AtomicBool::new(false);
        let steering = SteeringInbox::default();
        let (sender, receiver) = mpsc::channel();
        drop(receiver);
        let queue = InputQueue::new(true, None);
        assert!(
            !route_line("hello", &sender, &token, &running, &steering, false, &queue, None),
            "a failed send must stop the reader thread"
        );
    }

    fn receiver_has_no_lines(receiver: &mpsc::Receiver<PlainInput>) -> bool {
        matches!(receiver.try_recv(), Err(mpsc::TryRecvError::Empty))
    }

    // --- ack preview ----------------------------------------------------------

    #[test]
    fn forced_exit_report_skips_empty_drafts() {
        let queue = InputQueue::new(
            true,
            Some(chela_context::redactor::SecretRedactor::new(
                &Default::default(),
            )),
        );
        for draft in [
            " \t\n",
            PASTE_START,
            PASTE_END,
            "\x1b[200~ \t\x1b[201~",
            "\x1b[200~\x01\x02",
        ] {
            assert!(queue.forced_exit_report(draft).is_empty(), "{draft:?}");
        }
    }

    #[test]
    fn preview_withholds_large_rows() {
        let queue = InputQueue::new(
            true,
            Some(chela_context::redactor::SecretRedactor::new(
                &Default::default(),
            )),
        );
        // The cap is in bytes after leading whitespace, not chars or total input size.
        let head = format!("a{}", "ก".repeat(1365));
        assert_eq!(head.len(), 4096);
        assert_eq!(
            queue.preview(&format!("  {head}")),
            format!("a{}…", "ก".repeat(79))
        );
        for text in [format!("{head}ก"), "x".repeat(3 * 1024 * 1024)] {
            assert_eq!(
                queue.preview(&text),
                format!("(input too long to preview: {} bytes)…", text.len())
            );
        }
    }

    #[test]
    fn preview_withholds_credentials_crossing_the_cap() {
        use chela_context::redactor::SecretRedactor;

        let value = "inventedValue".repeat(350);
        let known = SecretRedactor::new(
            &[
                ("TEST_VALUE".to_string(), value.clone()),
                (
                    "TEST_PADDED".to_string(),
                    "  padded fixture value".to_string(),
                ),
            ]
            .into(),
        );
        let shapes = InputQueue::new(true, Some(SecretRedactor::new(&Default::default())));
        let cases = [
            format!(
                "{}\n{value}\n-----END {}",
                ["-----BE", "GIN PRIVATE KEY-----"].concat(),
                "PRIVATE KEY-----"
            ),
            format!("https://fixture:{value}@example.invalid"),
            format!("password=\"{value}\""),
            format!("password: |\n  {value}\n  more"),
        ];
        assert!(
            shapes.preview(&cases[1][..4096]).contains("inventedValue"),
            "URL user info needs its closing @"
        );
        for text in cases {
            assert_eq!(
                shapes.preview(&text),
                format!("(input too long to preview: {} bytes)…", text.len())
            );
        }
        let queue = InputQueue::new(true, Some(known));
        assert_eq!(
            queue.preview("  padded fixture value"),
            "[REDACTED:TEST_PADDED]"
        );
        let text = format!("typed ahead {value}");
        assert!(
            queue.preview(&text[..4096]).contains("inventedValue"),
            "exact matching needs the entire registered value"
        );
        assert_eq!(
            queue.preview(&text),
            format!("(input too long to preview: {} bytes)…", text.len())
        );
    }

    #[test]
    fn forced_exit_report_tells_a_cleared_draft_until_a_line_or_the_window_ends() {
        let (sender, _receiver) = mpsc::channel();
        let queue = InputQueue::new(false, None);
        queue.keep_cleared_draft(Some("old"));
        // Also without a live draft, as for a signal from outside the terminal.
        assert_eq!(queue.forced_exit_report(""), "not sent: old");
        assert_eq!(
            queue.forced_exit_report("new"),
            "not sent: old\nnot sent: new"
        );
        let (token, running) = (CancellationToken::new(), AtomicBool::new(false));
        let steering = SteeringInbox::default();
        assert!(route_line(
            "old", &sender, &token, &running, &steering, false, &queue, None
        ));
        assert_eq!(queue.forced_exit_report("new"), "not sent: new");
        let past = Instant::now() - crate::interactive_signals::DOUBLE_SIGNAL_WINDOW;
        *queue.cleared_draft.lock().unwrap() = Some((past, "old".to_string()));
        assert_eq!(queue.forced_exit_report("new"), "not sent: new");
    }

    #[test]
    fn forced_exit_report_does_not_wait_for_previews() {
        let queue = InputQueue::new(true, None);
        assert!(queue.forced_exit_report("").is_empty());
        queue.push("queued line");
        let guard = queue.previews.lock().unwrap();
        assert_eq!(
            queue.forced_exit_report("draft"),
            "not sent: draft\nnot run (quit): 1 queued (previews unavailable)"
        );
        drop(guard);
        assert_eq!(queue.forced_exit_report(""), "not run (quit): queued line");
    }

    #[test]
    fn ack_preview_flattens_newlines_and_truncates_at_80() {
        let short = "one\ntwo\tthree";
        assert_eq!(ack_preview(short), "one two three");
        let long: String = std::iter::repeat_n('a', 200).collect();
        let preview = ack_preview(&long);
        assert_eq!(preview.chars().count(), 81, "80 chars + the ellipsis");
        assert!(preview.ends_with('…'));
        let exact: String = std::iter::repeat_n('b', 80).collect();
        assert_eq!(ack_preview(&exact), exact, "exactly 80 chars: no ellipsis");
    }

    /// Control bytes other than the flattened \n\r\t (ESC included) are
    /// dropped from the ack preview: a pasted payload must not be able to
    /// drive the terminal through chela's own ack line.
    #[test]
    fn ack_preview_drops_control_bytes() {
        assert_eq!(ack_preview("a\x1b[200~b\x7fc"), "a[200~bc");
        assert_eq!(ack_preview("\x1b]0;evil\x07"), "]0;evil");
    }

    // --- route_line /steer arms (review R1 decision table) ---------------------

    /// A `/steer <text>` while a turn runs goes into the steering inbox —
    /// nothing on the channel, queue depth untouched.
    #[test]
    fn steer_while_busy_offers_to_the_inbox() {
        let token = CancellationToken::new();
        let running = AtomicBool::new(true);
        let steering = SteeringInbox::default();
        steering.open(); // the REPL opens the inbox right before a turn runs
        let (sender, receiver) = mpsc::channel();
        let queue = InputQueue::new(true, None);
        assert!(route_line(
            "/steer fix it",
            &sender,
            &token,
            &running,
            &steering,
            true,
            &queue,
            None
        ));
        assert!(
            receiver_has_no_lines(&receiver),
            "a busy steer must not become a prompt"
        );
        assert_eq!(queue.depth(), 0, "a steer does not count as queued");
    }

    /// chela#876 review R2: a multi-line paste starting `/steer ` is a
    /// prompt, not steering — while busy it queues like any other paste,
    /// never offered to the steering inbox.
    #[test]
    fn multi_line_steer_prefixed_paste_is_a_prompt_not_a_steer() {
        let token = CancellationToken::new();
        let running = AtomicBool::new(true);
        let steering = SteeringInbox::default();
        steering.open();
        let (sender, receiver) = mpsc::channel();
        let queue = InputQueue::new(true, None);
        assert!(route_line(
            "/steer fix it\nand also this",
            &sender,
            &token,
            &running,
            &steering,
            true,
            &queue,
            None
        ));
        match receiver.try_recv() {
            Ok(PlainInput::Line(text)) => {
                assert_eq!(text, "/steer fix it\nand also this")
            }
            Ok(_) => panic!("expected the paste as a queued prompt, got a different PlainInput"),
            Err(error) => panic!("channel error: {error:?}"),
        }
        assert_eq!(
            queue.depth(),
            1,
            "the paste queues like any other busy line"
        );
    }

    /// A `/steer <text>` while idle is sent as an ordinary prompt (chela#839
    /// B6) and, as a channel send, counts as one waiting line (UX6 B35).
    #[test]
    fn steer_while_idle_is_sent_as_prompt_and_counts_once() {
        let token = CancellationToken::new();
        let idle = AtomicBool::new(false);
        let steering = SteeringInbox::default();
        let (sender, receiver) = mpsc::channel();
        let queue = InputQueue::new(true, None);
        assert!(route_line(
            "/steer fix it",
            &sender,
            &token,
            &idle,
            &steering,
            true,
            &queue,
            None
        ));
        match receiver.try_recv() {
            Ok(PlainInput::Line(text)) => assert_eq!(text, "fix it"),
            Ok(_) => panic!("expected the steer text as a prompt, got a different PlainInput"),
            Err(error) => panic!("channel error: {error:?}"),
        }
        assert_eq!(
            queue.depth(),
            1,
            "an idle steer sent as a prompt waits once"
        );
    }

    /// A bare `/steer` on a piped session (ack=false, chela#839 review R1)
    /// flows through as an ordinary prompt instead of being dropped.
    #[test]
    fn bare_steer_without_stderr_flows_through_as_prompt() {
        let token = CancellationToken::new();
        let idle = AtomicBool::new(false);
        let steering = SteeringInbox::default();
        let (sender, receiver) = mpsc::channel();
        let queue = InputQueue::new(true, None);
        assert!(route_line(
            "/steer", &sender, &token, &idle, &steering, false, &queue, None
        ));
        match receiver.try_recv() {
            Ok(PlainInput::Line(text)) => assert_eq!(text, "/steer"),
            Ok(_) => panic!("expected the bare /steer as a prompt, got a different PlainInput"),
            Err(error) => panic!("channel error: {error:?}"),
        }
    }

    /// A busy line with ack=false (piped) still counts as waiting — the depth
    /// is not stderr-gated, only the ack is; a pipe keeps no previews.
    #[test]
    fn busy_line_without_stderr_still_counts_queued() {
        let token = CancellationToken::new();
        let running = AtomicBool::new(true);
        let steering = SteeringInbox::default();
        let (sender, receiver) = mpsc::channel();
        let queue = InputQueue::new(true, None);
        assert!(route_line(
            "hello", &sender, &token, &running, &steering, false, &queue, None
        ));
        assert_eq!(queue.depth(), 1);
        assert!(matches!(receiver.try_recv(), Ok(PlainInput::Line(_))));
    }

    // --- chela#1011 UX6: InputQueue and `/queue` --------------------------------

    fn route_plain(
        text: &str,
        running: bool,
        ack: bool,
        queue: &InputQueue,
        sender: &mpsc::Sender<PlainInput>,
        steering: &SteeringInbox,
    ) -> bool {
        route_line(
            text,
            sender,
            &CancellationToken::new(),
            &AtomicBool::new(running),
            steering,
            ack,
            queue,
            None,
        )
    }

    /// T25 (B25): an empty queue lists `queue empty`; an idle `/queue` on a
    /// tty sends nothing.
    #[test]
    fn idle_queue_command_lists_empty_and_sends_nothing() {
        let (sender, receiver) = mpsc::channel();
        let steering = SteeringInbox::default();
        let queue = InputQueue::new(true, None);
        assert_eq!(queue_list_lines(&queue), vec!["chela: queue empty"]);
        assert!(route_plain(
            "/queue", false, true, &queue, &sender, &steering
        ));
        assert!(receiver_has_no_lines(&receiver));
        assert_eq!(queue.depth(), 0);
    }

    /// T28 (B28, AC2): with 12 waiting, `/queue` lists 10 previews in arrival
    /// order and `+2 more`; it is never sent and the depth stays 12.
    #[test]
    fn queue_command_lists_ten_previews_in_order_and_the_rest() {
        let (sender, receiver) = mpsc::channel();
        let steering = SteeringInbox::default();
        let queue = InputQueue::new(true, None);
        for n in 1..=12 {
            assert!(route_plain(
                &format!("line {n}"),
                true,
                true,
                &queue,
                &sender,
                &steering
            ));
        }
        for _ in 0..12 {
            assert!(matches!(receiver.try_recv(), Ok(PlainInput::Line(_))));
        }
        assert!(route_plain(
            "/queue", true, true, &queue, &sender, &steering
        ));
        assert!(receiver_has_no_lines(&receiver), "/queue is never sent");
        assert_eq!(queue.depth(), 12);
        let mut expected = vec!["chela: queued (12):".to_string()];
        expected.extend((1..=10).map(|n| format!("  {n}. line {n}")));
        expected.push("  +2 more".to_string());
        assert_eq!(queue_list_lines(&queue), expected);
    }

    /// An empty preview (a busy blank line) is listed as `(blank)`.
    #[test]
    fn queue_list_shows_a_blank_line_as_blank() {
        let (sender, _receiver) = mpsc::channel();
        let steering = SteeringInbox::default();
        let queue = InputQueue::new(true, None);
        assert!(route_plain("", true, true, &queue, &sender, &steering));
        assert_eq!(
            queue_list_lines(&queue),
            vec!["chela: queued (1):", "  1. (blank)"]
        );
    }

    /// T29 (B29, AC3): on a pipe (`ack == false`) `/queue` reaches the
    /// channel unchanged, as on the base, and counts as one waiting line.
    #[test]
    fn queue_command_on_a_pipe_is_an_ordinary_line() {
        let (sender, receiver) = mpsc::channel();
        let steering = SteeringInbox::default();
        let queue = InputQueue::new(false, None);
        assert!(route_plain(
            "/queue", true, false, &queue, &sender, &steering
        ));
        assert!(matches!(receiver.try_recv(), Ok(PlainInput::Line(t)) if t == "/queue"));
        assert_eq!(queue.depth(), 1);
        assert_eq!(
            queue.previews(10),
            (Vec::new(), 1),
            "a pipe keeps no previews"
        );
    }

    /// T29c (C2, R1 Important): stdin piped, stderr a tty: `/queue` is a Line.
    #[test]
    fn queue_command_with_piped_stdin_and_tty_stderr_is_an_ordinary_line() {
        let (sender, receiver) = mpsc::channel();
        let steering = SteeringInbox::default();
        let queue = InputQueue::new(false, None);
        // ack == true: stderr is a terminal; `keep_previews == false`: stdin is not.
        assert!(route_plain(
            "/queue", true, true, &queue, &sender, &steering
        ));
        assert!(matches!(receiver.try_recv(), Ok(PlainInput::Line(t)) if t == "/queue"));
        assert_eq!(queue.depth(), 1);
    }

    /// T29b (B29, AC3): with `InputEvents` present `/queue` is sent as a Line
    /// even on a tty, and the event rows are the base rows.
    #[test]
    fn queue_command_with_input_events_is_sent_and_events_unchanged() {
        let (kit, receiver, sink) = kit();
        assert!(route("/queue", true, true, &kit));
        assert!(matches!(receiver.try_recv(), Ok(PlainInput::Line(t)) if t == "/queue"));
        assert_eq!(emitted(&sink), vec![row("input_received", 1, "queue", 1)]);
    }

    /// T30 (B30, AC4): STOP with lines waiting keeps the queue and its depth.
    #[test]
    fn stop_keeps_the_queue_depth() {
        let (sender, receiver) = mpsc::channel();
        let steering = SteeringInbox::default();
        let queue = InputQueue::new(true, None);
        for text in ["a", "b"] {
            assert!(route_plain(text, true, true, &queue, &sender, &steering));
        }
        assert!(route_plain("STOP", true, true, &queue, &sender, &steering));
        assert_eq!(queue.depth(), 2);
        for _ in 0..2 {
            assert!(matches!(receiver.try_recv(), Ok(PlainInput::Line(_))));
        }
        assert!(receiver_has_no_lines(&receiver), "STOP is not sent");
    }

    /// T32 (B32, AC6): a multi-line paste while busy is one waiting item with
    /// one preview, flattened to one line.
    #[test]
    fn multi_line_paste_is_one_queued_item() {
        let (sender, _receiver) = mpsc::channel();
        let steering = SteeringInbox::default();
        let queue = InputQueue::new(true, None);
        assert!(route_plain(
            "first\nsecond\nthird",
            true,
            true,
            &queue,
            &sender,
            &steering
        ));
        assert_eq!(queue.depth(), 1);
        let expected = (vec!["first second third".to_string()], 1);
        assert_eq!(queue.previews(10), expected);
    }

    /// T33 (B33, AC4): a failed send (REPL gone) rolls the depth and preview
    /// back and tells the reader to exit.
    #[test]
    fn failed_send_rolls_the_queue_back() {
        let (sender, receiver) = mpsc::channel();
        drop(receiver);
        let steering = SteeringInbox::default();
        let queue = InputQueue::new(true, None);
        assert!(!route_plain(
            "hello", true, true, &queue, &sender, &steering
        ));
        assert_eq!(queue.depth(), 0);
        assert_eq!(queue.previews(10), (Vec::new(), 0));
    }

    /// T35 (B35, AC4): an idle `/steer <text>` and a bare `/steer` on a pipe
    /// are channel sends, so each counts once.
    #[test]
    fn steer_sends_count_once() {
        let (sender, receiver) = mpsc::channel();
        let steering = SteeringInbox::default();
        let queue = InputQueue::new(true, None);
        assert!(route_plain(
            "/steer hello",
            false,
            true,
            &queue,
            &sender,
            &steering
        ));
        assert_eq!(queue.depth(), 1);
        let pipe = InputQueue::new(false, None);
        assert!(route_plain(
            "/steer", false, false, &pipe, &sender, &steering
        ));
        assert_eq!(pipe.depth(), 1);
        assert!(matches!(receiver.try_recv(), Ok(PlainInput::Line(t)) if t == "hello"));
        assert!(matches!(receiver.try_recv(), Ok(PlainInput::Line(t)) if t == "/steer"));
        let refused = InputQueue::new(true, None);
        assert!(route_plain(
            "/steer", true, true, &refused, &sender, &steering
        ));
        assert_eq!(refused.depth(), 0, "a refused bare /steer is not sent");
    }

    /// T36 (B36): the depth only moves on a send or a take — a leftover steer
    /// taken as the next prompt never entered the channel and calls nothing.
    #[test]
    fn depth_moves_only_on_send_and_take() {
        let queue = InputQueue::new(true, None);
        assert_eq!(queue.push("a"), 1);
        assert_eq!(queue.push("b"), 2);
        queue.pop_front();
        assert_eq!(queue.previews(10), (vec!["b".to_string()], 1));
        queue.pop_front();
        queue.pop_front();
        assert_eq!(queue.depth(), 0, "a take never wraps");
    }

    // --- tty control (case 10, writer abstraction) ------------------------------

    /// chela#1438 (I1): a stalled stderr cannot hold the forced-exit restore past its bound.
    #[test]
    fn restore_write_to_a_stalled_stderr_returns_within_the_bound() {
        let started = Instant::now();
        let completed = restore_sequence_bounded(
            StalledWriter(Duration::from_secs(3)),
            Duration::from_millis(100),
        );
        assert!(!completed);
        assert!(
            started.elapsed() < Duration::from_millis(400),
            "took {:?}",
            started.elapsed()
        );
        assert!(restore_sequence_bounded(
            Vec::new(),
            Duration::from_millis(200)
        ));
    }

    /// Test support: the bounded writers of this thread go to a sink, and the tty state is
    /// reset when the test ends, panic included.
    struct TtyFixture;

    impl TtyFixture {
        fn new() -> Self {
            quiet_stderr();
            test_reset_tty();
            Self
        }
    }

    impl Drop for TtyFixture {
        fn drop(&mut self) {
            chela_policy::bounded_stderr::set_stderr_for_tests(None);
            test_reset_tty();
        }
    }

    fn quiet_stderr() {
        chela_policy::bounded_stderr::set_stderr_for_tests(Some(std::rc::Rc::new(|| {
            Box::new(std::io::sink())
        })));
    }

    /// chela#1444 M4, chela#61 item 7: the first restore is paused inside its apply (state
    /// published as RESTORING through the real path); a forced restore that finds it still
    /// applies the saved termios itself, from the known snapshot, and leaves the first
    /// restore's state alone.
    #[test]
    fn a_forced_restore_that_finds_restoring_still_applies_its_own_tcsetattr() {
        let _lock = tty_test_lock();
        let _tty = TtyFixture::new();
        test_seed_tty(0o17);
        let (in_apply, applying) = mpsc::channel();
        let (release, released) = mpsc::channel::<()>();
        let first = std::thread::spawn(move || {
            quiet_stderr();
            restore_tty_with(
                &|_| {
                    let _ = in_apply.send(());
                    let _ = released.recv_timeout(Duration::from_secs(5));
                    true
                },
                false,
            );
        });
        applying
            .recv_timeout(Duration::from_secs(2))
            .expect("the first restore reached its apply");
        let calls = std::cell::Cell::new(0);
        let seen = std::cell::Cell::new(None);
        restore_tty_with(
            &|t| {
                calls.set(calls.get() + 1);
                seen.set(Some(t.c_lflag));
                true
            },
            true,
        );
        let state = TTY_STATE.load(Ordering::SeqCst);
        drop(release);
        first.join().expect("first restore");
        assert_eq!(calls.get(), 1, "the second restorer must apply its own");
        assert_eq!(seen.get(), Some(0o17), "from the known snapshot");
        assert_eq!(
            state, TTY_RESTORING,
            "the first restore's state is untouched"
        );
        assert_eq!(
            TTY_STATE.load(Ordering::SeqCst),
            TTY_RESTORED,
            "the first restore publishes once its apply returns"
        );
    }

    /// chela#60 M2: a failed escape write reports through the same (caller-resolved,
    /// bounded) writer, not the real stderr.
    #[test]
    fn restore_escape_error_goes_to_the_bounded_writer() {
        struct FailsEscape(Arc<Mutex<Vec<u8>>>);
        impl Write for FailsEscape {
            fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
                if buf.starts_with(b"\x1b[") {
                    return Err(std::io::Error::other("wedged"));
                }
                self.0.lock().unwrap().extend_from_slice(buf);
                Ok(buf.len())
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }
        let seen = Arc::new(Mutex::new(Vec::new()));
        assert!(restore_sequence_bounded(
            FailsEscape(Arc::clone(&seen)),
            Duration::from_millis(500)
        ));
        let text = String::from_utf8_lossy(&seen.lock().unwrap()).into_owned();
        assert!(
            text.contains("chela: could not restore bracketed-paste mode (wedged)"),
            "the writer never saw the error line: {text:?}"
        );
    }

    /// chela#60 item 4: a turn that starts or ends after the restore never touches termios;
    /// one on an owned tty does.
    #[test]
    fn busy_echo_after_restore_does_not_touch_termios() {
        let _lock = tty_test_lock();
        let _tty = TtyFixture::new();
        let sets = || FAKE_TTY.with(std::cell::Cell::get);
        FAKE_TTY.with(|f| f.set(Some(0)));
        TTY_STATE.store(TTY_RESTORED, Ordering::SeqCst);
        drop(BusyEcho::begin());
        let after_restore = sets();
        TTY_STATE.store(TTY_OWNED, Ordering::SeqCst);
        let echo = BusyEcho::begin();
        let owned = sets();
        TTY_STATE.store(TTY_RESTORED, Ordering::SeqCst);
        drop(echo);
        let ended = sets();
        FAKE_TTY.with(|f| f.set(None));
        assert_eq!(
            after_restore,
            Some(0),
            "a turn after the restore changed termios"
        );
        assert_eq!(owned, Some(1), "a turn on an owned tty clears echo");
        assert_eq!(
            ended,
            Some(1),
            "a turn ending after the restore changed termios"
        );
    }

    /// chela#60 item 4: a failed apply is not published as RESTORED; the next restorer
    /// retries from the saved copy and publishes RESTORED.
    #[test]
    fn failed_apply_is_retryable_by_next_restorer() {
        let _lock = tty_test_lock();
        let _tty = TtyFixture::new();
        test_seed_tty(0o17);
        restore_tty_with(&|_| false, false);
        let after_failure = TTY_STATE.load(Ordering::SeqCst);
        let applied = std::cell::Cell::new(None);
        restore_tty_with(
            &|t| {
                applied.set(Some(t.c_lflag));
                true
            },
            false,
        );
        assert_eq!(after_failure, TTY_RESTORE_FAILED);
        assert_eq!(applied.get(), Some(0o17), "the next restorer retried");
        assert_eq!(TTY_STATE.load(Ordering::SeqCst), TTY_RESTORED);
    }

    /// chela#60 item 4: a restore racing the claim (inside its tcsetattr) either finds the
    /// terminal untouched or waits for OWNED and restores it; it never sees a changed
    /// terminal still NOT_OWNED and skips the restore.
    #[test]
    fn enable_publishes_owned_atomically_with_tcsetattr() {
        let _lock = tty_test_lock();
        let _tty = TtyFixture::new();
        // SAFETY: a zeroed termios is a plain value; nothing applies it to a real tty.
        let mut saved: libc::termios = unsafe { std::mem::zeroed() };
        saved.c_lflag = 0o17;
        let (in_apply, applying) = mpsc::channel::<()>();
        let restorer = std::thread::spawn(move || {
            applying.recv().expect("the claim reached its tcsetattr");
            quiet_stderr();
            let restored = std::cell::Cell::new(None);
            restore_tty_with(
                &|t| {
                    restored.set(Some(t.c_lflag));
                    true
                },
                false,
            );
            restored.get()
        });
        let claimed = claim_tty(saved, &|_| {
            let _ = in_apply.send(());
            std::thread::sleep(Duration::from_millis(80));
            true
        });
        let restored = restorer.join().expect("restorer");
        assert!(claimed);
        assert_eq!(
            (restored, TTY_STATE.load(Ordering::SeqCst)),
            (Some(0o17), TTY_RESTORED),
            "the racing restore skipped a terminal the claim had already changed"
        );
    }

    /// chela#60 item 4: a forced restore never waits on another thread's termios change
    /// past its ~100 ms budget; it still applies the saved termios.
    #[test]
    fn forced_restore_does_not_wait_on_a_held_tty_lock() {
        let _lock = tty_test_lock();
        let _tty = TtyFixture::new();
        test_seed_tty(0o17);
        let (held, holding) = mpsc::channel();
        let (release, released) = mpsc::channel::<()>();
        let holder = std::thread::spawn(move || {
            let _guard = TTY_LOCK.lock().unwrap();
            let _ = held.send(());
            let _ = released.recv_timeout(Duration::from_secs(5));
        });
        holding.recv().expect("the holder took TTY_LOCK");
        let applied = std::cell::Cell::new(None);
        let started = Instant::now();
        restore_tty_with(
            &|t| {
                applied.set(Some(t.c_lflag));
                true
            },
            true,
        );
        let elapsed = started.elapsed();
        drop(release);
        holder.join().expect("holder");
        // ~100 ms by design; the margin is for a loaded host.
        assert!(
            elapsed < Duration::from_millis(250),
            "the forced restore waited {elapsed:?} on a held TTY_LOCK"
        );
        assert_eq!(
            applied.get(),
            Some(0o17),
            "it still applied the saved termios"
        );
    }

    /// Test support: records every write, then stalls (zero stall = a plain recorder).
    #[derive(Clone)]
    struct Recorder(Arc<Mutex<Vec<u8>>>, Duration);

    impl Write for Recorder {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(buf);
            std::thread::sleep(self.1);
            Ok(buf.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    impl Recorder {
        fn install(stall: Duration) -> Self {
            let me = Self(Arc::default(), stall);
            let factory = me.clone();
            chela_policy::bounded_stderr::set_stderr_for_tests(Some(std::rc::Rc::new(move || {
                Box::new(factory.clone())
            })));
            me
        }
        fn text(&self) -> String {
            String::from_utf8_lossy(&self.0.lock().unwrap()).into_owned()
        }
    }

    /// chela#80 item 7: a forced restore that cannot take TTY_LOCK in time still applies the
    /// saved termios, and now says so on the bounded writer; one that gets the lock is silent.
    #[test]
    fn forced_restore_without_the_tty_lock_reports_it() {
        let _lock = tty_test_lock();
        let _tty = TtyFixture::new();
        let line = "chela: terminal restore ran without the tty lock";
        test_seed_tty(0o17);
        let recorder = Recorder::install(Duration::ZERO);
        let hold = test_hold_tty_lock();
        let applied = std::cell::Cell::new(false);
        restore_tty_with(
            &|_| {
                applied.set(true);
                true
            },
            true,
        );
        drop(hold);
        assert!(applied.get(), "it still applied the saved termios");
        assert!(
            recorder.text().contains(line),
            "the bounded writer never saw the report: {:?}",
            recorder.text()
        );
        test_seed_tty(0o17);
        let quiet = Recorder::install(Duration::ZERO);
        restore_tty_with(&|_| true, true);
        assert!(
            !quiet.text().contains(line),
            "a restore that held the lock must not report: {:?}",
            quiet.text()
        );
    }

    /// chela#80 item 5: the enable sequence goes through the caller-resolved bounded writer.
    #[test]
    fn enable_paste_mode_writes_through_the_bounded_writer() {
        let _lock = tty_test_lock();
        let _tty = TtyFixture::new();
        let recorder = Recorder::install(Duration::ZERO);
        FAKE_TTY.with(|f| f.set(Some(0)));
        let enabled = enable_paste_mode();
        FAKE_TTY.with(|f| f.set(None));
        assert!(enabled.is_ok());
        assert!(
            recorder.text().contains("\x1b[?2004h"),
            "the bounded writer never saw the enable sequence: {:?}",
            recorder.text()
        );
    }

    /// chela#80 item 5: a stalled terminal cannot hold startup past the bound, and the
    /// failure is reported on the bounded writer.
    #[test]
    fn enable_paste_mode_on_a_stalled_terminal_returns_within_the_bound() {
        let _lock = tty_test_lock();
        let _tty = TtyFixture::new();
        let recorder = Recorder::install(Duration::from_secs(3));
        FAKE_TTY.with(|f| f.set(Some(0)));
        let started = Instant::now();
        let enabled = enable_paste_mode();
        let elapsed = started.elapsed();
        FAKE_TTY.with(|f| f.set(None));
        assert!(enabled.is_ok(), "a stalled enable must not fail startup");
        assert!(
            elapsed < Duration::from_millis(800),
            "enable took {elapsed:?} on a stalled terminal"
        );
        assert!(
            recorder
                .text()
                .contains("chela: bracketed paste could not be enabled"),
            "the bounded writer never saw the report: {:?}",
            recorder.text()
        );
    }

    /// The restore sequence is the exact mode-2004-off bytes.
    #[test]
    fn tty_sequences_are_the_exact_2004h_and_2004l_bytes() {
        let mut buf = Vec::new();
        write_restore_sequence(&mut buf).expect("write to a Vec cannot fail");
        assert_eq!(buf, b"\x1b[?2004l");
        let mut buf = Vec::new();
        write_enable_sequence(&mut buf).expect("write to a Vec cannot fail");
        assert_eq!(buf, b"\x1b[?2004h");
    }

    /// On a non-tty stdin (what the test harness gives fd 0) enable and
    /// restore are no-ops that neither panic nor claim ownership.
    #[test]
    fn enable_and_restore_are_noops_without_a_tty() {
        let _lock = tty_test_lock();
        // The test process's fd 0 is typically not a tty under cargo test;
        // guard the assertion so a tty-run test session still passes.
        if !stdin_is_tty() {
            enable_paste_mode().expect("non-tty enable is a no-op");
            assert!(
                !tty_mode_owned(),
                "a non-tty enable must not claim tty ownership"
            );
            restore_tty_best_effort();
        }
    }

    // --- chela#839 tables (pre-existing, kept green) --------------------------

    #[test]
    fn only_exact_trimmed_stop_or_slash_stop_counts() {
        for (word, stop) in [
            ("STOP", true),
            ("/stop", true),
            ("  STOP  ", true),
            ("\t/stop\n", true),
            ("stop", false),
            ("Stop", false),
            ("please stop the server", false),
            ("STOP NOW", false),
            ("/stopnow", false),
            ("", false),
        ] {
            assert_eq!(is_stop_word(word.trim()), stop, "{word:?}");
        }
    }

    /// chela#839 AC-4 (B6, B7, B11): the /steer parse table next to the
    /// stop-word table — payload trimmed, prefix match only.
    #[test]
    fn steer_parse_table() {
        // (raw, Some(payload) when it is a /steer line)
        for (word, steer) in [
            ("/steer", Some(String::new())),
            ("  /steer  ", Some(String::new())),
            ("/steer fix X", Some("fix X".to_string())),
            ("  /steer   fix X  ", Some("fix X".to_string())),
            ("/steer ", Some(String::new())),
            ("/steering", None::<String>),
            ("/steerx", None),
            ("/steerx y", None),
            ("/steerextra", None),
            ("/stop", None),
            ("stop", None),
            ("", None),
        ] {
            assert_eq!(steer_text(word.trim()), steer, "{word:?}");
        }
    }

    /// A steer whose line carries a control or invisible character is refused with a
    /// notice naming it, never sent as a steer or an ordinary prompt. Only a line that
    /// is `/steer` once the invisible characters are gone is refused.
    #[test]
    fn steer_with_control_or_invisible_is_refused_naming_the_character() {
        for (line, name) in [
            ("/steer\x07fix", "U+0007"),
            ("/steer \x07fix", "U+0007"),
            ("\u{200B}/steer fix", "U+200B zero width space"),
            ("/steer\u{200B} fix", "U+200B zero width space"),
        ] {
            let token = CancellationToken::new();
            let running = AtomicBool::new(true);
            let steering = SteeringInbox::default();
            steering.open();
            let (sender, receiver) = mpsc::channel();
            let queue = InputQueue::new(true, None);
            let seen = Arc::new(Mutex::new(Vec::new()));
            let log = Arc::clone(&seen);
            queue.set_on_note(Box::new(move |note| {
                log.lock()
                    .expect("log")
                    .push(note.unwrap_or("<left prompt>").to_string());
                true
            }));
            assert!(
                route_line(line, &sender, &token, &running, &steering, true, &queue, None),
                "{line:?}"
            );
            assert!(receiver.try_recv().is_err(), "{line:?} was sent to chela");
            let notes = seen.lock().expect("log").clone();
            assert!(
                notes.iter().any(|note| note.contains(name)),
                "{line:?}: {notes:?}"
            );
            assert!(!steering
                .close()
                .iter()
                .any(|s| s.contains('\u{7}') || s.contains('\u{200B}')));
        }
        // With the invisible character gone this is `/steerfix`, not a steer line.
        let token = CancellationToken::new();
        let idle = AtomicBool::new(false);
        let steering = SteeringInbox::default();
        let (sender, receiver) = mpsc::channel();
        let queue = InputQueue::new(true, None);
        let line = "/steer\u{200B}fix";
        assert!(route_line(
            line, &sender, &token, &idle, &steering, true, &queue, None
        ));
        assert!(matches!(
            receiver.try_recv(),
            Ok(PlainInput::Line(text)) if text == line
        ));
    }

    // --- chela#1013 input events ----------------------------------------------

    #[derive(Clone, Default)]
    struct Capture(Arc<Mutex<Vec<u8>>>);
    impl Write for Capture {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(buf);
            Ok(buf.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    fn capture_events() -> (Capture, InputEvents) {
        let sink = Capture::default();
        let events = InputEvents::new(StreamEmitter::new(Box::new(sink.clone()), "t"));
        events.start();
        (sink, events)
    }

    /// Lines routed before `process_start` are held, then written in order.
    #[test]
    fn input_events_wait_for_start() {
        let sink = Capture::default();
        let events = InputEvents::new(StreamEmitter::new(Box::new(sink.clone()), "t"));
        let (sender, _receiver) = mpsc::channel();
        assert!(events.send(
            &sender,
            events.next_seq(),
            "a".into(),
            InputDisposition::Queue
        ));
        events.received(events.next_seq(), InputDisposition::Stop);
        assert!(emitted(&sink).is_empty(), "nothing before process_start");
        events.start();
        assert_eq!(
            emitted(&sink),
            vec![
                row("input_received", 1, "queue", 1),
                row("input_received", 2, "stop", 1)
            ]
        );
    }

    /// `(type, seq, disposition or kind, waiting)` per captured event.
    fn emitted(sink: &Capture) -> Vec<(String, u64, String, u64)> {
        String::from_utf8(sink.0.lock().unwrap().clone())
            .unwrap()
            .lines()
            .map(|line| {
                let v: serde_json::Value = serde_json::from_str(line).expect("json");
                let what = v.get("disposition").or_else(|| v.get("kind"));
                (
                    v["type"].as_str().unwrap().to_string(),
                    v["input_seq"].as_u64().unwrap(),
                    what.and_then(|w| w.as_str()).unwrap().to_string(),
                    v["waiting"].as_u64().unwrap(),
                )
            })
            .collect()
    }

    fn route(text: &str, running: bool, ack: bool, kit: &RouteKit) -> bool {
        let queue = InputQueue::new(true, None);
        route_line(
            text,
            &kit.sender,
            &kit.token,
            &AtomicBool::new(running),
            &kit.steering,
            ack,
            &queue,
            Some(&kit.events),
        )
    }

    struct RouteKit {
        sender: mpsc::Sender<PlainInput>,
        token: CancellationToken,
        steering: SteeringInbox,
        events: InputEvents,
    }

    fn kit() -> (RouteKit, Receiver<PlainInput>, Capture) {
        let (sender, receiver) = mpsc::channel();
        let (sink, events) = capture_events();
        let kit = RouteKit {
            sender,
            token: CancellationToken::new(),
            steering: SteeringInbox::default(),
            events,
        };
        (kit, receiver, sink)
    }

    fn row(kind: &str, seq: u64, what: &str, waiting: u64) -> (String, u64, String, u64) {
        (kind.to_string(), seq, what.to_string(), waiting)
    }

    /// G-P1 (BUX-1 §5.2): `/queue` with 12 waiting lists 10 previews and `+2 more`.
    /// The listing does not depend on the terminal size; one file per size anyway.
    #[test]
    fn g_p1_queue_list() {
        let queue = InputQueue::new(true, None);
        for i in 1..=12 {
            queue.push(&format!("queued line number {i} with some text to preview"));
        }
        let lines = queue_list_lines(&queue);
        assert_eq!(lines.len(), 12, "header, 10 previews, +2 more: {lines:?}");
        assert!(
            lines.last().is_some_and(|l| l.contains("+2 more")),
            "{lines:?}"
        );
        for size in ["80x24", "120x40"] {
            crate::tests::bux_golden::assert_golden(
                &format!("queue-list.{size}.txt"),
                &lines.join("\n"),
            );
        }
    }

    /// chela#1078 M2: the change hook fires once per push and once per pop, and never
    /// while the previews lock is held.
    #[test]
    fn queue_change_hook_fires_per_step_outside_the_lock() {
        let queue = Arc::new(InputQueue::new(true, None));
        let fired = Arc::new(AtomicUsize::new(0));
        let (q, f) = (Arc::clone(&queue), Arc::clone(&fired));
        queue.set_on_change(Box::new(move || {
            assert!(q.previews.try_lock().is_ok(), "hook runs outside the lock");
            f.fetch_add(1, Ordering::SeqCst);
        }));
        queue.push("a");
        queue.push("b");
        assert_eq!(fired.load(Ordering::SeqCst), 2);
        queue.pop_front();
        assert_eq!(fired.load(Ordering::SeqCst), 3);
    }

    /// chela#1078 M3: the ack reads the depth after the send, so a line the REPL took
    /// in between is not counted; at 0 no number is shown.
    #[test]
    fn queued_ack_reads_the_live_depth() {
        let queue = InputQueue::new(true, None);
        queue.push("first");
        queue.push("second");
        assert_eq!(queued_ack(&queue, "second"), "chela: queued (2): second");
        queue.pop_front();
        queue.pop_front();
        assert_eq!(queued_ack(&queue, "second"), "chela: queued: second");
        assert_eq!(queued_ack(&queue, "  "), "chela: queued");
    }

    /// chela#1345: the queued ack, STOP and steer notes go through the note hook (the
    /// renderer prints them above the pinned block); a refused note falls back to stderr.
    #[test]
    fn stdin_notes_go_through_the_note_hook() {
        let token = CancellationToken::new();
        let running = AtomicBool::new(true);
        let steering = SteeringInbox::default();
        let (sender, _receiver) = mpsc::channel();
        let queue = InputQueue::new(true, None);
        let seen = Arc::new(Mutex::new(Vec::new()));
        let log = Arc::clone(&seen);
        queue.set_on_note(Box::new(move |note| {
            log.lock()
                .expect("log")
                .push(note.unwrap_or("<left prompt>").to_string());
            true
        }));
        for line in ["second", "/steer go left", "STOP"] {
            assert!(route_line(
                line, &sender, &token, &running, &steering, true, &queue, None
            ));
        }
        running.store(false, Ordering::SeqCst);
        assert!(route_line(
            "idle", &sender, &token, &running, &steering, true, &queue, None
        ));
        let seen = seen.lock().expect("log").clone();
        assert_eq!(
            seen.len(),
            3,
            "dispatch never marks the prompt left: {seen:?}"
        );
        assert_eq!(seen[0], "chela: queued (1): second");
        assert!(seen[1].starts_with("chela: "), "{seen:?}");
        assert_eq!(seen[2], "chela: STOP received — cancelling turn");
    }

    /// chela#1349: `/exit` while a turn runs never enqueues; it records the request and
    /// wakes the REPL (Eof) so nothing still queued is dispatched.
    #[test]
    fn exit_while_busy_records_the_request_without_enqueuing() {
        let token = CancellationToken::new();
        let running = AtomicBool::new(true);
        let steering = SteeringInbox::default();
        let (sender, receiver) = mpsc::channel();
        let queue = InputQueue::new(true, None);
        assert!(route_line(
            "/exit", &sender, &token, &running, &steering, true, &queue, None
        ));
        assert!(queue.exit_requested());
        assert_eq!(queue.depth(), 0, "the /exit line was not enqueued");
        assert!(
            matches!(receiver.try_recv(), Ok(PlainInput::Eof)),
            "the REPL must be woken"
        );
        assert!(receiver.try_recv().is_err(), "nothing else was sent");
    }

    /// chela#1349: `/quit` is the same alias, and `/exit` at an idle prompt still goes
    /// through the normal queue (immediate exit, unchanged).
    #[test]
    fn exit_alias_and_idle_exit_are_unchanged() {
        let token = CancellationToken::new();
        let steering = SteeringInbox::default();
        let busy = AtomicBool::new(true);
        let queue = InputQueue::new(true, None);
        let (sender, _receiver) = mpsc::channel();
        assert!(route_line(
            "/quit", &sender, &token, &busy, &steering, true, &queue, None
        ));
        assert!(queue.exit_requested());
        let (sender, receiver) = mpsc::channel();
        let idle = AtomicBool::new(false);
        let queue = InputQueue::new(true, None);
        assert!(route_line(
            "/exit", &sender, &token, &idle, &steering, true, &queue, None
        ));
        assert!(!queue.exit_requested(), "an idle /exit is an ordinary line");
        assert_eq!(queue.depth(), 1);
        assert!(matches!(receiver.try_recv(), Ok(PlainInput::Line(_))));
    }

    /// chela#1345: the reader's paste idle-timeout warning reaches the note hook, not
    /// raw stderr (so it lands above the pinned block).
    #[test]
    fn paste_warnings_go_through_the_note_hook() {
        let seen = Arc::new(Mutex::new(Vec::new()));
        let log = Arc::clone(&seen);
        let note = move |line: &str| log.lock().expect("log").push(line.to_string());
        let mut tty = discarding_paste();
        SCRIPT.with(|s| *s.borrow_mut() = Some(vec![None].into()));
        let mut line = String::new();
        let read = tty.read_line(&mut line, &|| {}, &|_| {}, &note);
        SCRIPT.with(|s| *s.borrow_mut() = None);
        assert!(read.is_ok());
        let seen = seen.lock().expect("log").clone();
        assert_eq!(seen.len(), 1, "{seen:?}");
        assert!(seen[0].contains("paste end marker not seen"), "{seen:?}");
    }

    /// chela#1345: the discard/recovery notice goes through the hook too.
    #[test]
    fn discarded_line_notice_goes_through_the_note_hook() {
        let seen = Arc::new(Mutex::new(Vec::new()));
        let log = Arc::clone(&seen);
        let note = move |line: &str| log.lock().expect("log").push(line.to_string());
        let mut tty = TtyLine {
            discarding: true,
            ..TtyLine::default()
        };
        SCRIPT.with(|s| *s.borrow_mut() = Some(vec![Some(b'x'), Some(b'\n')].into()));
        let mut line = String::new();
        let _ = tty.read_line(&mut line, &|| {}, &|_| {}, &note);
        SCRIPT.with(|s| *s.borrow_mut() = None);
        let seen = seen.lock().expect("log").clone();
        assert_eq!(
            seen,
            ["chela: input discarded (overlong or cancelled paste)"]
        );
    }

    #[test]
    fn stream_json_never_hand_echoes_into_its_output() {
        assert!(hand_echo(true, false));
        assert!(!hand_echo(true, true));
        assert!(!hand_echo(false, false));
    }

    /// chela#1345 r4: only an echoed newline at the idle prompt marks it left — not a
    /// typed char, not mid-turn (nothing echoed), not a newline the terminal refused.
    #[test]
    fn echoed_newline_at_the_idle_prompt_marks_it_left() {
        struct Refuse;
        impl Write for Refuse {
            fn write(&mut self, _: &[u8]) -> std::io::Result<usize> {
                Err(std::io::ErrorKind::WouldBlock.into())
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }
        let queue = InputQueue::new(true, None);
        let marks = Arc::new(AtomicUsize::new(0));
        let seen = Arc::clone(&marks);
        queue.set_on_note(Box::new(move |note| {
            seen.fetch_add(usize::from(note.is_none()), Ordering::SeqCst);
            true
        }));
        let (idle, running) = (AtomicBool::new(false), AtomicBool::new(true));
        let mut tty = Vec::new();
        echo_idle(&mut tty, b"a", &idle, &queue);
        assert_eq!(
            marks.load(Ordering::SeqCst),
            0,
            "a char stays on the prompt row"
        );
        echo_idle(&mut tty, b"\n", &running, &queue);
        assert_eq!(
            (marks.load(Ordering::SeqCst), &tty[..]),
            (0, &b"a"[..]),
            "mid-turn"
        );
        echo_idle(Refuse, b"\n", &idle, &queue);
        assert_eq!(
            marks.load(Ordering::SeqCst),
            0,
            "not echoed, cursor did not move"
        );
        echo_idle(&mut tty, b"\n", &idle, &queue);
        assert_eq!((marks.load(Ordering::SeqCst), &tty[..]), (1, &b"a\n"[..]));
    }

    /// chela#1345 r4 (I1): STOP and Escape cancel BEFORE their note, so a note that
    /// waits on rendering (busy renderer, stalled terminal) never holds up the cancel.
    /// The hook blocks until released; the token must already be cancelled by then.
    #[test]
    fn cancel_does_not_wait_on_a_blocked_note() {
        type Stop = fn(&CancellationToken, &AtomicBool, &InputQueue);
        let stop: Stop = |token, running, queue| {
            let steering = SteeringInbox::default();
            let (sender, _receiver) = mpsc::channel();
            assert!(route_line(
                "STOP", &sender, token, running, &steering, true, queue, None
            ));
        };
        for (name, cancel) in [("STOP", stop), ("Escape", escape_cancel as Stop)] {
            let token = CancellationToken::new();
            let running = Arc::new(AtomicBool::new(true));
            let queue = Arc::new(InputQueue::new(true, None));
            let (entered, in_hook) = mpsc::channel();
            let (release, wait) = mpsc::channel::<()>();
            let wait = Mutex::new(wait);
            queue.set_on_note(Box::new(move |_| {
                let _ = entered.send(());
                let _ = wait.lock().expect("wait").recv();
                true
            }));
            let worker = {
                let (token, running, queue) =
                    (token.clone(), Arc::clone(&running), Arc::clone(&queue));
                std::thread::spawn(move || cancel(&token, &running, &queue))
            };
            in_hook
                .recv_timeout(std::time::Duration::from_secs(5))
                .expect("the note hook ran");
            let cancelled = token.is_cancelled();
            release.send(()).expect("release");
            worker.join().expect("worker");
            assert!(cancelled, "{name}: the cancel waited on the note");
        }
    }

    /// BUX-1 §3.1 (chela#1013 × chela#999): a wake turn's line never came through
    /// the channel, so `note_take(wake = true)` leaves the queue depth and the
    /// queued line's seq alone; the real line's later take still carries its own seq.
    #[test]
    fn wake_take_leaves_queue_depth_and_seq_untouched() {
        let (kit, receiver, sink) = kit();
        let queue = InputQueue::new(true, None);
        assert!(route_line(
            "u1",
            &kit.sender,
            &kit.token,
            &AtomicBool::new(true),
            &kit.steering,
            false,
            &queue,
            Some(&kit.events),
        ));
        assert_eq!(queue.depth(), 1);
        crate::note_take(
            true,
            Taken::Line,
            &queue,
            Some(&kit.events),
            InputKind::Turn,
        );
        assert_eq!(queue.depth(), 1, "a wake take pops nothing");
        assert_eq!(emitted(&sink), vec![row("input_received", 1, "queue", 1)]);
        assert!(matches!(receiver.try_recv(), Ok(PlainInput::Line(t)) if t == "u1"));
        crate::note_take(
            false,
            Taken::Line,
            &queue,
            Some(&kit.events),
            InputKind::Turn,
        );
        assert_eq!(queue.depth(), 0);
        assert_eq!(
            emitted(&sink),
            vec![
                row("input_received", 1, "queue", 1),
                row("input_taken", 1, "turn", 0)
            ]
        );
        // A leftover-steer prompt was never on the channel: no pop, its own seq.
        let queue = InputQueue::new(true, None);
        crate::note_take(false, Taken::Steer(7), &queue, None, InputKind::Turn);
        assert_eq!(queue.depth(), 0);
    }

    /// B1/B3/B10: queued lines count up, a STOP is reported without joining
    /// the queue, and each take counts down in arrival order with its kind.
    #[test]
    fn input_events_count_queue_stop_and_takes_in_order() {
        let (kit, receiver, sink) = kit();
        for text in ["a", "/compact", ""] {
            assert!(route(text, true, false, &kit));
        }
        assert!(route("STOP", true, false, &kit));
        for kind in [InputKind::Turn, InputKind::Command, InputKind::Skip] {
            assert!(matches!(receiver.try_recv(), Ok(PlainInput::Line(_))));
            kit.events.taken(Taken::Line, kind);
        }
        assert!(receiver_has_no_lines(&receiver));
        assert_eq!(
            emitted(&sink),
            vec![
                row("input_received", 1, "queue", 1),
                row("input_received", 2, "queue", 2),
                row("input_received", 3, "queue", 3),
                row("input_received", 4, "stop", 3),
                row("input_taken", 1, "turn", 2),
                row("input_taken", 2, "command", 1),
                row("input_taken", 3, "skip", 0),
            ]
        );
    }

    /// B11/B12: an accepted steer is reported but not queued; a steer with no
    /// turn is queued as a prompt; a bare `/steer` is refused with a tty and
    /// queued without one; the leftover steer's seq is the pending take's seq.
    #[test]
    fn input_events_steer_dispositions_and_leftover_seq() {
        let (kit, receiver, sink) = kit();
        assert!(route("/steer idle", false, false, &kit));
        assert!(route("/steer", true, true, &kit));
        assert!(route("/steer", true, false, &kit));
        kit.steering.open();
        assert!(route("/steer one", true, false, &kit));
        assert_eq!(kit.steering.close(), vec!["one".to_string()]);
        kit.steering.open();
        assert!(route("/steer two", true, false, &kit));
        let (leftover, first) = kit.events.close_inbox(&kit.steering);
        assert_eq!((leftover.len(), first), (1, 5));
        assert_eq!(
            kit.events.close_inbox(&kit.steering).1,
            0,
            "steers are per turn"
        );
        kit.events.taken(Taken::Steer(5), InputKind::Turn);
        assert!(matches!(receiver.try_recv(), Ok(PlainInput::Line(t)) if t == "idle"));
        assert!(matches!(receiver.try_recv(), Ok(PlainInput::Line(t)) if t == "/steer"));
        let rows = emitted(&sink);
        assert_eq!(
            rows,
            vec![
                row("input_received", 1, "steer_as_prompt", 1),
                row("input_received", 2, "steer_rejected", 1),
                row("input_received", 3, "queue", 2),
                row("input_received", 4, "steer", 2),
                row("input_received", 5, "steer", 2),
                row("input_taken", 5, "turn", 2),
            ]
        );
        let last: serde_json::Value = serde_json::from_str(
            String::from_utf8(sink.0.lock().unwrap().clone())
                .unwrap()
                .lines()
                .last()
                .unwrap(),
        )
        .unwrap();
        assert_eq!(last["source"], "steer");
    }

    /// Two steers left unapplied are taken under the first one's seq, and a
    /// steer offered after the close is refused, not recorded.
    #[test]
    fn input_events_two_leftover_steers_take_the_first_seq() {
        let (kit, _receiver, sink) = kit();
        kit.steering.open();
        assert!(route("/steer a", true, false, &kit));
        assert!(route("/steer b", true, false, &kit));
        assert_eq!(
            kit.events.close_inbox(&kit.steering),
            (vec!["a".into(), "b".into()], 1)
        );
        assert!(
            route("/steer late", false, false, &kit),
            "idle steer is a prompt"
        );
        assert_eq!(kit.events.close_inbox(&kit.steering).1, 0);
        assert_eq!(
            emitted(&sink)[2],
            row("input_received", 3, "steer_as_prompt", 1)
        );
    }

    /// A failed send (REPL gone) reports nothing and leaves no queued seq.
    #[test]
    fn input_events_report_nothing_when_the_repl_is_gone() {
        let (kit, receiver, sink) = kit();
        drop(receiver);
        assert!(!route("hello", true, false, &kit));
        assert!(emitted(&sink).is_empty());
        assert!(kit.events.lock().queued.is_empty(), "no queued seq");
    }

    /// chela#1058 M2: the `input_seq: 0` fallback of a take with no queued seq is
    /// defensive only: unreachable on the REPL path, so a debug build asserts, and a
    /// release build still writes one well-formed event.
    #[test]
    #[cfg_attr(
        debug_assertions,
        should_panic(expected = "input_taken for a line never sent")
    )]
    fn take_without_a_queued_seq_fallback_seq0_is_defensive_only() {
        let (kit, _receiver, sink) = kit();
        kit.events.taken(Taken::Line, InputKind::Skip);
        assert_eq!(emitted(&sink), vec![row("input_taken", 0, "skip", 0)]);
    }

    /// chela#1058 M1: more leftover steers than recorded ones break the close_inbox
    /// invariant; a debug build says so instead of guessing a seq.
    #[test]
    #[cfg(debug_assertions)]
    #[should_panic(expected = "leftover steers 1 > recorded 0")]
    fn close_inbox_with_an_unrecorded_steer_asserts() {
        let (kit, _receiver, _sink) = kit();
        kit.steering.open();
        // Offered past `offer_steer`, so nothing recorded its seq.
        kit.steering.offer("x".into()).expect("open inbox");
        let _ = kit.events.close_inbox(&kit.steering);
    }
}
