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

use std::io::{BufRead as _, Write};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, Receiver, Sender};
use std::sync::{Arc, Mutex};

use chela_kernel::interrupt::CancellationToken;
use chela_kernel::steering::SteeringInbox;

use crate::interactive_signals::{cancel_running_turn_or_hint, elog};

/// Maps onto the REPL loop's old `read_line` outcomes. A `Line` is one
/// effective input unit: a raw kernel line or an assembled paste body
/// (embedded newlines possible, no trailing newline).
pub(crate) enum PlainInput {
    Line(String),
    Eof,
    Err(std::io::Error),
    /// chela#999 PR-1: a payload-free nudge from the `chela-wake` thread;
    /// the REPL reads the hub itself (only with `--proactive`).
    Wake,
}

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

/// Only an exact trimmed `STOP` or `/stop` counts (AC-6); case-insensitive
/// matching needs PSak's OK first (plan).
fn is_stop_word(trimmed: &str) -> bool {
    trimmed == "STOP" || trimmed == "/stop"
}

/// chela#839 (B11): only an exact trimmed `/steer` (empty text) or a
/// `/steer ` prefix counts — `/steering` and `/steerx` are ordinary lines.
/// chela#876 review R2: a multi-line input is a paste, never a steer — a
/// pasted doc starting with `/steer ` must reach the model as the prompt it
/// is, not be consumed as steering instructions.
fn steer_text(trimmed: &str) -> Option<String> {
    if trimmed == "/steer" {
        Some(String::new())
    } else {
        trimmed
            .strip_prefix("/steer ")
            .filter(|_| !trimmed.contains('\n'))
            .map(|rest| rest.trim().to_string())
    }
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
static TTY_MODE_OWNED: AtomicBool = AtomicBool::new(false);

fn stdin_is_tty() -> bool {
    // SAFETY: isatty only inspects the fd.
    unsafe { libc::isatty(0) == 1 }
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
/// for [`restore_tty_best_effort`].
pub(crate) fn enable_paste_mode() -> Result<(), String> {
    if !stdin_is_tty()
        || SAVED_TERMIOS
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .is_some()
    {
        return Ok(());
    }
    // SAFETY: fd 0 confirmed a tty above; tcgetattr/tcsetattr touch termios only.
    unsafe {
        let mut t: libc::termios = std::mem::zeroed();
        if libc::tcgetattr(0, &mut t) != 0 {
            return Err("tcgetattr failed".to_string());
        }
        let mut saved = SAVED_TERMIOS.lock().unwrap_or_else(|p| p.into_inner());
        *saved = Some(t);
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
        if libc::tcsetattr(0, libc::TCSANOW, &t) != 0 {
            *saved = None;
            return Err("tcsetattr failed".to_string());
        }
    }
    TTY_MODE_OWNED.store(true, Ordering::SeqCst);
    let mut stderr = std::io::stderr();
    // chela#876 review R2 (silent-failure pass): a failed enable write means
    // the terminal never enters mode 2004 — every multi-line paste silently
    // degrades to one-prompt-per-line. Surface it; do not fail startup.
    if let Err(error) = write_enable_sequence(&mut stderr) {
        elog!("chela: bracketed paste could not be enabled ({error}); multi-line pastes arrive line-by-line");
    }
    let _ = stderr.flush();
    Ok(())
}

/// Restore whatever [`enable_paste_mode`] changed (mode 2004 off, saved
/// termios back). Idempotent, best-effort on purpose: it runs on drop and
/// right before the force-exit `_exit`s, where a failed restore must not
/// turn a shutdown into a panic.
pub(crate) fn restore_tty_best_effort() {
    if !TTY_MODE_OWNED.swap(false, Ordering::SeqCst) {
        return;
    }
    let mut stderr = std::io::stderr();
    // chela#876 review R2 (silent-failure pass): a failed restore write
    // leaves the terminal in mode 2004 — the user's shell then receives
    // bracket markers around every future paste. Same errno-style warning
    // as the tcsetattr failure below.
    if let Err(error) = write_restore_sequence(&mut stderr) {
        elog!("chela: could not restore bracketed-paste mode ({error}); run `reset` if pastes echo escape text");
    }
    let _ = stderr.flush();
    let saved = SAVED_TERMIOS
        .lock()
        .unwrap_or_else(|p| p.into_inner())
        .take();
    if let Some(t) = saved {
        // SAFETY: fd 0 was a tty when saved; restore puts the original flags
        // back. Concurrent with BusyEcho::drop only on the force-exit path,
        // which `_exit`s right after — do not add other tty writers.
        unsafe {
            if libc::tcsetattr(0, libc::TCSANOW, &t) != 0 {
                // Best-effort by design (no panic on drop / before _exit),
                // but not silent: a failed restore leaves ECHOCTL cleared.
                let errno = std::io::Error::last_os_error();
                elog!("chela: could not restore terminal settings ({errno}); run `reset` if the terminal misbehaves");
            }
        }
    }
}

/// Held for the whole `run_interactive` so a normal exit, `/exit`, EOF, a
/// stdin error or an unwind through the REPL all restore the tty (plan case
/// 10); the signal force-exit paths call [`restore_tty_best_effort`]
/// directly, since `_exit` runs no destructors.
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
    pub(crate) fn begin() -> Self {
        if !stdin_is_tty() {
            return Self { saved_lflag: None };
        }
        // SAFETY: fd 0 confirmed a tty above; termios only.
        unsafe {
            let mut t: libc::termios = std::mem::zeroed();
            if libc::tcgetattr(0, &mut t) != 0 {
                elog!("chela: could not disable tty echo for this turn ({}); typed input may interleave with the output", std::io::Error::last_os_error());
                return Self { saved_lflag: None };
            }
            let saved = t.c_lflag;
            t.c_lflag &= !(libc::ECHO | libc::ECHOCTL);
            if libc::tcsetattr(0, libc::TCSANOW, &t) != 0 {
                elog!("chela: could not disable tty echo for this turn ({}); typed input may interleave with the output", std::io::Error::last_os_error());
                return Self { saved_lflag: None };
            }
            Self {
                saved_lflag: Some(saved),
            }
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
        // the restored session flags overwritten by stale values.
        if !TTY_MODE_OWNED.load(Ordering::SeqCst) {
            return;
        }
        // SAFETY: fd 0 was a tty at begin(); best-effort restore of only the
        // ECHO and ECHOCTL bits begin() cleared, so any other lflag change
        // in between survives.
        unsafe {
            let mut t: libc::termios = std::mem::zeroed();
            // chela#876 review R2 (silent-failure pass): a failed restore
            // leaves echo off — sticky for the whole session (the next
            // begin() saves the already-silenced word), the user types
            // blind at idle prompts with no diagnostics. Same warning
            // family as begin()/restore_tty_best_effort.
            if libc::tcgetattr(0, &mut t) != 0 {
                elog!(
                    "chela: could not re-enable tty echo ({}); run `reset` if typing is invisible",
                    std::io::Error::last_os_error()
                );
                return;
            }
            let both = libc::ECHO | libc::ECHOCTL;
            t.c_lflag = (t.c_lflag & !both) | (saved & both);
            if libc::tcsetattr(0, libc::TCSANOW, &t) != 0 {
                elog!(
                    "chela: could not re-enable tty echo ({}); run `reset` if typing is invisible",
                    std::io::Error::last_os_error()
                );
            }
        }
    }
}

/// chela#876 PR-A: route ONE effective input line (a raw kernel line or an
/// assembled paste) through the stop/steer/queue handling. Returns `false`
/// when the REPL is gone (channel send failed) and the reader must exit.
fn route_line(
    text: &str,
    sender: &mpsc::Sender<PlainInput>,
    token: &CancellationToken,
    turn_running: &AtomicBool,
    steering: &SteeringInbox,
    ack: bool,
    queued: &mut usize,
) -> bool {
    let trimmed = text.trim();
    if is_stop_word(trimmed) {
        // The note only fires on a real cancel; an idle STOP shows the same
        // hint an idle Ctrl-C does.
        if cancel_running_turn_or_hint(token, turn_running) {
            elog!("chela: STOP received — cancelling turn");
        }
        return true;
    }
    if let Some(text) = steer_text(trimmed) {
        if text.is_empty() {
            if ack {
                elog!("chela: usage: /steer <text>");
            } else {
                // chela#839 (review R1): a piped session has no stderr —
                // surface the bare /steer by letting it flow through as an
                // ordinary prompt instead of dropping it silently.
                if sender.send(PlainInput::Line(trimmed.to_string())).is_err() {
                    return false;
                }
            }
        } else if let Ok(pending) = steering.offer(text.clone()) {
            if ack {
                elog!("chela: steering: will apply at next step ({pending})");
            }
        } else {
            // No turn running (B6): an ordinary prompt.
            if ack {
                elog!("chela: no turn running; sent as a prompt");
            }
            if sender.send(PlainInput::Line(text)).is_err() {
                return false;
            }
            *queued = 0;
        }
        return true;
    }
    let running = turn_running.load(Ordering::SeqCst);
    if running {
        *queued += 1;
        if ack {
            let preview = ack_preview(text);
            if preview.is_empty() {
                elog!("chela: queued ({queued})");
            } else {
                elog!("chela: queued ({queued}): {preview}");
            }
        }
    } else {
        *queued = 0;
    }
    if sender.send(PlainInput::Line(text.to_string())).is_err() {
        return false; // REPL loop is gone; nothing left to feed
    }
    true
}

/// chela#950: the terminal Ctrl-C decision, registered by the signal thread.
/// The tty has VINTR off, so Ctrl-C is an in-band byte: the reader clears its
/// state, then runs this (the same first/second policy an external SIGINT
/// gets) to completion before it routes any later byte.
static TERMINAL_INTERRUPT: std::sync::OnceLock<Box<dyn Fn() + Send + Sync>> =
    std::sync::OnceLock::new();

pub(crate) fn set_terminal_interrupt(decide: Box<dyn Fn() + Send + Sync>) {
    let _ = TERMINAL_INTERRUPT.set(decide);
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
                        elog!("chela: paste end marker not seen after 2s; press Enter to resume (input until then is discarded)");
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
                // Reset first, then decide cancel or exit, then read on.
                self.buf.clear();
                // Inside a bracketed paste the rest of it is dropped through
                // its end marker: no pasted line is dispatched without Enter.
                self.discarding = self.in_paste;
                self.idle_dropped = None; // a count never outlives its discard
                if self.discarding {
                    elog!("chela: discarding the rest of the cancelled paste (through its end, or the Enter after 2s idle)");
                }
                self.interrupted = true;
                if let Some(decide) = TERMINAL_INTERRUPT.get() {
                    decide();
                }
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
                    elog!("{}", recovery_notice(typed.unwrap_or(0)));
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

/// Spawn the detached reader thread (never joined; exit works as today).
/// `ack` gates the stderr acks (tty-only), never the dropped-steer warning.
/// chela#999 PR-1: also returns a sender for the `chela-wake` thread.
pub(crate) fn spawn_plain_input_thread(
    token: CancellationToken,
    turn_running: Arc<AtomicBool>,
    steering: Arc<SteeringInbox>,
    ack: bool,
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
            let echo_tty = paste_assembly.then(open_echo_tty).flatten();
            // chela#839 (B8): queued-line ack counter, reset on idle.
            let mut queued = 0usize;
            let deliver = |text: &str, queued: &mut usize| -> bool {
                route_line(text, &sender, &token, &turn_running, &steering, ack, queued)
            };
            loop {
                line.clear();
                let read = if paste_assembly {
                    tty_line.read_line(
                        &mut line,
                        &|| {
                            if turn_running.load(Ordering::SeqCst) {
                                token.cancel();
                                elog!("chela: Escape received — cancelling turn");
                            }
                        },
                        &|bytes: &[u8]| {
                            if !turn_running.load(Ordering::SeqCst) {
                                // Non-blocking and best-effort: a stalled terminal
                                // output queue never holds up input or Ctrl-C.
                                if let Some(mut tty) = echo_tty.as_ref() {
                                    let _ = std::io::Write::write(&mut tty, bytes);
                                }
                            }
                        },
                    )
                } else {
                    stdin.lock().read_line(&mut line)
                };
                if std::mem::take(&mut tty_line.interrupted) {
                    assembler.reset();
                }
                match read {
                    Ok(0) => {
                        // Case 7, EOF arm: an unterminated paste is flushed as
                        // one prompt with a warning, never dropped silently.
                        if let Some(fed) = assembler.flush() {
                            for warning in fed.warnings {
                                elog!("{warning}");
                            }
                            for text in fed.lines {
                                if !deliver(&text, &mut queued) {
                                    return;
                                }
                            }
                        }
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
                            elog!("{warning}");
                        }
                        for text in fed.lines {
                            if !deliver(&text, &mut queued) {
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
                                elog!("{warning}");
                            }
                            for text in fed.lines {
                                if !deliver(&text, &mut queued) {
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
        let n = tty.read_line(&mut line, &|| {}, &|_| {});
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
    /// behaviour, documented in the README rather than unit-tested.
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
        let mut queued = 0usize;
        assert!(route_line(
            "",
            &sender,
            &token,
            &running,
            &steering,
            true,
            &mut queued
        ));
        assert_eq!(queued, 1, "a busy blank line counts as queued");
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
        let mut queued = 5usize;
        assert!(route_line(
            "STOP",
            &sender,
            &token,
            &running,
            &steering,
            true,
            &mut queued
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
        let mut queued = 0usize;
        let text = "line one\nSTOP\nline three";
        assert!(route_line(
            text,
            &sender,
            &token,
            &running,
            &steering,
            true,
            &mut queued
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

    /// A queued line while busy increments the ack counter; the next line
    /// while idle resets it (chela#839 B8 semantics, preserved).
    #[test]
    fn queued_counter_resets_on_an_idle_arrival() {
        let token = CancellationToken::new();
        let steering = SteeringInbox::default();
        let (sender, _receiver) = mpsc::channel();
        let mut queued = 0usize;
        let busy = AtomicBool::new(true);
        assert!(route_line(
            "one",
            &sender,
            &token,
            &busy,
            &steering,
            true,
            &mut queued
        ));
        assert!(route_line(
            "two",
            &sender,
            &token,
            &busy,
            &steering,
            true,
            &mut queued
        ));
        assert_eq!(queued, 2);
        let idle = AtomicBool::new(false);
        assert!(route_line(
            "three",
            &sender,
            &token,
            &idle,
            &steering,
            true,
            &mut queued
        ));
        assert_eq!(queued, 0, "an idle arrival resets the counter");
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
        let mut queued = 0usize;
        assert!(
            !route_line(
                "hello",
                &sender,
                &token,
                &running,
                &steering,
                false,
                &mut queued
            ),
            "a failed send must stop the reader thread"
        );
    }

    fn receiver_has_no_lines(receiver: &mpsc::Receiver<PlainInput>) -> bool {
        matches!(receiver.try_recv(), Err(mpsc::TryRecvError::Empty))
    }

    // --- ack preview ----------------------------------------------------------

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
    /// nothing on the channel, queued counter untouched.
    #[test]
    fn steer_while_busy_offers_to_the_inbox() {
        let token = CancellationToken::new();
        let running = AtomicBool::new(true);
        let steering = SteeringInbox::default();
        steering.open(); // the REPL opens the inbox right before a turn runs
        let (sender, receiver) = mpsc::channel();
        let mut queued = 3usize;
        assert!(route_line(
            "/steer fix it",
            &sender,
            &token,
            &running,
            &steering,
            true,
            &mut queued
        ));
        assert!(
            receiver_has_no_lines(&receiver),
            "a busy steer must not become a prompt"
        );
        assert_eq!(queued, 3, "a steer does not count as queued");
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
        let mut queued = 0usize;
        assert!(route_line(
            "/steer fix it\nand also this",
            &sender,
            &token,
            &running,
            &steering,
            true,
            &mut queued
        ));
        match receiver.try_recv() {
            Ok(PlainInput::Line(text)) => {
                assert_eq!(text, "/steer fix it\nand also this")
            }
            Ok(_) => panic!("expected the paste as a queued prompt, got a different PlainInput"),
            Err(error) => panic!("channel error: {error:?}"),
        }
        assert_eq!(queued, 1, "the paste queues like any other busy line");
    }

    /// A `/steer <text>` while idle is sent as an ordinary prompt and resets
    /// the queued counter (chela#839 B6).
    #[test]
    fn steer_while_idle_is_sent_as_prompt_and_resets_counter() {
        let token = CancellationToken::new();
        let idle = AtomicBool::new(false);
        let steering = SteeringInbox::default();
        let (sender, receiver) = mpsc::channel();
        let mut queued = 7usize;
        assert!(route_line(
            "/steer fix it",
            &sender,
            &token,
            &idle,
            &steering,
            true,
            &mut queued
        ));
        match receiver.try_recv() {
            Ok(PlainInput::Line(text)) => assert_eq!(text, "fix it"),
            Ok(_) => panic!("expected the steer text as a prompt, got a different PlainInput"),
            Err(error) => panic!("channel error: {error:?}"),
        }
        assert_eq!(queued, 0, "an idle arrival resets the counter");
    }

    /// A bare `/steer` on a piped session (ack=false, chela#839 review R1)
    /// flows through as an ordinary prompt instead of being dropped.
    #[test]
    fn bare_steer_without_stderr_flows_through_as_prompt() {
        let token = CancellationToken::new();
        let idle = AtomicBool::new(false);
        let steering = SteeringInbox::default();
        let (sender, receiver) = mpsc::channel();
        let mut queued = 0usize;
        assert!(route_line(
            "/steer",
            &sender,
            &token,
            &idle,
            &steering,
            false,
            &mut queued
        ));
        match receiver.try_recv() {
            Ok(PlainInput::Line(text)) => assert_eq!(text, "/steer"),
            Ok(_) => panic!("expected the bare /steer as a prompt, got a different PlainInput"),
            Err(error) => panic!("channel error: {error:?}"),
        }
    }

    /// A busy line with ack=false (piped) still increments the queued
    /// counter — the counter is not stderr-gated, only the ack is.
    #[test]
    fn busy_line_without_stderr_still_counts_queued() {
        let token = CancellationToken::new();
        let running = AtomicBool::new(true);
        let steering = SteeringInbox::default();
        let (sender, receiver) = mpsc::channel();
        let mut queued = 0usize;
        assert!(route_line(
            "hello",
            &sender,
            &token,
            &running,
            &steering,
            false,
            &mut queued
        ));
        assert_eq!(queued, 1);
        assert!(matches!(receiver.try_recv(), Ok(PlainInput::Line(_))));
    }

    // --- tty control (case 10, writer abstraction) ------------------------------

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
        // The test process's fd 0 is typically not a tty under cargo test;
        // guard the assertion so a tty-run test session still passes.
        if !stdin_is_tty() {
            enable_paste_mode().expect("non-tty enable is a no-op");
            assert!(
                !TTY_MODE_OWNED.load(Ordering::SeqCst),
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
}
