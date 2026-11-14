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
use std::sync::mpsc::{self, Receiver};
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
/// Case 7 of the plan: a paste that grows past this cap is flushed as one
/// prompt with a stderr warning instead of buffering without bound.
const MAX_PASTE_BYTES: usize = 1024 * 1024;

/// What one raw kernel line turns into under [`PasteAssembler::feed`].
struct Fed {
    /// Effective input lines, in arrival order (empty while inside an
    /// unterminated paste; one per ordinary line; several when typed text
    /// precedes a paste or a tail follows its end marker on one kernel line).
    lines: Vec<String>,
    /// stderr warnings the reader prints (case 7: capped or EOF'd paste).
    warnings: Vec<&'static str>,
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
}

impl PasteAssembler {
    fn new(enabled: bool) -> Self {
        Self {
            enabled,
            lines: Vec::new(),
            bytes: 0,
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
                            fed.lines.push(text.to_string());
                            rest = after;
                            if rest.is_empty() {
                                return;
                            }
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
        };
        if !self.enabled {
            fed.lines.push(raw.to_string());
            return fed;
        }
        if self.lines.is_empty() {
            self.scan_outside(raw, &mut fed);
            return fed;
        }
        // Inside a paste: accumulate until the end marker shows up.
        match raw.find(PASTE_END) {
            Some(idx) => {
                self.lines.push(raw[..idx].to_string());
                let after = raw[idx + PASTE_END.len()..].to_string();
                fed.lines.push(self.lines.join("\n"));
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
                    // Case 7, cap arm: flush what arrived as one prompt and
                    // warn; never buffer without bound or drop silently.
                    // Nothing is truncated — the assembler simply leaves
                    // paste mode, so the remaining lines arrive (and are
                    // delivered) as ordinary input.
                    fed.lines.push(self.lines.join("\n"));
                    fed.warnings.push(
                        "chela: paste exceeded 1 MiB — flushed what arrived; the remainder is delivered as ordinary input",
                    );
                    self.lines.clear();
                    self.bytes = 0;
                }
                fed
            }
        }
    }

    /// End of the input stream: flush an unterminated paste (case 7, EOF
    /// arm). `None` when there is nothing held.
    fn flush(&mut self) -> Option<Fed> {
        if self.lines.is_empty() {
            return None;
        }
        let mut fed = Fed {
            lines: Vec::new(),
            warnings: Vec::new(),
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

/// Spawn the detached reader thread (never joined; exit works as today).
/// `ack` gates the stderr acks (tty-only), never the dropped-steer warning.
pub(crate) fn spawn_plain_input_thread(
    token: CancellationToken,
    turn_running: Arc<AtomicBool>,
    steering: Arc<SteeringInbox>,
    ack: bool,
) -> Result<Receiver<PlainInput>, String> {
    let (sender, receiver) = mpsc::channel();
    let paste_assembly = stdin_is_tty();
    std::thread::Builder::new()
        .name("chela-stdin".to_string())
        .spawn(move || {
            let stdin = std::io::stdin();
            let mut line = String::new();
            let mut assembler = PasteAssembler::new(paste_assembly);
            // chela#839 (B8): queued-line ack counter, reset on idle.
            let mut queued = 0usize;
            let deliver = |text: &str, queued: &mut usize| -> bool {
                route_line(text, &sender, &token, &turn_running, &steering, ack, queued)
            };
            loop {
                line.clear();
                match stdin.lock().read_line(&mut line) {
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
    Ok(receiver)
}

#[cfg(test)]
mod tests {
    use super::*;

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

    /// Case 7, cap arm: a paste crossing the 1 MiB cap flushes at once with a
    /// warning instead of buffering without bound; the remaining lines are
    /// ordinary again (no runaway accumulation loop).
    #[test]
    fn case7_cap_flushes_with_warning_and_exits_paste_mode() {
        let mut a = PasteAssembler::new(true);
        let big = "x".repeat(MAX_PASTE_BYTES);
        assert!(a.feed(&format!("\x1b[200~{big}")).lines.is_empty());
        let fed = a.feed("tail line");
        assert_eq!(fed.lines.len(), 1, "the cap flushes what arrived");
        assert!(fed.lines[0].starts_with(&big));
        assert!(fed.lines[0].ends_with("\ntail line"));
        assert_eq!(fed.warnings.len(), 1, "the cap arm must warn");
        // The assembler left paste mode: the next line passes through as-is.
        let after = a.feed("plain again\x1b[201~");
        assert_eq!(
            after.lines,
            vec!["plain again\x1b[201~".to_string()],
            "after a cap flush the bytes pass through unchanged"
        );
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
