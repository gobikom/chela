//! Human-readable, ANSI-colored terminal renderer for chela (chela#226).
//!
//! [`TextRenderer`] writes structured progress output to stdout: a braille spinner during
//! init/thinking, tool call lines with elapsed time, and a done summary. The binary's
//! `TextObserver` delegates `TurnObserver` callbacks here, and the run loop calls
//! [`TextRenderer::render_turn_end`] directly (since `TurnObserver` has no `on_turn_end`).
//!
//! Raw ANSI — no `crossterm`/`indicatif`/`ratatui` dependency — matching the design doc's
//! "keep binary lean" constraint.

use std::borrow::Cow;
use std::collections::HashMap;
use std::fmt::Write as FmtWrite;
use std::io::{self, Write};
use std::sync::atomic::{AtomicBool, AtomicU8, Ordering};
use std::sync::{Arc, Mutex, Weak};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use unicode_width::{UnicodeWidthChar, UnicodeWidthStr};

use crate::{cost_label, CostTally, DeliveryFailure, FailureRecorder, UsageTotals};

/// Braille spinner frames for the init/thinking animation.
const FRAMES: &[char] = &['⠋', '⠙', '⠹', '⠸', '⠼', '⠴', '⠦', '⠧', '⠇', '⠏'];

/// chela#348: pass state of one acceptance-criterion row in the status block.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AcMark {
    Pending,
    Passed,
    Failed,
}

/// chela#348: renderable snapshot of the kernel's `TaskState`. Plain data so
/// chela-transport needs no chela-context dependency — the binary converts
/// (`TaskStatus` is built next to the TextObserver wiring in the binary).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TaskStatus {
    /// Short label for the header, e.g. `#348 status line`.
    pub label: String,
    pub phase: String,
    pub phase_step: Option<u32>,
    pub phase_total: Option<u32>,
    /// (id, description, mark) per acceptance criterion.
    pub acs: Vec<(String, String, AcMark)>,
}

impl TaskStatus {
    /// Count of passed ACs for the header's `x/y passed` segment.
    #[must_use]
    pub fn passed_count(&self) -> usize {
        self.acs
            .iter()
            .filter(|(_, _, mark)| *mark == AcMark::Passed)
            .count()
    }
}

/// chela#1011 UX4: what a running background entry is.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BgViewKind {
    Agent,
    Monitor,
}

/// chela#1142: what the text renderer may show of one tool result. Built by the executor
/// from the COMPLETE pre-budget source and already display-safe; the renderer only cuts.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ToolDisplay {
    pub status: ResultStatus,
    pub preview: Preview,
    /// chela#567 MILESTONE-PROVENANCE: set only by the executor from a typed bash result.
    pub milestone: Option<Milestone>,
}

/// chela#567: a delivery milestone, ticked on the status block (display only).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Milestone {
    Pr,
    Tests,
    Lint,
    Ci,
}

impl Milestone {
    pub const ALL: [Milestone; 4] = [Self::Pr, Self::Tests, Self::Lint, Self::Ci];

    #[must_use]
    pub fn label(self) -> &'static str {
        match self {
            Self::Pr => "PR",
            Self::Tests => "test",
            Self::Lint => "lint",
            Self::Ci => "CI",
        }
    }
}

/// chela#1142: typed bash outcome (chela-tools `BashCommandOutput`), fixed labels only.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ResultStatus {
    Clean,
    Exit(i32),
    Signal(i32),
    /// chela#394: the command hit its time limit.
    Timeout,
    Interrupted,
    OutputLimit,
    ReadError,
    ReapFailed,
    Unknown,
}

impl ResultStatus {
    /// The fixed label shown after the icon; `None` for a clean result.
    #[must_use]
    pub fn label(self) -> Option<String> {
        Some(match self {
            Self::Clean => return None,
            Self::Exit(n) => format!("exit {n}"),
            Self::Signal(n) => format!("signal {n}"),
            Self::Timeout => "timed out".into(),
            Self::Interrupted => "interrupted".into(),
            Self::OutputLimit => "output limit".into(),
            Self::ReadError => "read error".into(),
            Self::ReapFailed => "reap failed".into(),
            Self::Unknown => "status unknown".into(),
        })
    }

    /// A non-zero exit, a signal or an interrupt (shown as `✗`).
    #[must_use]
    pub fn failed(self) -> bool {
        matches!(self, Self::Exit(n) if n != 0)
            || matches!(self, Self::Signal(_) | Self::Timeout | Self::Interrupted)
    }

    /// The outcome is not known (shown as `!`).
    #[must_use]
    pub fn unknown(self) -> bool {
        matches!(
            self,
            Self::OutputLimit | Self::ReadError | Self::ReapFailed | Self::Unknown
        )
    }
}

/// chela#1142: up to three display-safe lines and how many non-blank lines follow, or
/// `Unavailable` when the complete source is not known.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Preview {
    Lines { lines: Vec<String>, more: usize },
    Unavailable,
}

/// chela#1011 UX4: one running background agent or monitor, as plain data built by
/// the binary (the tray row and `/bg`).
#[derive(Debug, Clone)]
pub struct BgView {
    pub id: String,
    pub kind: BgViewKind,
    pub label: String,
    pub age: Duration,
    /// Time since the last progress, when it differs from the age.
    pub idle: Option<Duration>,
}

/// chela#759 AGENT-PROGRESS-DISPLAY-ONLY: one running subagent (foreground or background),
/// as plain data built by the binary. Label and tool name are already display-safe.
#[derive(Debug, Clone)]
pub struct AgentView {
    pub label: String,
    pub background: bool,
    pub tools: usize,
    pub last_tool: Option<String>,
    pub age: Duration,
}

/// chela#759: a finished subagent; `status` is one of `ok|error|timeout|interrupted`.
#[derive(Debug, Clone)]
pub struct AgentDoneView {
    pub label: String,
    pub background: bool,
    pub tools: usize,
    pub took: Duration,
    pub cost: Option<f64>,
    pub status: &'static str,
}

/// chela#759: returns the running subagents, oldest first; called once per re-pin.
pub type AgentHandle = Arc<dyn Fn() -> Vec<AgentView> + Send + Sync>;

/// chela#1011 UX4: returns the running background work; called once per re-pin.
pub type BackgroundHandle = Arc<dyn Fn() -> Vec<BgView> + Send + Sync>;

/// chela#1011 UX6: `Some(lines waiting)` while a turn runs, `None` when idle; called
/// once per re-pin.
pub type InputHintHandle = Arc<dyn Fn() -> Option<usize> + Send + Sync>;

/// chela#1378: the registered-secret display redactor, injected by the binary as a plain
/// closure so this crate keeps no `chela-context` dependency.
type DisplayRedactor = Arc<dyn Fn(&str) -> String + Send + Sync>;

/// Human-readable terminal renderer. Thread-safe via `Arc<Mutex<TextRenderer>>` — the
/// `TextObserver` (inside `run_turn`) and the run loop (after `run_turn` returns) both
/// access it, but never concurrently.
pub struct TextRenderer {
    use_color: bool,
    max_width: usize,
    turn: u32,
    tool_count: u32,
    last_context_pct: Option<u8>,
    /// chela#827 PR-C: a live handle onto the
    /// kernel's pending-tool slot, set by the binary via
    /// `set_pending_tool_handle` — plain data (`Arc<Mutex<Option<String>>>`),
    /// not a `chela-kernel` dependency. `None` when no session token is
    /// installed (e.g. one-shot `-p` mode): the spinner then falls back to
    /// its generic elapsed-time phrase.
    pending_tool_handle: Option<Arc<Mutex<Option<String>>>>,
    /// chela#1011 UX4: the running background work, injected by the binary as plain
    /// data (no chela-tools dependency); drawn as one tray row under the status block.
    background_handle: Option<BackgroundHandle>,
    /// chela#1011 UX6: the busy hint row's source, injected by the binary as plain data.
    input_hint_handle: Option<InputHintHandle>,
    /// chela#759: the running subagents (`None`: no rows) and the finished ones not yet
    /// written; the inbox has its own small lock, never the renderer's.
    agent_handle: Option<AgentHandle>,
    agent_done: Arc<Mutex<Vec<AgentDoneView>>>,
    /// R2 I2: subagent diagnostics waiting for the renderer (its own small lock, like
    /// `agent_done`): written above the pinned block at the next drain, never raw.
    agent_notes: Arc<Mutex<Vec<String>>>,
    /// chela#567: milestones fired for this task (`Milestone::ALL` order), shown when on.
    milestones: [bool; 4],
    milestones_on: bool,
    /// chela#1086 M3: the intent nudge in a plain interactive text session (`None`
    /// elsewhere, where `/status` says nothing about it).
    intent_nudge: Option<bool>,
    /// chela#1053 M2: a panicking background handle was reported on stderr (once).
    bg_panic_logged: std::sync::atomic::AtomicBool,
    hint_panic_logged: std::sync::atomic::AtomicBool,
    /// chela#1053 M3: the status block lines last written, so an unchanged snapshot
    /// still re-pins when the tray or hint row changed.
    last_block: Vec<String>,
    /// chela#1078 r1: the tray and hint rows of `last_block` (the only rows besides the
    /// ticking header that can change without a new snapshot).
    last_extra: Vec<String>,
    /// chela#1078 r1: what the running spinner was started with, to resume it after a refresh.
    spinner_label: String,
    spinner_started: Instant,
    /// chela#1011 UX1: what the spinner waits on — set by `render_tool_call` (the tool
    /// name only when no line was printed), cleared by `render_tool_result`.
    current_wait: Option<String>,
    /// chela#1011 UX1: live context % read by the spinner thread; `CTX_UNKNOWN` = none yet.
    ctx_live: Arc<AtomicU8>,
    /// chela#1011 UX1: the auto-compact point — the ctx % turns red here.
    compact_at: u8,
    turn_start: Option<Instant>,
    session_start: Instant,
    /// chela#869: the session's running cost, partial once a turn's spend is missing.
    cost: CostTally,
    interactive: bool,
    model_name: String,
    auth_type: String,
    policy_name: String,
    skill_count: usize,
    mcp_server_count: usize,
    spinner_stop: Arc<AtomicBool>,
    spinner_handle: Option<JoinHandle<()>>,
    delivery_failed: Arc<AtomicBool>,
    strict: Option<Arc<dyn FailureRecorder>>,
    // chela#348: persistent task status block state.
    task_status: Option<TaskStatus>,
    /// Rendered block height (lines), for ANSI in-place clear.
    status_height: usize,
    /// Cursor control is TTY-only; piped output prints one block per change.
    is_tty: bool,
    /// chela#1011 UX2: the open run of consecutive calls to one tool — the single
    /// collapse rule that replaces chela#517 B4 and chela#533 B14.
    run: Option<ToolRun>,
    /// chela#1011 UX2 v2: what each unanswered call showed, keyed by its tool-call id
    /// (Invariant RESULT-OWNERSHIP-BY-ID: never by call order or turn number).
    owed: HashMap<String, Owed>,
    /// chela#1011 UX2 v2: generation of the most recently opened run.
    run_gen: u64,
    /// Test-only FIFO of call ids for the `call_t` / `result_t` helpers.
    #[cfg(test)]
    test_ids: (u64, Vec<String>),
    /// chela#1011 UX2: when the current phase step began — (phase, step, since).
    step_since: Option<(String, Option<u32>, Instant)>,
    /// chela#1011 UX2: per-AC timers for the status block.
    ac_times: Vec<AcTimer>,
    /// Test clock for the status timers (`None` = the real clock).
    #[cfg(test)]
    status_clock: Option<Instant>,
    /// Test fake terminal: stdout and stderr bytes, in write order (`None` = the real ones).
    #[cfg(test)]
    tty: Option<Arc<Mutex<Vec<u8>>>>,
    #[cfg(test)]
    block_writes: Option<Duration>,
    /// Test seam (chela#391): run the spinner thread against the fake terminal, so its bytes
    /// can be captured. Off by default: see `start_spinner_at`.
    #[cfg(test)]
    spinner_on_tty: bool,
    // chela#517 B7: double-prompt guard. `render_prompt_block` does raw
    // cursor positioning; a second render without an intervening turn would
    // corrupt the cursor position.
    prompt_rendered: bool,
    /// chela#759 D2-A (r4 I1): a turn is running, from `render_turn_start` to its end
    /// (turn end, error-turn cost, or the prompt). `turn_start` outlives the turn (the
    /// footer reads it), so the agent rows key on this instead.
    turn_running: bool,
    /// chela#1345 r4: a newline was echoed at the idle prompt (set lock-free by the stdin
    /// thread, so contention cannot drop it): the cursor left the pinned block's bottom.
    /// Taken once, under the renderer lock, before the next cursor-up ([`Self::take_prompt_left`]).
    prompt_left: Arc<AtomicBool>,
    // chela#936: when set, every `write_line` is also kept here, so a caller
    // (tests, embedders) can see what reached the pane without a pty.
    recorded: Option<Vec<String>>,
    // chela#533 B13: cat/grep filename for the next render_tool_result.
    last_bash_filename: Option<String>,
    /// chela#1378: the display redactor for registered secret values, installed by the
    /// binary as a plain closure (this crate has no `chela-context` dependency). It is
    /// applied to error lines so a provider HTTP-error body that echoes a registered
    /// value cannot reach the terminal. `None` leaves `scrub_one_line` alone.
    display_redactor: Option<DisplayRedactor>,
}

/// chela#1011 UX2: one run of consecutive calls to the same tool.
struct ToolRun {
    /// chela#1011 UX2 v2: generation, so a late result can tell its run is closed.
    gen: u64,
    name: String,
    /// chela#1355: identity of the first call — a hash of its FULL redacted input, never
    /// the width-truncated display body. Two calls are "identical" only when these match,
    /// so a narrow terminal cannot collapse distinct calls into one run.
    key: u64,
    /// Body of the first call (the printed line).
    summary: String,
    /// Every call in the run.
    calls: usize,
    /// Every call so far had `body == summary`.
    identical: bool,
    /// Calls that printed no line.
    hidden: usize,
    /// Results of hidden calls received so far.
    results: usize,
    bytes: usize,
    secs: f64,
    errors: usize,
    /// PR #1353 r5: hidden results whose outcome is unknown (`!`), not counted as ok.
    unknown: usize,
    /// BUX-2 review r1: the first hidden error's reason (`error_reason` of the redacted
    /// text), shown on the summary line as the late-error line shows its own.
    first_error: Option<String>,
}

/// chela#1355: the collapse identity of one call — a hash of the FULL redacted input,
/// never the width-truncated display body. `input` is already redacted by the caller and
/// the key is never printed, so no secret outlives the call.
fn tool_run_key(input: &str) -> u64 {
    use std::hash::{Hash, Hasher};
    let mut hasher = std::collections::hash_map::DefaultHasher::new();
    input.hash(&mut hasher);
    hasher.finish()
}

/// chela#1011 UX2 v2: what an unanswered call showed. `Hidden(gen, tool)` names the
/// run that hid it; an entry whose generation is not the open run's is a late result
/// (only an error is still shown, on its own line).
#[derive(Clone, PartialEq, Eq, Debug)]
enum Owed {
    Printed,
    Hidden(u64, String),
}

/// chela#1011 UX2: an AC's timer. `since` is `None` when the AC was already passed
/// the first time it was seen, so the time it took is unknown.
struct AcTimer {
    id: String,
    since: Option<Instant>,
    took: Option<Duration>,
}

/// chela#1011 UX2: same-tool calls in a run from which a differing call is hidden
/// (replaces chela#533 B14's `BATCH_THRESHOLD`).
const RUN_THRESHOLD: usize = 3;
/// chela#1011 UX1: `ctx_live` before any context usage is known.
const CTX_UNKNOWN: u8 = u8::MAX;
/// chela#1011 UX1: default auto-compact point; the binary passes its own value.
const DEFAULT_COMPACT_AT: u8 = 80;
/// chela#1011 UX1: the ctx % turns yellow (and names the compact point) from here.
const CTX_WARN_PCT: u8 = 70;
/// chela#1011 UX1: cap on the spinner's wait text, so the line stays on one row.
const WAIT_LABEL_MAX: usize = 40;
/// chela#1011 R1: below this many columns for the label, the ctx segment is dropped.
const SPINNER_MIN_LABEL: usize = 20;

/// chela#1078 r1: the queue-change hook's refresh, for a renderer shared with the REPL.
/// Called from the stdin thread, so it never waits long on the mutex (a bounded retry
/// instead: a refresh given up on would leave a stale `⧗ N queued` until the turn ends),
/// recovers a poisoned lock, and cannot panic out (that would end the session as if
/// stdin had closed).
pub fn refresh_shared(renderer: &Mutex<TextRenderer>) {
    with_shared(renderer, TextRenderer::refresh_status_block);
}

/// chela#1345: a stdin-thread note through the shared renderer (above the pinned block),
/// same bounded wait; `false` when the renderer was not reached, so the caller prints it.
/// `None`: a newline was echoed at the idle prompt — marked on `prompt_left` (the
/// renderer's [`TextRenderer::prompt_left_handle`]) without the lock, so a busy renderer
/// cannot drop it; the renderer re-pins below the line at its next write.
pub fn note_shared(
    renderer: &Mutex<TextRenderer>,
    prompt_left: &AtomicBool,
    note: Option<&str>,
) -> bool {
    match note {
        Some(note) => with_shared(renderer, |r| r.write_note(note)),
        None => {
            prompt_left.store(true, Ordering::SeqCst);
            true
        }
    }
}

/// R2 I2: deliver the queued subagent notes (`inbox`, the renderer's
/// [`TextRenderer::agent_note_inbox`]). With a renderer they are written above its pinned
/// block within the same bounded wait; when it is busy they stay queued for its next
/// drain (refresh, write, turn start or end, or the exit flush [`flush_notes_shared`]),
/// never raw stderr, which would land under the block and leave a ghost row at the next
/// re-pin. Raw only with no renderer, when nothing can be pinned.
pub fn deliver_notes(renderer: Option<&Mutex<TextRenderer>>, inbox: &Mutex<Vec<String>>) {
    match renderer {
        Some(renderer) => {
            with_shared(renderer, TextRenderer::drain_agent_notes);
        }
        None => {
            let notes = std::mem::take(&mut *inbox.lock().unwrap_or_else(|e| e.into_inner()));
            let mut err = crate::scrub::FinalMaskWriter::new(io::stderr());
            for note in notes {
                let _ = writeln!(err, "{note}");
            }
        }
    }
}

/// S2 (chela#1360): flush the queued agent notes on an exit path that cannot rely on
/// `Drop for TextRenderer` — the delivery watchdog used to pin the renderer forever, so
/// notes queued by `/exit`, an `Internal` break or a forced `_exit` were lost. Same
/// bounded try-lock as [`deliver_notes`]: on a busy renderer the notes stay queued and
/// the caller exits anyway; a forced exit never blocks on the lock.
pub fn flush_notes_shared(renderer: &Mutex<TextRenderer>) {
    with_shared(renderer, TextRenderer::drain_agent_notes);
}

/// Best-effort forced-exit flush: bound the caller's wait even if the terminal stalls. The
/// helper upgrades, flushes and releases the renderer, so its destructor (a spinner join,
/// stderr writes) never runs on the caller (chela#60 item 2). chela#80 item 3: the note
/// lines go to the bounded stderr writer resolved HERE, on the caller (a test override is
/// thread-local, so the helper could not see it), and moved into the helper.
pub fn flush_notes_weak_bounded(renderer: Weak<Mutex<TextRenderer>>, wait: Duration) -> bool {
    let writer = chela_policy::bounded_stderr::stderr_writer();
    let (done, finished) = std::sync::mpsc::channel();
    let spawned = thread::Builder::new().spawn(move || {
        // chela#80 item 11: true only when the notes were drained and written (or the
        // renderer is already gone, so nothing is queued); a renderer that stayed busy
        // past `with_shared`'s ~100 ms leaves them queued, which the caller must report.
        let delivered = match renderer.upgrade() {
            Some(renderer) => with_shared(&renderer, |r| r.drain_agent_notes_to(Some(writer))),
            None => true,
        };
        let _ = done.send(delivered);
    });
    spawned.is_ok() && finished.recv_timeout(wait).unwrap_or(false)
}

/// Run `f` on the shared renderer within ~100 ms; `false` if it was busy or `f` panicked.
fn with_shared(renderer: &Mutex<TextRenderer>, f: impl FnOnce(&mut TextRenderer)) -> bool {
    use std::sync::TryLockError;
    std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        for attempt in 0..20 {
            match renderer.try_lock() {
                Ok(mut r) => f(&mut r),
                Err(TryLockError::Poisoned(e)) => f(&mut e.into_inner()),
                Err(TryLockError::WouldBlock) if attempt < 19 => {
                    thread::sleep(Duration::from_millis(5));
                    continue;
                }
                Err(TryLockError::WouldBlock) => return false,
            }
            return true;
        }
        false
    }))
    .unwrap_or(false)
}

/// Test fake terminal: stdout and stderr land in one byte log, in write order.
#[cfg(test)]
struct TtyTap(Arc<Mutex<Vec<u8>>>, Option<Duration>);

#[cfg(test)]
impl Write for TtyTap {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        if let Some(delay) = self.1 {
            thread::sleep(delay);
        }
        self.0.lock().expect("tty").extend_from_slice(buf);
        Ok(buf.len())
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl TextRenderer {
    /// Create a new renderer. Detects TTY and `NO_COLOR` for color support,
    /// and queries terminal width.
    #[must_use]
    pub fn new() -> Self {
        use std::io::IsTerminal;
        let is_tty = std::io::stdout().is_terminal();
        let use_color = is_tty && std::env::var_os("NO_COLOR").is_none();
        let max_width = terminal_width().unwrap_or(120);
        Self {
            use_color,
            max_width,
            turn: 0,
            tool_count: 0,
            last_context_pct: None,
            pending_tool_handle: None,
            background_handle: None,
            input_hint_handle: None,
            agent_handle: None,
            agent_done: Arc::default(),
            agent_notes: Arc::default(),
            milestones: [false; 4],
            milestones_on: false,
            intent_nudge: None,
            bg_panic_logged: std::sync::atomic::AtomicBool::new(false),
            hint_panic_logged: std::sync::atomic::AtomicBool::new(false),
            last_block: Vec::new(),
            last_extra: Vec::new(),
            spinner_label: String::new(),
            spinner_started: Instant::now(),
            current_wait: None,
            ctx_live: Arc::new(AtomicU8::new(CTX_UNKNOWN)),
            compact_at: DEFAULT_COMPACT_AT,
            turn_start: None,
            session_start: Instant::now(),
            cost: CostTally::default(),
            interactive: false,
            model_name: String::new(),
            auth_type: String::new(),
            policy_name: String::new(),
            skill_count: 0,
            mcp_server_count: 0,
            spinner_stop: Arc::new(AtomicBool::new(true)),
            spinner_handle: None,
            strict: None,
            delivery_failed: Arc::new(AtomicBool::new(false)),
            task_status: None,
            status_height: 0,
            is_tty,
            run: None,
            owed: HashMap::new(),
            run_gen: 0,
            #[cfg(test)]
            test_ids: (0, Vec::new()),
            step_since: None,
            ac_times: Vec::new(),
            #[cfg(test)]
            status_clock: None,
            #[cfg(test)]
            tty: None,
            #[cfg(test)]
            block_writes: None,
            #[cfg(test)]
            spinner_on_tty: false,
            prompt_rendered: false,
            turn_running: false,
            prompt_left: Arc::new(AtomicBool::new(false)),
            recorded: None,
            last_bash_filename: None,
            display_redactor: None,
        }
    }

    /// BUX-1: a fixed width and no color, so another crate's tests can render golden
    /// screens (`with_settings` is test-only in this crate).
    #[doc(hidden)]
    pub fn pin_display_for_tests(&mut self, max_width: usize) {
        self.use_color = false;
        self.max_width = max_width;
    }

    /// BUX-4: another crate's tests drive the TTY-only rows and read the pinned block.
    #[doc(hidden)]
    pub fn pin_tty_for_tests(&mut self) -> &[String] {
        self.is_tty = true;
        &self.last_block
    }

    /// Create a renderer with explicit settings (for testing).
    #[cfg(test)]
    pub fn with_settings(use_color: bool, max_width: usize) -> Self {
        Self {
            use_color,
            max_width,
            turn: 0,
            tool_count: 0,
            last_context_pct: None,
            pending_tool_handle: None,
            background_handle: None,
            input_hint_handle: None,
            agent_handle: None,
            agent_done: Arc::default(),
            agent_notes: Arc::default(),
            milestones: [false; 4],
            milestones_on: false,
            intent_nudge: None,
            bg_panic_logged: std::sync::atomic::AtomicBool::new(false),
            hint_panic_logged: std::sync::atomic::AtomicBool::new(false),
            last_block: Vec::new(),
            last_extra: Vec::new(),
            spinner_label: String::new(),
            spinner_started: Instant::now(),
            current_wait: None,
            ctx_live: Arc::new(AtomicU8::new(CTX_UNKNOWN)),
            compact_at: DEFAULT_COMPACT_AT,
            turn_start: None,
            session_start: Instant::now(),
            cost: CostTally::default(),
            interactive: false,
            model_name: String::new(),
            auth_type: String::new(),
            policy_name: String::new(),
            skill_count: 0,
            mcp_server_count: 0,
            spinner_stop: Arc::new(AtomicBool::new(true)),
            spinner_handle: None,
            strict: None,
            delivery_failed: Arc::new(AtomicBool::new(false)),
            task_status: None,
            status_height: 0,
            is_tty: false,
            run: None,
            owed: HashMap::new(),
            run_gen: 0,
            #[cfg(test)]
            test_ids: (0, Vec::new()),
            step_since: None,
            ac_times: Vec::new(),
            #[cfg(test)]
            status_clock: None,
            #[cfg(test)]
            tty: None,
            #[cfg(test)]
            block_writes: None,
            #[cfg(test)]
            spinner_on_tty: false,
            prompt_rendered: false,
            turn_running: false,
            prompt_left: Arc::new(AtomicBool::new(false)),
            recorded: None,
            last_bash_filename: None,
            display_redactor: None,
        }
    }

    /// Returns true if any stdout write failed. Mirrors `StreamEmitter::delivery_failed()`
    /// for exit code override to `ExitCode::Internal`.
    #[must_use]
    pub fn delivery_failed(&self) -> bool {
        self.delivery_failed.load(Ordering::Relaxed)
    }

    /// Record an internal failure that is not itself a write error. Mirrors
    /// `StreamEmitter::note_delivery_failure()` — chela#832's delivery
    /// watchdog needs a way to exercise this flag from outside the crate in
    /// tests, the same way it already does for `StreamEmitter`.
    pub fn note_delivery_failure(&self) {
        self.delivery_failed.store(true, Ordering::Relaxed);
    }

    pub fn with_strict_delivery(mut self, recorder: Arc<dyn FailureRecorder>) -> Self {
        self.strict = Some(recorder);
        self
    }

    fn record_text_failure(&self, kind: DeliveryFailure, error: &io::Error) {
        if let Some(recorder) = &self.strict {
            recorder.record(kind);
        } else if error.kind() != io::ErrorKind::BrokenPipe {
            self.delivery_failed.store(true, Ordering::Relaxed);
        }
    }

    fn write_and_flush(
        out: &mut dyn Write,
        args: std::fmt::Arguments<'_>,
    ) -> Result<(), (DeliveryFailure, io::Error)> {
        out.write_fmt(args)
            .map_err(|e| (DeliveryFailure::Write, e))?;
        out.flush().map_err(|e| (DeliveryFailure::Flush, e))
    }

    /// chela#1086 M3: show `intent nudge: on|off` in `/status`.
    pub fn set_intent_nudge(&mut self, on: bool) {
        self.intent_nudge = Some(on);
    }

    /// chela#567: show the milestone row (the binary's `milestones` config; off by default).
    pub fn set_milestones(&mut self, on: bool) {
        self.milestones_on = on;
    }

    /// chela#567: a milestone fired; no I/O (the result row's own write re-pins).
    pub fn note_milestone(&mut self, m: Milestone) {
        if let Some(i) = Milestone::ALL.iter().position(|x| *x == m) {
            self.milestones[i] = true;
        }
    }

    /// chela#759: install the running-subagents snapshot (plain-data injection).
    pub fn set_agent_handle(&mut self, handle: AgentHandle) {
        self.agent_handle = Some(handle);
    }

    /// chela#759: where a finished subagent is queued for its line (drained by the renderer).
    pub fn agent_done_inbox(&self) -> Arc<Mutex<Vec<AgentDoneView>>> {
        Arc::clone(&self.agent_done)
    }

    /// R2 I2: where subagent diagnostics are queued (drained by the renderer).
    pub fn agent_note_inbox(&self) -> Arc<Mutex<Vec<String>>> {
        Arc::clone(&self.agent_notes)
    }

    fn take_agent_notes(&self) -> Vec<String> {
        std::mem::take(&mut *self.agent_notes.lock().unwrap_or_else(|e| e.into_inner()))
    }

    /// R2 I2: write the queued notes above the block, in order (also at the idle prompt
    /// and off a TTY: a diagnostic is never dropped).
    fn drain_agent_notes(&mut self) {
        self.drain_agent_notes_to(None);
    }

    /// [`drain_agent_notes`](Self::drain_agent_notes) writing the note lines to `out` when
    /// given (the forced-exit flush's bounded writer, chela#80 item 3).
    fn drain_agent_notes_to(&mut self, out: Option<Box<dyn Write + Send>>) {
        let notes = self.take_agent_notes();
        if !notes.is_empty() {
            self.write_notes_to(&notes, out);
        }
    }

    /// chela#759: write the queued finish lines above the block; they wait at the idle
    /// prompt, and off a TTY they are dropped (the display is TTY-only).
    fn drain_agent_done(&mut self) {
        self.drain_agent_notes();
        if self.is_tty && self.prompt_rendered {
            return;
        }
        let done = std::mem::take(&mut *self.agent_done.lock().unwrap_or_else(|e| e.into_inner()));
        if !self.is_tty {
            return;
        }
        for line in &done {
            if let Some(text) = agent_done_line(line, self.max_width) {
                let (mark, rest) = text.split_at(text.chars().next().map_or(0, char::len_utf8));
                let code = if line.status == "ok" { "32" } else { "31" };
                self.write_note(&format!("{}{rest}", self.fmt_color(code, mark)));
            }
        }
    }

    pub fn set_interactive(&mut self, interactive: bool) {
        self.interactive = interactive;
    }

    pub fn render_welcome(
        &mut self,
        model: &str,
        auth_type: &str,
        policy: &str,
        skill_count: usize,
        mcp_server_count: usize,
    ) {
        self.set_session_info(model, auth_type, policy, skill_count, mcp_server_count);
        self.write_line("");
        self.write_line(&format!(
            "{}{}  {}{}",
            self.fmt_color("1;36", "chela"),
            self.fmt_color("2", &format!(" v{}", crate::BUILD_VERSION)),
            self.fmt_color("1", model),
            self.fmt_color("2", &format!(" via {auth_type} · {policy}")),
        ));
        self.write_line(&self.fmt_color("2", "/skills  /status  /exit"));
        self.write_line("");
    }

    /// chela#545: the state `/status` reports, settable without printing the banner.
    pub fn set_session_info(
        &mut self,
        model: &str,
        auth_type: &str,
        policy: &str,
        skill_count: usize,
        mcp_server_count: usize,
    ) {
        self.model_name = model.to_string();
        self.auth_type = auth_type.to_string();
        self.policy_name = policy.to_string();
        self.skill_count = skill_count;
        self.mcp_server_count = mcp_server_count;
    }

    /// chela#518: update the displayed model after a runtime `/model` switch,
    /// so `/status` and later renders show the ACTIVE model, not the launch one.
    pub fn set_model_name(&mut self, model: &str) {
        self.model_name = model.to_string();
    }

    pub fn render_turn_start(&mut self, turn: u32) {
        self.turn_running = true;
        if turn != self.turn {
            self.turn = turn;
            self.tool_count = 0;
            self.turn_start = Some(Instant::now());
            // chela#1011 UX1: a turn interrupted mid-tool never got its result —
            // the new turn waits on the model, not on that old call.
            self.current_wait = None;
            // chela#1011 UX2 review R1: an errored turn ends without `render_turn_end`;
            // its run is summarised here and its unanswered calls are not owed any more.
            self.flush_run();
            self.owed.clear();
            // chela#517 B7: a new turn makes the next prompt a fresh render.
            self.prompt_rendered = false;
            if self.interactive && self.use_color && turn > 1 {
                self.write_line("");
                let prefix = "── ";
                let label = format!("Turn {turn}");
                let suffix_len = self
                    .max_width
                    .min(80)
                    .saturating_sub(prefix.len() + label.len() + 1);
                let suffix: String = " ".to_string() + &"─".repeat(suffix_len);
                self.write_line(&format!(
                    "{}{}{}",
                    self.fmt_color("2", prefix),
                    self.fmt_color("1;36", &label),
                    self.fmt_color("2", &suffix),
                ));
            }
        }
        // chela#759: finish lines that waited at the idle prompt; running agents re-pin.
        self.drain_agent_done();
        if self.task_status.is_none() && self.status_height == 0 && self.block().is_some() {
            self.repin_status_block();
        }
        self.start_spinner(if turn <= 1 {
            "Initializing"
        } else {
            "Thinking"
        });
    }

    pub fn render_tool_call(&mut self, id: &str, name: &str, input: &str) {
        self.stop_spinner();
        self.tool_count += 1;
        // chela#533 B13: remember the file a cat/grep call touched, for the NEXT result line.
        // chela#1114: scrubbed to one safe line when stored; an all-invisible name is dropped.
        self.last_bash_filename = (name == "bash")
            .then(|| serde_json::from_str::<serde_json::Value>(input).ok())
            .flatten()
            .and_then(|v| {
                v.get("command")
                    .and_then(|c| c.as_str())
                    .map(str::to_string)
            })
            .and_then(|cmd| extract_cat_grep_filename(&cmd))
            .map(|name| crate::scrub::scrub_one_line(&name))
            .filter(|name| !name.chars().all(shows_nothing));
        // chela#517 B1: for bash calls, a `description` field (when the caller
        // provided one) says WHAT the call is for — far more readable than a
        // truncated command that looks identical to its 15 siblings. Fallback
        // to the summarized input when absent (older agents, other harnesses).
        let summary = if name == "bash" {
            bash_call_summary(input)
        } else {
            summarize_tool_input(input)
        };
        // chela#1140: the summary is model-controlled; strip controls/bidi before the cut,
        // keeping today's first-line behaviour.
        let summary = sanitize_one_line(summary.lines().next().unwrap_or(""));
        let prefix = format!("├─ {name}: ");
        let body = self.truncate(&summary, display_width(&prefix)).into_owned();
        // chela#1355: identity comes from the full redacted input, so calls that differ
        // past the width cut stay distinct; `body` is display only.
        let key = tool_run_key(input);
        // chela#1011 UX2: one collapse rule (`ToolRun`). chela#551: task-state tools
        // always print and never touch the run — each call is a state transition
        // the pinned status block shows. chela#1095: the goal tools are state
        // transitions too.
        let task_state = matches!(
            name,
            "set_task_goal"
                | "update_task_ac"
                | "task_phase"
                | "get_goal"
                | "set_goal"
                | "goal_status"
        );
        let hidden = if task_state {
            None
        } else {
            self.run_call_hidden(name, &body, key)
        };
        if let Some(gen) = hidden {
            // The latest call owns its id (a provider may reuse one).
            self.owed
                .insert(id.to_string(), Owed::Hidden(gen, name.to_string()));
            // chela#1011 Invariant: no line is printed here, so the name only.
            self.current_wait = Some(wait_label(name, None));
            self.start_spinner("Running tool");
            return;
        }
        self.owed.insert(id.to_string(), Owed::Printed);
        self.write_line(&self.fmt_color("2", &format!("{prefix}{body}")));
        self.current_wait = Some(wait_label(name, Some(&body)));
        self.start_spinner("Running tool");
    }

    /// chela#1011 UX2: count a non-task-state call into the run; `Some(gen)` = hide it.
    /// Same tool as the open run: an identical call (same full-input `key`, chela#1355)
    /// hides; a differing call hides from the `RUN_THRESHOLD`-th call. Another tool closes
    /// the run and opens one.
    fn run_call_hidden(&mut self, name: &str, body: &str, key: u64) -> Option<u64> {
        if let Some(run) = self.run.as_mut().filter(|r| r.name == name) {
            run.calls += 1;
            let hide = if run.identical && run.key == key {
                true
            } else {
                run.identical = false;
                run.calls >= RUN_THRESHOLD
            };
            run.hidden += usize::from(hide);
            return hide.then_some(run.gen);
        }
        self.flush_run();
        self.run_gen += 1;
        self.run = Some(ToolRun {
            gen: self.run_gen,
            name: name.to_string(),
            key,
            summary: body.to_string(),
            calls: 1,
            identical: true,
            hidden: 0,
            results: 0,
            bytes: 0,
            secs: 0.0,
            errors: 0,
            unknown: 0,
            first_error: None,
        });
        None
    }

    /// chela#1011 UX2: close the open run. Prints one line only when some call
    /// was hidden: `├─ bash: "poll" [×14, no change]` for an identical run, else
    /// `├─ bash: +3 more calls (1.2KB, 0.4s) ✓` (Invariant I1: hidden calls only).
    /// PR #1353 r6: the line fits the width. The first [`run_line_parts`] level that
    /// fits wins (the summary may be cut, to at least 16 cells, before a level drops
    /// whole words); the `✗`/`!` markers are never dropped.
    fn flush_run(&mut self) {
        let Some(run) = self.run.take() else {
            return;
        };
        if run.hidden == 0 {
            return;
        }
        let w = self.max_width;
        let (mut head, mut body, mut rest) = run_line_parts(&run, 3);
        for level in 0..4 {
            let parts = run_line_parts(&run, level);
            let fixed = parts.0.width() + parts.2.iter().map(|s| s.0.width()).sum::<usize>();
            if level == 3 || fixed + parts.1.width().min(16) <= w {
                (head, body, rest) = parts;
                let room = w.saturating_sub(fixed);
                if body.width() > room {
                    body = if room < 4 {
                        String::new()
                    } else {
                        fit_cols(&body, room)
                    };
                }
                break;
            }
        }
        if body.is_empty() {
            head.truncate(head.trim_end().len());
        }
        let mut tail: usize = rest.iter().map(|s| s.0.width()).sum();
        let mut head = fit_run_head(&head, &run.name, w.saturating_sub(tail + body.width()));
        // PR #1353 r8 S3: below the floor only the marks and counts are left, cut at `w`.
        if head.width() + body.width() + tail > w {
            let all = format!(
                "{head}{body}{}",
                rest.iter().map(|s| s.0.as_str()).collect::<String>()
            );
            let blank = rest.iter().take_while(|s| s.0.trim().is_empty()).count();
            rest.drain(..blank);
            match rest.first_mut() {
                Some(first) => first.0 = first.0.trim_start().to_string(),
                None => rest.push((all, "2")),
            }
            if rest.iter().map(|s| s.0.width()).sum::<usize>() > w {
                let bare = rest.iter().map(|s| s.0.as_str()).collect::<String>();
                rest = vec![(fit_cols(&bare, w), "2")];
            }
            (head, body) = (String::new(), String::new());
            tail = rest.iter().map(|s| s.0.width()).sum();
        }
        let plain = head.width() + body.width() + tail;
        // Adjacent dim pieces share one color span, as the line always printed.
        let (mut line, mut dim) = (String::new(), format!("{head}{body}"));
        for (text, color) in rest {
            if color == "2" {
                dim.push_str(&text);
                continue;
            }
            if !dim.is_empty() {
                line.push_str(&self.fmt_color("2", &std::mem::take(&mut dim)));
            }
            match color {
                "" => line.push_str(&text),
                _ => line.push_str(&self.fmt_color(color, &text)),
            }
        }
        if !dim.is_empty() {
            line.push_str(&self.fmt_color("2", &dim));
        }
        // BUX-2 review r1: an error inside the open run says why, like a late error:
        // the redacted reason, markers whole, fitted to what is left of the width.
        if let Some(reason) = run.first_error.filter(|_| run.errors > 0) {
            let room = self.max_width.saturating_sub(plain + 3);
            if let Some(reason) = fit_run_reason(&reason, room) {
                line.push(' ');
                line.push_str(&self.fmt_color("31", &format!("\"{reason}\"")));
            }
        }
        self.write_line(&line);
    }

    /// A late line for a collapsed call: the dim `head`, cut to fit, then `mark`; and its
    /// width in cells. PR #1353 r8 S4: under `├─ …` of room, the mark alone; then its icon.
    fn late_line(&self, head: &str, mark: &str, color: &str) -> (String, usize) {
        let w = self.max_width;
        let room = w.saturating_sub(1 + mark.width());
        if room >= 4 {
            let head = fit_cols(head, room);
            let used = head.width() + 1 + mark.width();
            let line = format!(
                "{} {}",
                self.fmt_color("2", &head),
                self.fmt_color(color, mark)
            );
            return (line, used);
        }
        let icon = mark.split(' ').next().unwrap_or(mark);
        let mark = if mark.width() <= w { mark } else { icon };
        (self.fmt_color(color, mark), mark.width())
    }

    pub fn render_tool_result(
        &mut self,
        id: &str,
        output: &str,
        is_error: bool,
        elapsed: Duration,
    ) {
        self.render_tool_result_shown(id, output, output, is_error, elapsed);
    }

    /// chela#1012 addendum F: [`Self::render_tool_result`] where the error preview shows
    /// `shown` (the redacted, control-free text) while every size — the batch aggregate and
    /// the success `(N chars)` — still counts the ORIGINAL `output`.
    pub fn render_tool_result_shown(
        &mut self,
        id: &str,
        output: &str,
        shown: &str,
        is_error: bool,
        elapsed: Duration,
    ) {
        self.render_tool_result_display(id, output, shown, is_error, elapsed, None);
    }

    /// chela#1142: [`Self::render_tool_result_shown`] plus the executor's display (typed
    /// status label and display-safe preview rows). `None` renders exactly as before; a
    /// display is ignored on an error result.
    pub fn render_tool_result_display(
        &mut self,
        id: &str,
        output: &str,
        shown: &str,
        is_error: bool,
        elapsed: Duration,
        display: Option<&ToolDisplay>,
    ) {
        let display = display.filter(|_| !is_error);
        let failed = display.is_some_and(|d| d.status.failed());
        let unknown = display.is_some_and(|d| d.status.unknown());
        self.stop_spinner();
        // chela#1011 UX1: the tool is done; the spinner now waits on the model.
        self.current_wait = None;
        // chela#1011 UX2 v2 (RESULT-OWNERSHIP-BY-ID): the result's own id decides. A
        // hidden call's result counts into its run only while that run is open; a late
        // error gets its own line; an unknown id (never announced, or cleared) is shown
        // in full. A result never closes the run, so call → result loops collapse too.
        match self.owed.remove(id) {
            None | Some(Owed::Printed) => {
                self.show_tool_result(output, shown, is_error, elapsed, display);
                return;
            }
            Some(Owed::Hidden(gen, name)) => match self.run.as_mut().filter(|r| r.gen == gen) {
                Some(run) => {
                    run.results += 1;
                    run.bytes += output.chars().count();
                    run.secs += elapsed.as_secs_f64();
                    run.errors += usize::from(is_error || failed);
                    run.unknown += usize::from(unknown);
                    if run.first_error.is_none() {
                        if is_error {
                            run.first_error = Some(error_reason(shown));
                        } else if let Some((label, first)) = display.and_then(failed_reason) {
                            // chela#1142: `exit 2: boom`, the fixed label then the
                            // display-safe first preview line (stderr first).
                            run.first_error = Some(match first {
                                Some(first) => format!("{label}: {}", error_reason(&first)),
                                None => label,
                            });
                        }
                    }
                }
                // BUX-3 #1114 item 3: a hidden bash that exited non-zero after its run
                // closed says so, with its fixed label and the first preview line. PR #1353
                // r6 (B3): so does one whose outcome is unknown, `! output limit`.
                None if !is_error && (failed || unknown) => {
                    let Some(d) = display else { return };
                    let Some(label) = d.status.label() else {
                        return;
                    };
                    let first = match &d.preview {
                        Preview::Lines { lines, .. } => lines.first().cloned(),
                        Preview::Unavailable => None,
                    };
                    let (verb, color, icon) = if failed {
                        (" failed", "31", "✗")
                    } else {
                        ("", "33", "!")
                    };
                    let head = format!("├─ {name}: a collapsed call{verb}");
                    let (mut out, used) = self.late_line(&head, &format!("{icon} {label}"), color);
                    let room = self.max_width.saturating_sub(used + 3);
                    let reason =
                        fit_keeping_markers(&error_reason(&first.unwrap_or_default()), room);
                    if !reason.is_empty() && reason != "…" {
                        out.push(' ');
                        out.push_str(&self.fmt_color(color, &format!("\"{reason}\"")));
                    }
                    self.write_line(&out);
                }
                None if is_error => {
                    // BUX-1 P1: the whole line fits the width in display cells.
                    let head = format!("├─ {name}: a collapsed call failed");
                    let (mut out, used) = self.late_line(&head, "✗", "31");
                    // chela#1045: say why, with the same reason text as a printed call's result.
                    let room = self.max_width.saturating_sub(used + 3);
                    let reason = fit_keeping_markers(&error_reason(shown), room);
                    if !reason.is_empty() && reason != "…" {
                        out.push(' ');
                        out.push_str(&self.fmt_color("31", &format!("\"{reason}\"")));
                    }
                    self.write_line(&out);
                }
                None => {}
            },
        }
        // B13: a hidden result must not leave its file name for a later result.
        self.last_bash_filename = None;
        self.start_spinner("Thinking");
    }

    /// Test-only: a call with the next generated id (`c1`, `c2`, …).
    #[cfg(test)]
    fn call_t(&mut self, name: &str, input: &str) {
        self.test_ids.0 += 1;
        let id = format!("c{}", self.test_ids.0);
        self.test_ids.1.push(id.clone());
        self.render_tool_call(&id, name, input);
    }

    /// Test-only: the result of the oldest call made with `call_t` that has none yet.
    #[cfg(test)]
    fn result_t(&mut self, output: &str, is_error: bool, elapsed: Duration) {
        let id = if self.test_ids.1.is_empty() {
            "unannounced".to_string()
        } else {
            self.test_ids.1.remove(0)
        };
        self.render_tool_result(&id, output, is_error, elapsed);
    }

    fn show_tool_result(
        &mut self,
        output: &str,
        shown: &str,
        is_error: bool,
        elapsed: Duration,
        display: Option<&ToolDisplay>,
    ) {
        let status = display.map_or(ResultStatus::Clean, |d| d.status);
        // chela#1142: red for an error or a failed command, yellow for an unknown outcome.
        let color = if is_error || status.failed() {
            "31"
        } else if status.unknown() {
            "33"
        } else {
            "32"
        };
        let icon = match color {
            "31" => self.fmt_color(color, "✗"),
            "33" => self.fmt_color(color, "!"),
            _ => self.fmt_color(color, "✓"),
        };
        let secs = elapsed.as_secs_f64();
        // chela#517 B2: an error result shows WHY it failed — the first line
        // of the error output (up to 60 chars, char-boundary safe) instead of
        // a bare char count. `(N chars)` stays for success results, where the
        // full output is already visible above.
        if is_error {
            let reason = error_reason(shown);
            let meta = format!("{secs:.1}s");
            self.write_line(&format!(
                "{} {icon} {} {}",
                self.fmt_color("2", "│  └─"),
                self.fmt_color("31", &format!("\"{reason}\"")),
                self.fmt_color("2", &meta),
            ));
        } else {
            let len = output.chars().count();
            // chela#533 B13: prepend the cat/grep filename, if any.
            let meta = match self.last_bash_filename.take() {
                Some(f) => format!("{f} ({len} chars) {secs:.1}s"),
                None => format!("({len} chars) {secs:.1}s"),
            };
            match status.label() {
                Some(label) => self.write_line(&format!(
                    "{} {icon} {} {}",
                    self.fmt_color("2", "│  └─"),
                    self.fmt_color(color, &label),
                    self.fmt_color("2", &meta),
                )),
                None => self.write_line(&format!(
                    "{} {icon} {}",
                    self.fmt_color("2", "│  └─"),
                    self.fmt_color("2", &meta),
                )),
            }
            if let Some(display) = display {
                self.write_preview(&display.preview);
            }
        }
        self.start_spinner("Thinking");
    }

    /// chela#1142: the preview rows under a result, `│     <line>`, each cut to the width
    /// without splitting a `[REDACTED…]` marker, then `+K lines`; or one fixed row when
    /// the complete output is not known.
    fn write_preview(&mut self, preview: &Preview) {
        const INDENT: &str = "│     ";
        let room = self.max_width.saturating_sub(6);
        let rows: Vec<String> = match preview {
            Preview::Unavailable => vec!["(details unavailable)".to_string()],
            Preview::Lines { lines, more } => {
                let mut rows = lines.clone();
                if *more > 0 {
                    let noun = if *more == 1 { "line" } else { "lines" };
                    rows.push(format!("+{more} {noun}"));
                }
                rows
            }
        };
        for row in rows {
            let row = fit_keeping_markers(&row, room);
            self.write_line(&self.fmt_color("2", &format!("{INDENT}{row}")));
        }
    }

    pub fn render_message(&mut self, text: &str) {
        self.stop_spinner();
        // chela#1011 UX2: assistant text between tool calls closes the run.
        self.flush_run();
        let trimmed = text.trim();
        if trimmed.is_empty() {
            return;
        }
        self.write_line("");
        let lines: Vec<&str> = trimmed.lines().collect();
        let mut i = 0;
        while i < lines.len() {
            if let Some(end) = detect_table_block(&lines, i) {
                let rows = parse_table(&lines[i..end]);
                if !rows.is_empty() {
                    for rendered in self.render_table(&rows) {
                        self.write_line(&rendered);
                    }
                }
                i = end;
            } else {
                let sanitized = sanitize_line(lines[i]);
                self.write_line(&self.render_markdown_line(&sanitized));
                i += 1;
            }
        }
        self.write_line("");
        self.write_line("");
    }

    pub fn render_turn_end(
        &mut self,
        stop_reason: &str,
        cost: Option<f64>,
        usage: Option<&UsageTotals>,
        context_exhausted: bool,
        iterations: usize,
    ) {
        self.stop_spinner();
        self.turn_running = false;
        self.drain_agent_done();
        // chela#1011 UX2: a turn ending closes the run; no result is still owed.
        self.flush_run();
        self.owed.clear();
        self.cost.add(cost, usage);
        let cost_str = cost_label(cost, usage.is_some_and(|u| u.is_partial()));
        let ctx_str = self
            .last_context_pct
            .map(|pct| format!("{pct}%"))
            .unwrap_or_else(|| "?".to_string());
        let is_ok = stop_reason == "done" || stop_reason == "assistant_stopped";
        let icon = if is_ok {
            self.fmt_color("32", "✔")
        } else {
            self.fmt_color("33", "!")
        };
        let summary = format!(" Turn {}", self.turn);
        let mut meta = format!(
            " {cost_str} · {ctx_str} context · {} tools · {iterations} iters",
            self.tool_count
        );
        if let Some(start) = self.turn_start {
            let _ = write!(meta, " · {}", format_elapsed(start.elapsed()));
        }
        // chela#1011 UX1 (item 7): when the turn finished, local 24 h time.
        let finish = if stop_reason == "interrupted" {
            "interrupted"
        } else {
            "done"
        };
        let _ = write!(meta, " · {finish} {}", local_hhmm());
        if context_exhausted {
            meta.push_str(" [context exhausted]");
        }
        self.write_line(&format!(
            "{}{}{}",
            icon,
            self.fmt_color("1", &summary),
            self.fmt_color("2", &meta),
        ));
        self.write_line("");
    }

    /// chela#871 R3: add a turn's spend to the running cost without drawing a turn line —
    /// an error turn the session survives shows its error only, as before, but `/status`
    /// and the session end still count what it spent.
    pub fn add_turn_cost(&mut self, cost: Option<f64>, usage: Option<&UsageTotals>) {
        // chela#759 r4 I1: the error turn ends here (no `render_turn_end`).
        self.turn_running = false;
        self.cost.add(cost, usage);
    }

    /// chela#869 R3 (codex AC7): the session's spend is the process ledger's — every call,
    /// a `/compact` summariser after the last turn too — so `/status` and the session end
    /// read it from there instead of the closed turns alone.
    pub fn set_session_spend(&mut self, cost: Option<f64>, usage: Option<&UsageTotals>) {
        self.cost = CostTally::default();
        self.cost.add(cost, usage);
    }

    pub fn re_arm_prompt(&mut self) {
        self.prompt_rendered = false;
    }

    pub fn render_prompt_block(&mut self) {
        // chela#517 B7: the prompt block ends with raw cursor positioning
        // (`❯` then cursor-up/left escapes on a TTY). Rendering it twice
        // without an intervening turn replays that dance on the wrong line
        // and corrupts the cursor. The observed double prompt was two empty
        // inputs in a row — identical blocks, nothing between. Skip the
        // second and later renders until `render_turn_start` re-arms.
        // chela#1345 r4: a line echoed below it moved the cursor off this prompt.
        if self.prompt_rendered && !self.prompt_left.load(Ordering::SeqCst) {
            return;
        }
        // chela#549: clear a stale status block before the prompt. When the
        // model completes a task logically (all ACs passed or phase="done")
        // but ends the turn with AssistantStopped instead of calling `done`,
        // the block never gets cleared by render_task_separator. Leaving it
        // pinned causes write_line's lift/repin to sandwich the block between
        // the separator and the ❯ prompt, desyncing cursor position and
        // hiding user-typed text.
        if let Some(status) = &self.task_status {
            let all_passed =
                !status.acs.is_empty() && status.acs.iter().all(|(_, _, m)| *m == AcMark::Passed);
            if all_passed || status.phase == "done" {
                self.clear_task_status();
            }
        }
        // chela#759 D2: an agent-only block is never left over the idle prompt.
        self.turn_running = false;
        if self.task_status.is_none() && self.status_height > 0 {
            self.stop_spinner();
            self.clear_status_block();
        }
        let rule: String = "─".repeat(self.max_width.min(80));
        self.write_line(&self.fmt_color("2", &rule));
        self.write_line("");
        let is_tty = {
            use std::io::IsTerminal;
            io::stdout().is_terminal()
        };
        let mut out = self.term(false);
        let seq = if !is_tty {
            "❯ "
        } else if self.use_color {
            "\x1b[1;36m❯\x1b[0m \n\x1b[1A\x1b[2C"
        } else {
            "❯ \n\x1b[1A\x1b[2C"
        };
        // chela#832 review (Important, security-reviewer): a broken pipe is
        // deliberately NOT a delivery failure here either — same contract as
        // `StreamEmitter::emit_lossy` (lib.rs). Since chela#832's delivery
        // watchdog now cancels the turn on `delivery_failed`, flagging an
        // ordinary `| head` consumer walking away would cancel in-flight work
        // for no reason.
        if let Err((kind, error)) = Self::write_and_flush(&mut out, format_args!("{seq}")) {
            self.record_text_failure(kind, &error);
            if self.strict.is_none() && error.kind() != io::ErrorKind::BrokenPipe {
                crate::feprintln!("chela: text render write failed: {error}");
            }
        }
        if self.strict.is_none() {
            let _ = out.flush();
        }
        // chela#543: mark rendered only AFTER the writes — write_line now
        // re-arms the flag on every output, and this method's own write_line
        // calls (rule + blank) must not leave the guard disarmed for the
        // second-empty-input case it exists for.
        self.prompt_rendered = true;
    }

    /// chela#547: unified output block for non-task commands (/model,
    /// /status, /skills). Title bold, each line dim, colors gated on
    /// `use_color`, and the prompt auto re-arms (chela#543's write_line
    /// handles it) — a new non-task command needs only this one call.
    pub fn render_info_block(&mut self, title: &str, lines: &[&str]) {
        self.write_line("");
        self.write_line(&self.fmt_color("1", title));
        for line in lines {
            self.write_line(&self.fmt_color("2", line));
        }
        self.write_line("");
    }

    /// chela#538: one `/model` chain entry, #530 status-bar color style:
    /// model name bold white, `[active]` green, `→` separators dim. In
    /// no-color mode the output is byte-identical to the plain text.
    pub fn fmt_model_chain_entry(&self, model: &str, is_active: bool) -> String {
        let name = self.fmt_color("1", model);
        if is_active {
            format!("{name}{}", self.fmt_color("32", " [active]"))
        } else {
            name
        }
    }

    /// chela#538: dim ` → ` separator for the compact chain.
    pub fn fmt_chain_separator(&self) -> String {
        self.fmt_color("2", " → ")
    }

    /// chela#538: dim provider-group header for `--list`.
    pub fn fmt_provider_header(&self, provider: &str) -> String {
        self.fmt_color("2", &format!("{provider}:"))
    }

    /// chela#538: one `--list` model line — bold white name, green
    /// `[active]`, green/red auth tag.
    pub fn fmt_model_list_line(
        &self,
        model: &str,
        is_active: bool,
        auth_ok: Option<bool>,
    ) -> String {
        let mut line = format!("  {}", self.fmt_color("1", model));
        if is_active {
            line.push_str(&self.fmt_color("32", " [active]"));
        }
        match auth_ok {
            Some(true) => line.push_str(&self.fmt_color("32", " [ok]")),
            Some(false) => line.push_str(&self.fmt_color("31", " [expired]")),
            None => {}
        }
        line
    }

    /// chela#538: cyan MODEL switch banner (matches the ═══ style).
    pub fn fmt_model_banner(&self, from: &str, to: &str) -> String {
        self.fmt_color("1;36", &format!("═══ MODEL: {from} → {to} ═══"))
    }

    /// `&mut self` since chela#543: `write_line` re-arms the prompt flag.
    /// chela#547: routed through [`Self::render_info_block`] — same fields,
    /// unified title/line styling and prompt re-arm as /model and /skills.
    pub fn render_status(&mut self) {
        let lines = self.status_lines();
        let refs: Vec<&str> = lines.iter().map(String::as_str).collect();
        self.render_info_block("Status", &refs);
    }

    /// chela#545: the `/status` body, shared by [`Self::render_status`] and `--self-test`.
    #[must_use]
    pub fn status_lines(&self) -> Vec<String> {
        let elapsed = format_elapsed(self.session_start.elapsed());
        let cost_str = self.session_cost();
        // Review S1 (round 1): the ctx threshold color (red at the compact
        // point / yellow ≥70, chela#1011) and the Model/Cost cyan were deliberate #517 B8-B10
        // features — restore them as inner spans; render_info_block's dim
        // wrapper sits outside them, matching the old label-dim/value-cyan
        // look.
        let (ctx_label, ctx_color) = match self.last_context_pct {
            Some(pct) => (format!("{pct}%"), ctx_threshold_color(pct, self.compact_at)),
            None => ("?".to_string(), "2"),
        };
        let mut lines = vec![
            format!("  Model      {}", self.fmt_color("36", &self.model_name)),
            format!("  Auth       {}", self.auth_type),
            format!("  Policy     {}", self.policy_name),
            format!("  Session    {} turns · {elapsed}", self.turn),
            format!("  Cost       {}", self.fmt_color("36", &cost_str)),
            format!(
                "  Context    {}{}",
                self.fmt_color(ctx_color, &ctx_label),
                self.fmt_color("2", " used")
            ),
            format!("  Skills     {} discovered", self.skill_count),
            format!("  MCP        {} servers ✓", self.mcp_server_count),
        ];
        if let Some(on) = self.intent_nudge {
            let state = if on { "on" } else { "off" };
            lines.push(format!("  Nudge      intent nudge: {state}"));
        }
        lines
    }

    /// chela#869: `/status` and session-end cost — `n/a` before any spend, and never a bare
    /// `$X` once some turn's spend is missing from the total.
    fn session_cost(&self) -> String {
        if self.cost.partial || self.cost.usd > 0.0 {
            self.cost.label()
        } else {
            "n/a".to_string()
        }
    }

    pub fn render_session_end(&mut self) {
        let elapsed = format_elapsed(self.session_start.elapsed());
        let turns = self.turn;
        let cost = self.session_cost();
        let ctx = self
            .last_context_pct
            .map(|p| format!("{p}%"))
            .unwrap_or_else(|| "?".to_string());
        let rule: String = "─".repeat(self.max_width.min(80));
        self.write_line(&self.fmt_color("2", &rule));
        self.write_line(&self.fmt_color(
            "2",
            &format!("Session: {turns} turns · {cost} total · {ctx} context · {elapsed}"),
        ));
    }

    /// Reset per-task display state for the next task in a persistent (interactive)
    /// session.
    ///
    /// Stops any running spinner, clears task-scoped counters and cost, and restarts the
    /// session clock for the next task. Preserves persistent metadata: the interactive
    /// flag, terminal properties (`use_color`, `max_width`), model/auth/policy labels,
    /// skill/MCP counts, and — critically — the `delivery_failed` flag, which is
    /// infrastructure-fatal regardless of task boundary (a broken stdout pipe does not
    /// heal on a task boundary).
    pub fn render_task_separator(
        &mut self,
        task_number: u32,
        turns: u32,
        cost: &str,
        outcome: &str,
    ) {
        // chela#348 review M3: the separator IS the interactive task boundary —
        // drop the completed task's block so it cannot pin into the next task.
        self.clear_task_status();
        self.write_line(&fmt_task_separator_line(task_number, turns, cost, outcome));
    }

    pub fn reset_session(&mut self) {
        self.stop_spinner();
        self.flush_run();
        self.owed.clear();
        self.clear_status_block();
        self.task_status = None;
        self.step_since = None;
        self.ac_times.clear();
        self.milestones = [false; 4];
        self.turn = 0;
        self.tool_count = 0;
        self.last_context_pct = None;
        self.turn_start = None;
        self.session_start = Instant::now();
        self.cost = CostTally::default();
    }

    pub fn render_skill_loaded(&mut self, skill_name: &str) {
        self.write_line(&self.fmt_color("36", &format!("Loaded skill: {skill_name}")));
    }

    /// chela#877: `message` is often an `ApiError` Display — a provider's
    /// `error_type`, `message` and raw body — so it passes through
    /// [`sanitize_one_line`] before it reaches the terminal.
    pub fn render_error(&mut self, code: &str, message: &str, _fatal: bool) {
        let display = self.display_redactor.clone();
        let redact = |text: &str| {
            display
                .as_ref()
                .map_or_else(|| text.to_string(), |r| r(text))
        };
        self.render_error_line(&error_line(code, message, &redact));
    }

    /// chela#541: an error line built already ([`error_line`], or from the same text).
    pub fn render_error_line(&mut self, line: &str) {
        self.stop_spinner();
        // chela#1011 UX2 v2: the open run's summary comes before the error line.
        self.flush_run();
        self.write_line(&self.fmt_color("31", line));
    }

    pub fn render_compact(&mut self, before: usize, after: usize) {
        self.stop_spinner();
        let line = format!("Compact: {before} → {after} tokens");
        self.write_line(&self.fmt_color("2;33", &line));
        self.start_spinner("Thinking");
    }

    /// chela#936: one line for a compaction outcome the kernel reported
    /// (`compact_blocked`, `compact_hook_failed`, `compact_veto_overridden`,
    /// `post_compact_context_added`, …). `write_line` re-arms the prompt, so
    /// the caller's next `render_prompt_block` draws a fresh one — a blocked
    /// `/compact` no longer leaves `❯ /compact` on screen looking unsent.
    /// `mid_turn` (an auto compaction) restarts the spinner; a manual
    /// `/compact` runs between turns, where no spinner belongs.
    pub fn render_compact_notice(&mut self, code: &str, reason: Option<&str>, mid_turn: bool) {
        self.stop_spinner();
        let (color, line) = compact_notice_line(code, reason);
        self.write_line(&self.fmt_color(color, &line));
        if mid_turn {
            self.start_spinner("Thinking");
        }
    }

    /// Keep a copy of every line written from now on (chela#936).
    pub fn record_lines(&mut self) {
        self.recorded.get_or_insert_with(Vec::new);
    }

    /// The lines kept since [`Self::record_lines`]; empty when not recording.
    #[must_use]
    pub fn recorded_lines(&self) -> &[String] {
        self.recorded.as_deref().unwrap_or(&[])
    }

    pub fn render_policy_block(&mut self, policy_id: &str, reason: &str) {
        self.stop_spinner();
        let line = format!("⚠ [{policy_id}] {reason}");
        self.write_line(&self.fmt_color("33", &line));
        self.start_spinner("Thinking");
    }

    /// chela#517 B3: render an in-process event as a visually distinct
    /// notification line DURING what would otherwise be spinner-only output.
    ///
    /// Mirrors [`Self::render_policy_block`] exactly: stop the spinner, write
    /// one line, restart the spinner. Main-thread only — callers are
    /// `TurnObserver` callbacks (`on_policy_block`, `on_phase_change`,
    /// delegation state changes), which the kernel invokes on the thread
    /// running the turn. No shared queue, no spinner-thread drain; a
    /// stdin-based ping notification would need a reader thread and is
    /// deliberately out of scope (deferred to its own design issue).
    pub fn render_notification(&mut self, kind: &str, msg: &str) {
        self.stop_spinner();
        let icon = match kind {
            "delegation" => "📨",
            "warning" => "⚠",
            "phase" => "⟳",
            _ => "ℹ",
        };
        let line = format!("┃ {icon} {msg}");
        self.write_line(&self.fmt_color("36", &line));
        self.start_spinner("Thinking");
    }

    /// Render the /skills listing, optionally filtered by prefix.
    /// chela#547: routed through [`Self::render_info_block`] — unified title
    /// and line styling, prompt auto re-arm. The trailing fake `❯` line the
    /// pre-#543 version drew is gone: the REPL renders the real prompt block
    /// right after, and write_line's auto re-arm guarantees it lands.
    pub fn render_skill_list(&mut self, skills: &[(String, String)], filter: Option<&str>) {
        let (title, lines, _) = skill_list_lines(skills, filter, usize::MAX, &str::to_string);
        if lines.is_empty() {
            self.render_info_block("Skills", &[&title]);
            return;
        }
        let refs: Vec<&str> = lines.iter().map(String::as_str).collect();
        self.render_info_block(&title, &refs);
        self.write_line(&self.fmt_color("2", "Type /skills <prefix> to filter."));
    }

    /// Update last known context usage percentage. The spinner shows it if running.
    /// chela#1011 UX1: also feeds the running spinner live; clamped so `CTX_UNKNOWN` stays unique.
    pub fn render_context_usage(&mut self, pct: u8) {
        let pct = pct.min(100);
        self.last_context_pct = Some(pct);
        self.ctx_live.store(pct, Ordering::Relaxed);
    }

    /// chela#1011 UX1: the auto-compact point, where the ctx % turns red. 0 and values
    /// above 100 are ignored (the default 80 stays).
    pub fn set_compact_threshold(&mut self, pct: u8) {
        if (1..=100).contains(&pct) {
            self.compact_at = pct;
        }
    }

    /// Install the live pending-tool handle (chela#827 PR-C): the binary
    /// passes `CancellationToken::pending_op_handle()` here once a session token is
    /// installed, so the spinner can show a non-preemptible tool's name
    /// without this crate depending on `chela-kernel`. Never set in one-shot
    /// (`-p`) mode, where no session token exists — the spinner then uses
    /// its generic elapsed-time phrase.
    pub fn set_pending_tool_handle(&mut self, handle: Arc<Mutex<Option<String>>>) {
        self.pending_tool_handle = Some(handle);
    }

    /// chela#1011 UX4: install the background snapshot (same plain-data injection as
    /// `set_pending_tool_handle`).
    pub fn set_background_handle(&mut self, handle: BackgroundHandle) {
        self.background_handle = Some(handle);
    }

    /// chela#1378: install the registered-secret redactor applied by [`Self::render_error`].
    pub fn set_display_redactor(&mut self, redact: DisplayRedactor) {
        self.display_redactor = Some(redact);
    }

    /// chela#1011 UX6: install the busy hint source (same plain-data injection).
    pub fn set_input_hint_handle(&mut self, handle: InputHintHandle) {
        self.input_hint_handle = Some(handle);
    }

    /// chela#1011 UX6: lines waiting while a turn runs; a panicking handle gives none.
    fn input_hint(&self) -> Option<usize> {
        self.input_hint_handle.as_ref().and_then(|handle| {
            std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| handle())).unwrap_or_else(
                |_| {
                    if !self.hint_panic_logged.swap(true, Ordering::SeqCst) {
                        let _ = writeln!(
                            crate::scrub::FinalMaskWriter::new(std::io::stderr()),
                            "chela: input hint unavailable (its handle panicked)"
                        );
                    }
                    None
                },
            )
        })
    }

    /// chela#1011 UX4: the running background work. chela#1053 M2: a handle that panics
    /// is `Err` (state unavailable), never "nothing running", and never takes the
    /// renderer down; the first panic is said once on stderr.
    fn background_views(&self) -> Result<Vec<BgView>, ()> {
        let Some(handle) = self.background_handle.as_ref() else {
            return Ok(Vec::new());
        };
        std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| handle())).map_err(|_| {
            if !self.bg_panic_logged.swap(true, Ordering::SeqCst) {
                let _ = writeln!(
                    crate::scrub::FinalMaskWriter::new(std::io::stderr()),
                    "chela: background state unavailable (its snapshot panicked)"
                );
            }
        })
    }

    /// chela#1011 UX4: `/bg` — every running background agent and monitor.
    pub fn render_bg_list(&mut self) {
        self.stop_spinner();
        let lines = match self.background_views() {
            Ok(views) => bg_list_lines(&views, self.max_width),
            Err(()) => vec![BG_UNAVAILABLE_LIST.to_string()],
        };
        for line in lines {
            self.write_line(&line);
        }
    }

    /// chela#1011 UX4: the status block, plus on a TTY one dim tray row of background
    /// work and (UX6) one dim hint row while a turn runs. Each handle is called once;
    /// the same lines are written and measured.
    #[cfg(test)]
    fn status_block_lines(&self, status: &TaskStatus) -> Vec<String> {
        self.status_block(status).0
    }

    /// The block's lines and, separately, the tray and hint rows they end with.
    fn status_block(&self, status: &TaskStatus) -> (Vec<String>, Vec<String>) {
        let mut lines = self.build_task_status_lines(status);
        let extra = self.status_extra_rows();
        lines.extend(extra.iter().cloned());
        (lines, extra)
    }

    /// The tray and hint rows (TTY only): the rows of a block that change without a new
    /// snapshot. The header rows tick with the elapsed timer, so they are not compared.
    fn status_extra_rows(&self) -> Vec<String> {
        let mut rows = Vec::new();
        if self.is_tty {
            // chela#759: agent rows first; one row (counts) under a tall AC list (R11).
            let many_acs = self.task_status.as_ref().is_some_and(|t| t.acs.len() > 10);
            rows = self.agent_block_rows(if many_acs { 1 } else { 4 });
            let tray = match self.background_views() {
                Ok(views) => tray_line(&views, self.max_width),
                Err(()) => Some(fit_cols(BG_UNAVAILABLE_TRAY, self.max_width)),
            };
            if let Some(tray) = tray {
                rows.push(self.fmt_color("2", &tray));
            }
            if let Some(depth) = self.input_hint() {
                rows.push(self.fmt_color("2", &input_hint_line(depth, self.max_width)));
            }
        }
        rows
    }

    /// chela#759: the dim agent rows (TTY only; a panicking handle shows one fixed row).
    fn agent_block_rows(&self, budget: usize) -> Vec<String> {
        let Some(handle) = self.agent_handle.as_ref().filter(|_| self.is_tty) else {
            return Vec::new();
        };
        let rows = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| handle()))
            .map(|views| agent_rows(&views, self.max_width, budget))
            .unwrap_or_else(|_| vec![fit_cols("⧗ agent progress unavailable", self.max_width)]);
        rows.iter().map(|r| self.fmt_color("2", r)).collect()
    }

    /// chela#759 D2: the pinned block and its changing rows: the task block when a task is
    /// set; else, while a turn runs, the agent rows alone; else nothing.
    fn block(&self) -> Option<(Vec<String>, Vec<String>)> {
        if let Some(status) = &self.task_status {
            return Some(self.status_block(status));
        }
        let rows = if self.turn_running {
            self.agent_block_rows(4)
        } else {
            Vec::new()
        };
        (!rows.is_empty()).then(|| (rows.clone(), rows))
    }

    /// chela#1011 UX6: re-draw a pinned status block (the hint row goes when the turn
    /// ends); nothing when no block is shown, and nothing off a TTY, where printed
    /// blocks are history and there is no hint row.
    pub fn refresh_status_block(&mut self) {
        // chela#1345: not over the idle prompt (drawn below the block); the turn re-pins.
        // chela#759: queued finish lines first (they wait at the idle prompt).
        self.drain_agent_done();
        if !self.is_tty || self.prompt_rendered {
            return;
        }
        // chela#759 D2: with no task, an agent-only block may appear from nothing.
        let block = self.block();
        let unpinned = self.status_height == 0 && (self.task_status.is_some() || block.is_none());
        let extra = block.map(|b| b.1).unwrap_or_default();
        if unpinned || self.status_height > 0 && extra == self.last_extra {
            return;
        }
        // chela#1078 r1: a running spinner is resumed (same label, same start), so typing
        // mid-turn does not make it vanish; an idle prompt has none and nothing changed.
        let resume = self.running_spinner();
        self.stop_spinner();
        self.repin_status_block();
        if let Some((label, started)) = resume {
            self.start_spinner_at(&label, started);
        }
    }

    /// chela#1078 F1 / chela#1345: a stdin-thread note (queued, STOP, steer) on stderr,
    /// ABOVE a pinned block and under the renderer lock. Written raw it landed below
    /// the block, so the next re-pin's cursor-up stopped a row short: the old header
    /// stayed pinned and the note was cleared. Not over an idle prompt (drawn below).
    pub fn write_note(&mut self, note: &str) {
        self.write_notes(&[note]);
    }

    /// `write_note` for several lines under one lift and re-pin.
    fn write_notes(&mut self, notes: &[impl AsRef<str>]) {
        self.write_notes_to(notes, None);
    }

    /// [`write_notes`](Self::write_notes) with the note lines going to `out` instead of the
    /// terminal's stderr when given; the block lift and re-pin still use the terminal.
    fn write_notes_to(&mut self, notes: &[impl AsRef<str>], out: Option<Box<dyn Write + Send>>) {
        let resume = self.running_spinner();
        self.stop_spinner();
        let left = self.take_prompt_left();
        let pinned = left || self.is_tty && self.status_height > 0 && !self.prompt_rendered;
        if pinned {
            self.clear_status_block();
        }
        let mut err = self.note_sink(out);
        for note in notes {
            let _ = writeln!(err, "{}", note.as_ref());
        }
        drop(err);
        if pinned {
            self.repin_status_block();
        }
        if let Some((label, started)) = resume {
            self.start_spinner_at(&label, started);
        }
    }

    /// chela#1345 r4: the stdin thread's lock-free mark for a newline echoed at the idle
    /// prompt (see [`note_shared`]).
    pub fn prompt_left_handle(&self) -> Arc<AtomicBool> {
        Arc::clone(&self.prompt_left)
    }

    /// chela#1345: a line echoed at the idle prompt moved the cursor below the block by
    /// rows a lift cannot count, so that block is history and is pinned anew below the
    /// line (no cursor-up). Taken once per mark, however many lines were echoed (a
    /// paste), and only for a block pinned on a TTY: `true` = the caller re-pins.
    fn take_prompt_left(&mut self) -> bool {
        if !self.prompt_left.swap(false, Ordering::SeqCst)
            || !self.is_tty
            || self.status_height == 0
        {
            return false;
        }
        self.stop_spinner();
        self.status_height = 0;
        self.prompt_rendered = false;
        true
    }

    /// The running spinner's label and start, to resume it after a redraw.
    fn running_spinner(&self) -> Option<(String, Instant)> {
        (self.spinner_handle.is_some() && !self.spinner_stop.load(Ordering::Relaxed))
            .then(|| (self.spinner_label.clone(), self.spinner_started))
    }

    /// Where note lines go: `out` when given, else the terminal's stderr; in tests the fake
    /// terminal still wins when installed.
    fn note_sink(&self, out: Option<Box<dyn Write + Send>>) -> Box<dyn Write> {
        #[cfg(test)]
        if self.tty.is_some() {
            return self.term(true);
        }
        match out {
            Some(writer) => Box::new(crate::scrub::FinalMaskWriter::new(writer)),
            None => self.term(true),
        }
    }

    /// The terminal: stdout, or stderr for notes; in tests the fake one when installed.
    /// chela#512: every renderer write goes through here, so this is its final write.
    fn term(&self, stderr: bool) -> Box<dyn Write> {
        let out: Box<dyn Write> = if stderr {
            Box::new(io::stderr())
        } else {
            Box::new(io::stdout())
        };
        #[cfg(test)]
        let out: Box<dyn Write> = match &self.tty {
            Some(tty) => Box::new(TtyTap(Arc::clone(tty), self.block_writes)),
            None => out,
        };
        Box::new(crate::scrub::FinalMaskWriter::new(out))
    }

    /// Visual rows `lines` occupy (chela#554: a wrapped line takes several rows).
    fn block_rows(&self, lines: &[String]) -> usize {
        lines
            .iter()
            .map(|line| visual_rows(strip_ansi_display_width(line), self.max_width))
            .sum()
    }

    // --- Task status block (chela#348) ---

    /// Store a task-status snapshot and pin it to the bottom of the output.
    ///
    /// On a TTY the block is rewritten in place via ANSI cursor control; when
    /// piped, it is printed once per CHANGE (dedup by `PartialEq`) so the log
    /// stays readable. Public: called by the binary's TextObserver.
    ///
    /// Stops the spinner first (review H1): the spinner thread writes to
    /// stdout every 100ms without holding the renderer mutex, so ANSI cursor
    /// warps must not race it — same stop-before-write discipline as every
    /// other render method.
    pub fn render_task_status(&mut self, status: TaskStatus) {
        // Review M1: an unchanged block is not re-rendered. chela#1053 M3: unchanged
        // means the rendered lines (tray and hint rows included), not just the snapshot.
        if self.task_status.as_ref() == Some(&status)
            && self.status_height > 0
            && self.status_extra_rows() == self.last_extra
        {
            return;
        }
        self.stop_spinner();
        let now = self.status_now();
        self.track_status(&status, now);
        self.task_status = Some(status);
        self.repin_status_block();
    }

    /// chela#1011 UX2: advance the step and per-AC timers from a new snapshot.
    /// A new label is a new task (it may reuse `ac1`), so its timers start over.
    fn track_status(&mut self, status: &TaskStatus, now: Instant) {
        if self
            .task_status
            .as_ref()
            .is_some_and(|s| s.label != status.label)
        {
            self.step_since = None;
            self.ac_times.clear();
            self.milestones = [false; 4];
        }
        let step_changed = match &self.step_since {
            Some((phase, step, _)) => *phase != status.phase || *step != status.phase_step,
            None => true,
        };
        if step_changed {
            self.step_since = Some((status.phase.clone(), status.phase_step, now));
        }
        self.ac_times
            .retain(|t| status.acs.iter().any(|(id, _, _)| *id == t.id));
        for (id, _, mark) in &status.acs {
            let Some(timer) = self.ac_times.iter_mut().find(|t| t.id == *id) else {
                // Already passed when first seen: the time it took is unknown.
                let since = (*mark != AcMark::Passed).then_some(now);
                self.ac_times.push(AcTimer {
                    id: id.clone(),
                    since,
                    took: None,
                });
                continue;
            };
            match mark {
                AcMark::Passed if timer.took.is_none() => {
                    timer.took = timer.since.map(|t| now.saturating_duration_since(t));
                }
                AcMark::Pending => {
                    timer.took = None;
                    timer.since.get_or_insert(now);
                }
                _ => {}
            }
        }
    }

    /// chela#1011 UX2: the one clock read for the status timers.
    fn status_now(&self) -> Instant {
        #[cfg(test)]
        if let Some(now) = self.status_clock {
            return now;
        }
        Instant::now()
    }

    /// Clear the block (if shown) and re-render it from the stored snapshot.
    /// Splits clear+render so `write_line` can reuse the same pair.
    fn repin_status_block(&mut self) {
        self.clear_status_block();
        if let Some((lines, extra)) = self.block() {
            // chela#554 Item 4 / AC7: the cursor-up escape (`\x1b[NF`) moves
            // by VISUAL rows. A header wider than the terminal wraps and
            // occupies more rows than `lines.len()` — count wrapped rows or
            // the clear leaves the first wrapped row pinned forever (the
            // repeated-status-bar bug on <=86-col panes).
            self.status_height = self.block_rows(&lines);
            self.last_block.clone_from(&lines);
            self.last_extra = extra;
            for line in lines {
                self.write_raw(&line);
            }
        } else {
            self.forget_block();
        }
    }

    /// R1 I1: no block is shown any more, so no height or rows are kept for one.
    fn forget_block(&mut self) {
        self.status_height = 0;
        self.last_block.clear();
        self.last_extra.clear();
    }

    /// chela#348 review M3: task-boundary clear — drop the completed task's
    /// block so it cannot leak into the next task. Narrower than
    /// `reset_session` (which also resets session-cumulative counters).
    /// Called by the binary after each `render_task_separator`.
    pub fn clear_task_status(&mut self) {
        self.stop_spinner();
        self.clear_status_block();
        self.task_status = None;
        self.step_since = None;
        self.ac_times.clear();
        self.milestones = [false; 4];
    }

    /// Remove the rendered block from the terminal/screen position. TTY: move
    /// the cursor to the block's first line and clear to end of screen; the
    /// caller then re-renders (or not). Non-TTY: nothing to undo — printed
    /// lines are history.
    fn clear_status_block(&mut self) {
        // chela#1345 r4: a block left behind by an echoed line is history, not cleared.
        self.take_prompt_left();
        if self.status_height > 0 && self.is_tty {
            let mut out = self.term(false);
            if let (Err((kind, _)), Some(recorder)) = (
                Self::write_and_flush(&mut out, format_args!("\x1b[{}F\x1b[J", self.status_height)),
                &self.strict,
            ) {
                recorder.record(kind);
            }
        }
        self.status_height = 0;
    }

    /// Build the block's lines (header, one per AC). Pure — no I/O,
    /// no state mutation — so tests assert on strings without capturing stdout.
    ///
    /// chela#551: the top-of-block separator (`────`) was removed — it leaked
    /// into the scrollback buffer whenever the terminal scrolled, because
    /// cursor-up escapes cannot reach lines already in the scrollback. The
    /// `►` header is visually distinctive enough to mark the block boundary.
    fn build_task_status_lines(&self, status: &TaskStatus) -> Vec<String> {
        let passed = status.passed_count();
        let total = status.acs.len();
        // Review M2: label is model-controlled (goal text) — same single-line,
        // control-stripped treatment as AC descriptions.
        let label_sanitized = sanitize_line(&status.label);
        let label = label_sanitized.lines().next().unwrap_or("");
        let goal_display = truncate_at_word(label, 50);
        let ac_color = if passed == total { "32" } else { "33" };
        // chela#517 B8/B9/B10: extra header segments — elapsed (B8), model
        // name (B9), cumulative cost (B10) — appended between phase and AC
        // count. Each is omitted when unknown, so the header never carries a
        // stale placeholder. The block re-pins on every write_line, so the
        // snapshot refreshes on tool call/result/turn events — not a live
        // dashboard, by design.
        let elapsed_secs = self
            .turn_start
            .unwrap_or(self.session_start)
            .elapsed()
            .as_secs();
        let mut segments = vec![format_status_elapsed(elapsed_secs)];
        // chela#1011 UX2: how long the current step has run, when steps are numbered.
        if let (Some(_), Some((_, _, since))) = (status.phase_step, &self.step_since) {
            let step = self
                .status_now()
                .saturating_duration_since(*since)
                .as_secs();
            segments.insert(0, format!("step {}", format_status_elapsed(step)));
        }
        if !self.model_name.is_empty() {
            segments.push(self.model_name.clone());
        }
        // chela#869: a partial or unknown total shows even below a cent.
        if self.cost.partial || self.cost.usd > 0.01 {
            segments.push(self.cost.label());
        }
        let mut header = format!(
            "{} {}  {}  {}",
            self.fmt_color("1", "►"),
            self.fmt_color("1", &goal_display),
            self.fmt_color("2", "·"),
            self.fmt_color(
                "36",
                &match (status.phase_step, status.phase_total) {
                    (Some(s), Some(t)) => format!("{} {s}/{t}", status.phase),
                    _ => status.phase.clone(),
                }
            ),
        );
        for seg in &segments {
            header.push_str(&format!(
                "  {}  {}",
                self.fmt_color("2", "·"),
                self.fmt_color("2", seg)
            ));
        }
        header.push_str(&format!(
            "  {}",
            self.fmt_color(ac_color, &format!("{passed}/{total}")),
        ));
        // chela#554: the >3 compact branch (chela#517 B11) is removed — it
        // hid AC descriptions for the common delegation shape (4+ ACs incl.
        // the system-managed callback), making the bar unreadable. All ACs
        // now use the multi-line format; MAX_AC_ROWS below still bounds the
        // block for the lift/re-pin geometry.
        // Review L4: cap rendered rows so the block can never exceed the
        // terminal's height — [{h}F clamps at the top row and a taller
        // block would corrupt geometry for the rest of the session.
        const MAX_AC_ROWS: usize = 15;
        let hidden = status.acs.len().saturating_sub(MAX_AC_ROWS);
        let rows: Vec<&(String, String, AcMark)> = status.acs.iter().take(MAX_AC_ROWS).collect();
        let mut lines = vec![header];
        // chela#567: the milestone ticks, directly under the header (TTY only, like the tray).
        let fired = self.milestones;
        if let Some(row) = (self.is_tty && self.milestones_on && fired.contains(&true))
            .then(|| milestone_row(&fired, self.max_width))
            .flatten()
        {
            let paint = |c: char| match c {
                '✓' => self.fmt_color("32", "✓"),
                '○' => self.fmt_color("2", "○"),
                c => c.to_string(),
            };
            lines.push(row.chars().map(paint).collect());
        }
        for (raw_id, description, mark) in rows {
            let (icon, color) = match mark {
                AcMark::Passed => ("✓", "32"),
                AcMark::Failed => ("✗", "31"),
                AcMark::Pending => ("·", "2"),
            };
            // Review M2/L3: model-controlled text (desc AND id — both come
            // from set_task_goal) must be single-line and control-char-free —
            // embedded \n breaks the height geometry the lift/re-pin math
            // depends on; ANSI ESC could rewrite the screen.
            let id_sanitized = sanitize_line(raw_id);
            let id = id_sanitized.lines().next().unwrap_or("");
            let desc_sanitized = sanitize_line(description);
            let description = desc_sanitized.lines().next().unwrap_or("");
            let desc_short = truncate_at_word(description, 40);
            let prefix = "  ";
            let mut row = format!(
                "{prefix}{} {} {}",
                self.fmt_color(color, icon),
                self.fmt_color("2", id),
                self.fmt_color("2", &desc_short),
            );
            // chela#1011 UX2: a passed AC shows the time it took, when known.
            let took = self
                .ac_times
                .iter()
                .find(|t| t.id == *raw_id)
                .and_then(|t| t.took);
            if let (AcMark::Passed, Some(took)) = (mark, took) {
                let secs = format_status_elapsed(took.as_secs());
                row.push_str(&self.fmt_color("2", &format!(" ({secs})")));
            }
            lines.push(row);
        }
        if hidden > 0 {
            lines.push(self.fmt_color("2", &format!("  … +{hidden} more")));
        }
        lines
    }

    /// Write one already-formatted line + newline, tracking delivery failures
    /// through the shared `delivery_failed` AtomicBool (review L2 — the block
    /// writes follow the same contract as `write_line` and the spinner).
    fn write_raw(&self, line: &str) {
        let mut out = self.term(false);
        if let Err((kind, e)) = Self::write_and_flush(&mut out, format_args!("{line}\n")) {
            // chela#832 review (Important, security-reviewer): BrokenPipe is
            // not a delivery failure — see the comment on `render_prompt_block`'s
            // write above.
            self.record_text_failure(kind, &e);
            if e.kind() != io::ErrorKind::BrokenPipe {
                crate::feprintln!("chela: text render write failed: {e}");
            }
        }
    }

    // --- Private helpers ---

    /// Write a line to stdout, tracking delivery failures. chela#348: when a
    /// task-status block is shown, lift it first and re-pin after, so every
    /// rendered line lands ABOVE the block and the block stays at the bottom.
    /// chela#543: any successful output invalidates the visible prompt — the
    /// line scrolled it away — so re-arm `prompt_rendered` here and callers
    /// no longer need a manual `re_arm_prompt()` before the next
    /// `render_prompt_block`. `&mut self` for this store (the signature
    /// change was picked over `Cell<bool>`: every in-crate caller already
    /// holds `&mut`, only `render_status` was `&self`).
    pub fn write_line(&mut self, line: &str) {
        self.prompt_rendered = false;
        if let Some(rec) = &mut self.recorded {
            rec.push(crate::scrub::final_mask(line).into_owned());
        }
        // chela#1345 r4: below a line echoed at the idle prompt the block is pinned anew.
        let left = self.take_prompt_left();
        let mut out = self.term(false);
        let lifted = self.status_height > 0 && self.is_tty;
        let mut failed = None;
        if lifted {
            if let Err(e) = write!(out, "\x1b[{}F\x1b[J", self.status_height) {
                failed = Some((DeliveryFailure::Write, e));
            }
        }
        // R2 I2: notes queued while the renderer was busy go above, in this same lift
        // (not under a running spinner: the next refresh or turn boundary takes them).
        if failed.is_none() && self.running_spinner().is_none() {
            let notes = self.take_agent_notes();
            if !notes.is_empty() {
                let _ = out.flush();
                let mut err = self.term(true);
                for note in notes {
                    let _ = writeln!(err, "{note}");
                }
            }
        }
        if failed.is_none() {
            failed = Self::write_and_flush(&mut out, format_args!("{line}\n")).err();
        }
        if failed.is_none() && (lifted || left) {
            // chela#1011 UX4: the tray can appear or go between re-pins, so the
            // height is what this re-pin writes (the lift above used the old one).
            if let Some((lines, extra)) = self.block() {
                self.status_height = self.block_rows(&lines);
                self.last_block.clone_from(&lines);
                self.last_extra = extra;
                for block_line in lines {
                    // Review L5: re-pin writes count — a run whose last write
                    // is a re-pin must still record a dead stdout.
                    if let Err(failure) =
                        Self::write_and_flush(&mut out, format_args!("{block_line}\n"))
                    {
                        failed = Some(failure);
                        break;
                    }
                }
            } else {
                // R1 I1: an agent-only block emptied; the lift above was its last.
                self.forget_block();
            }
        }
        if let Some((kind, e)) = failed {
            // chela#832 review (Important, security-reviewer): BrokenPipe is
            // not a delivery failure — see the comment on `render_prompt_block`'s
            // write above.
            self.record_text_failure(kind, &e);
            if e.kind() != io::ErrorKind::BrokenPipe {
                crate::feprintln!("chela: text render write failed: {e}");
            }
        }
    }

    /// Start a background spinner thread with cyan gradient wave animation.
    /// chela#517 B6: shows the context % because it does not appear in the status
    /// block header; chela#1011 UX1 reads it live and colours it.
    ///
    /// chela#551: cost removed from spinner — it is already shown in the
    /// pinned status block header which refreshes on every write_line.
    fn start_spinner(&mut self, label: &str) {
        self.start_spinner_at(label, Instant::now());
    }

    /// `start_spinner` with its elapsed clock started at `started` (a resumed spinner).
    fn start_spinner_at(&mut self, label: &str, started: Instant) {
        self.stop_spinner();
        self.spinner_label = label.to_string();
        self.spinner_started = started;
        // chela#366: the spinner thread draws on the process's real stdout, which no fake
        // terminal or test capture covers. Tests with a fake terminal get no thread, so
        // they do not flood the shared stdout or wait on a 100 ms tick at every call.
        #[cfg(test)]
        if self.tty.is_some() && !self.spinner_on_tty {
            return;
        }
        #[cfg(test)]
        let tty = self.tty.clone().filter(|_| self.spinner_on_tty);
        let stop = Arc::new(AtomicBool::new(false));
        self.spinner_stop = stop.clone();
        let label = label.to_string();
        let use_color = self.use_color;
        let delivery_failed = self.delivery_failed.clone();
        let strict = self.strict.clone();
        // chela#1011 UX1: ctx is read live each tick; the wait only changes through
        // `render_*`, which always restart the spinner, so a snapshot is correct.
        let ctx_live = self.ctx_live.clone();
        let compact_at = self.compact_at;
        let wait = self.current_wait.clone();
        // chela#1011 R1: columns left for the text after the frame prefix (`"  ⠋ "` in
        // colour, `"⠋ "` plain) and one spare column, so the line never autowraps.
        let cols = self.max_width.saturating_sub(if use_color { 5 } else { 3 });
        let pending_handle = self.pending_tool_handle.clone();
        self.spinner_handle = Some(thread::spawn(move || {
            let mut tick: u32 = 0;
            // chela#1011 UX2: columns the last plain frame used, so stop can erase them.
            let mut drawn = 0;
            let mut out: Box<dyn Write> = Box::new(io::stdout());
            #[cfg(test)]
            if let Some(tty) = tty {
                out = Box::new(TtyTap(tty, None));
            }
            while !stop.load(Ordering::Relaxed) {
                let frame = FRAMES[(tick as usize) % FRAMES.len()];
                let secs = started.elapsed().as_secs();
                let time_str = format_elapsed(started.elapsed());
                // chela#827 PR-C AC-C3: a tool the interrupt cannot pre-empt
                // (e.g. `await_reply`) names itself here for as long as it
                // runs, instead of the generic elapsed-time phrases below.
                // Read through the plain-data handle — a poisoned lock still
                // holds a valid tool name, so recover it rather than treat
                // it as "nothing pending"; log once since poisoning means a
                // panic happened elsewhere (same convention as
                // crates/chela/src/main.rs's lock_renderer).
                let pending = pending_handle.as_ref().and_then(|h| {
                    h.lock()
                        .unwrap_or_else(|e| {
                            static WARNED: AtomicBool = AtomicBool::new(false);
                            if !WARNED.swap(true, Ordering::Relaxed) {
                                eprintln!(
                                    "chela: pending-tool mutex poisoned — recovering (display state may be inconsistent)"
                                );
                            }
                            e.into_inner()
                        })
                        .clone()
                });
                let ctx = match ctx_live.load(Ordering::Relaxed) {
                    CTX_UNKNOWN => None,
                    pct => Some(pct),
                };
                let line = SpinnerLine {
                    label: &label,
                    secs,
                    time_str: &time_str,
                };
                let (text, ctx_segment) = line.fit(pending, wait.as_deref(), ctx, compact_at, cols);
                // chela#512: the spinner's own final write (each char is coloured below).
                let text = crate::scrub::final_mask(&text).into_owned();

                let rendered = if use_color {
                    let spinner_color = match (tick / 3) % 4 {
                        0 => "\x1b[2;36m",
                        1 => "\x1b[36m",
                        2 => "\x1b[96m",
                        _ => "\x1b[36m",
                    };
                    let chars: Vec<char> = text.chars().collect();
                    let len = chars.len();
                    let gap = 6;
                    let wave_pos = (tick as usize) % (len + gap);
                    let mut buf = format!("\r\x1b[2K{spinner_color}  {frame}\x1b[0m ");
                    for (i, ch) in chars.iter().enumerate() {
                        let dist = wave_pos.abs_diff(i);
                        let color = if dist == 0 {
                            "\x1b[96m"
                        } else if dist <= 2 {
                            "\x1b[36m"
                        } else {
                            "\x1b[2;36m"
                        };
                        buf.push_str(color);
                        buf.push(*ch);
                    }
                    buf.push_str("\x1b[0m");
                    // chela#1011 UX1: the ctx segment keeps its own threshold colour.
                    if let Some((seg, code)) = &ctx_segment {
                        let _ = write!(buf, "\x1b[{code}m{seg}\x1b[0m");
                    }
                    buf
                } else {
                    let (line, width) = plain_spinner_frame(frame, &text, ctx_segment.as_ref());
                    drawn = width;
                    line
                };

                if let Err(e) = write!(out, "{rendered}") {
                    // chela#832 review (Important, security-reviewer): BrokenPipe
                    // is not a delivery failure — see the comment on
                    // `render_prompt_block`'s write above. The spinner still
                    // stops (the consumer is gone either way), just without
                    // flagging it as a failure the watchdog should cancel on.
                    if let Some(recorder) = &strict {
                        recorder.record(DeliveryFailure::Write);
                    } else if e.kind() != io::ErrorKind::BrokenPipe {
                        delivery_failed.store(true, Ordering::Relaxed);
                    }
                    if e.kind() != io::ErrorKind::BrokenPipe {
                        crate::feprintln!("chela: text render write failed: {e}");
                    }
                    break;
                }
                if let (Err(_), Some(recorder)) = (out.flush(), &strict) {
                    recorder.record(DeliveryFailure::Flush);
                    break;
                }
                tick += 1;
                thread::sleep(Duration::from_millis(100));
            }
            let clear = spinner_clear(use_color, drawn);
            if let (Err(_), Some(recorder)) = (write!(out, "{clear}"), &strict) {
                recorder.record(DeliveryFailure::SpinnerCleanup);
            }
            if let (Err(_), Some(recorder)) = (out.flush(), &strict) {
                recorder.record(DeliveryFailure::SpinnerCleanup);
            }
        }));
    }

    /// Stop the spinner thread and clear the line. Synchronous join ensures no
    /// interleaving with subsequent writes.
    fn stop_spinner(&mut self) {
        self.spinner_stop.store(true, Ordering::Relaxed);
        if let Some(handle) = self.spinner_handle.take() {
            if handle.join().is_err() {
                if let Some(recorder) = &self.strict {
                    recorder.record(DeliveryFailure::SpinnerCleanup);
                }
                // A6.33: also runs from Drop during an unwind, where a second panic aborts.
                let _ = writeln!(
                    crate::scrub::FinalMaskWriter::new(std::io::stderr()),
                    "chela: spinner thread panicked"
                );
                if self.strict.is_none() {
                    self.delivery_failed.store(true, Ordering::Relaxed);
                }
            }
        }
    }

    /// Wrap text in ANSI escape code, respecting `use_color`.
    fn fmt_color(&self, code: &str, text: &str) -> String {
        if self.use_color {
            format!("\x1b[{code}m{text}\x1b[0m")
        } else {
            text.to_string()
        }
    }

    /// Char-aware truncation to fit within `budget` chars.
    fn truncate<'a>(&self, s: &'a str, prefix_width: usize) -> Cow<'a, str> {
        let first_line = s.lines().next().unwrap_or(s);
        let budget = self.max_width.saturating_sub(prefix_width);
        if first_line.chars().count() <= budget {
            Cow::Borrowed(first_line)
        } else if budget > 3 {
            let truncated: String = first_line.chars().take(budget - 3).collect();
            Cow::Owned(format!("{truncated}..."))
        } else {
            Cow::Owned(first_line.chars().take(budget).collect())
        }
    }
}

/// PR #1353 r6: a run's summary line at `level` (0 fullest .. 3 tightest), as a dim head,
/// a dim cuttable summary and the rest as (text, color) pieces. Identical form: 1 drops
/// `, no change`, 2 shortens the counts to `· 1 ✗ · 2 !`. Otherwise: 1 drops the size
/// and time, 2 drops `calls`, 3 shortens the counts. An error is listed before unknown.
/// The counts and marks are never-cut pieces of the rest (PR #1353 r8 I1).
fn run_line_parts(run: &ToolRun, level: u8) -> (String, String, Vec<(String, &'static str)>) {
    let short = level >= if run.identical { 2 } else { 3 };
    // `2 errors ✗` or `2 ✗`; a full count in the parentheses has no mark (`2 errors`).
    let count = |n: usize, word: &str, mark: &str, marked: bool| {
        let plural = if word == "error" && n != 1 { "s" } else { "" };
        match (short, marked) {
            (true, _) => format!("{n} {mark}"),
            (false, true) => format!("{n} {word}{plural} {mark}"),
            (false, false) => format!("{n} {word}{plural}"),
        }
    };
    let mut rest = Vec::new();
    if run.identical {
        let change = if level == 0 { ", no change" } else { "" };
        rest.push((format!(" [×{}{change}]", run.calls), "2"));
        if run.errors > 0 {
            rest.push((
                format!(" · {}", count(run.errors, "error", "✗", true)),
                "31",
            ));
        }
        if run.unknown > 0 {
            rest.push((
                format!(" · {}", count(run.unknown, "unknown", "!", true)),
                "33",
            ));
        }
        return (format!("├─ {}: ", run.name), run.summary.clone(), rest);
    }
    let noun = match (level >= 2, run.hidden) {
        (true, _) => "",
        (false, 1) => " call",
        (false, _) => " calls",
    };
    let head = format!("├─ {}: +{} more{noun}", run.name, run.hidden);
    if run.results == 0 {
        return (head, String::new(), rest);
    }
    let mut stats = Vec::new();
    if level == 0 {
        stats.push(format!(
            "{:.1}KB, {:.1}s",
            run.bytes as f64 / 1024.0,
            run.secs
        ));
    }
    // Tester r6: with both kinds, each count keeps its own mark (`1 error ✗, 1 unknown !`).
    let both = run.errors > 0 && run.unknown > 0;
    if run.errors > 0 {
        stats.push(count(run.errors, "error", "✗", both));
    }
    if run.unknown > 0 {
        stats.push(count(run.unknown, "unknown", "!", both));
    }
    // PR #1353 r8 I1: the counts are a never-cut piece, as in the identical form.
    if !stats.is_empty() {
        rest.push((format!(" ({})", stats.join(", ")), "2"));
    }
    let icon = match (run.errors, run.unknown) {
        (0, 0) => ("✓", "32"),
        (0, _) => ("!", "33"),
        _ => ("✗", "31"),
    };
    rest.push((" ".to_string(), ""));
    rest.push((icon.0.to_string(), icon.1));
    (head, String::new(), rest)
}

/// chela#517 B1: summary for a bash tool call — the `description` field when
/// the caller provided one (quoted, so it reads as intent), else the generic
/// key=value summary. Char-boundary-safe truncation happens in the caller.
fn bash_call_summary(input: &str) -> String {
    if let Ok(obj) = serde_json::from_str::<serde_json::Value>(input) {
        if let Some(desc) = obj.get("description").and_then(|v| v.as_str()) {
            if !desc.trim().is_empty() {
                return format!("\"{}\"", desc.trim());
            }
        }
    }
    summarize_tool_input(input)
}

/// chela#533 B12: strip a LEADING `cd <path> && `/`cd <path>; ` — noise from
/// the harness resetting cwd — without touching a non-leading `cd`.
fn strip_cd_prefix(cmd: &str) -> &str {
    let trimmed = cmd.trim_start();
    if let Some(rest) = trimmed.strip_prefix("cd ") {
        if let Some(idx) = rest.find(" && ") {
            return rest[idx + 4..].trim_start();
        }
        if let Some(idx) = rest.find("; ") {
            return rest[idx + 2..].trim_start();
        }
    }
    cmd
}

/// chela#533 B13: basename of a `cat`/`grep` bash command's last argument.
fn extract_cat_grep_filename(command: &str) -> Option<String> {
    let cmd = strip_cd_prefix(command).trim();
    let mut words = cmd.split_whitespace();
    let first = words.next()?;
    if first != "cat" && first != "grep" {
        return None;
    }
    let last = words.next_back()?;
    let last = last.trim_matches(|c| c == '"' || c == '\'');
    let name = last.rsplit('/').next().unwrap_or(last);
    if name.is_empty() {
        None
    } else {
        Some(name.to_string())
    }
}

/// chela#863 review: pulled out of `render_task_separator` so the exact text of
/// the task-boundary line (including an "n/a"/mixed `cost` label) is unit-testable
/// without capturing stdout.
fn fmt_task_separator_line(task_number: u32, turns: u32, cost: &str, outcome: &str) -> String {
    format!("── Task {task_number} complete ── {turns} turns · {cost} · {outcome} ──")
}

/// chela#517 B8: compact elapsed for the status header — `45s`, `3m`, `2h 05m`.
/// Sub-minute precision is noise for a line refreshed on tool activity.
fn format_status_elapsed(secs: u64) -> String {
    if secs >= 3600 {
        format!("{}h {:02}m", secs / 3600, (secs % 3600) / 60)
    } else if secs >= 60 {
        format!("{}m", secs / 60)
    } else {
        format!("{secs}s")
    }
}

/// chela#554 Item 4 / AC7: display-column width of a rendered line — ANSI
/// escape sequences (color codes) are invisible bytes that consume no
/// columns, so strip them before measuring. Only SGR-style `ESC[...m`
/// sequences are stripped; that is all `fmt_color` emits.
fn strip_ansi_display_width(s: &str) -> usize {
    let mut width = 0_usize;
    let mut chars = s.chars().peekable();
    while let Some(c) = chars.next() {
        if c == '\u{1b}' {
            // Skip ESC [ ... letter — the CSI sequence terminators the
            // renderer emits end at 'm' (SGR) or 'J'/'F'/'K' (edits).
            if chars.peek() == Some(&'[') {
                chars.next();
                for c2 in chars.by_ref() {
                    if c2.is_ascii_alphabetic() {
                        break;
                    }
                }
            }
            continue;
        }
        width += 1;
    }
    width
}

/// Visual rows a line of `display_width` columns occupies on a terminal
/// `terminal_width` columns wide (1 when it fits, ceil-div otherwise).
fn visual_rows(display_width: usize, terminal_width: usize) -> usize {
    if display_width <= terminal_width {
        1
    } else {
        display_width.div_ceil(terminal_width)
    }
}

/// chela#1011 UX1: red once auto-compaction fires, yellow from `CTX_WARN_PCT`, else dim.
/// chela#1011 UX2 (#1036 R1/R2): red is `pct > compact_at`, the same comparison as
/// `UsageTracker::should_compact` (`context_usage_pct() > 80.0`), so exactly the compact
/// point is still yellow. Red is checked first, so it wins at or below the warn point.
fn ctx_threshold_color(pct: u8, compact_at: u8) -> &'static str {
    if pct > compact_at {
        "31"
    } else if pct >= CTX_WARN_PCT {
        "33"
    } else {
        "2"
    }
}

/// chela#1011 UX1: the spinner's ` · N% ctx` text and its colour code; `None` while the
/// context use is unknown. From the warn point it also names the compact point.
fn spinner_ctx_segment(pct: Option<u8>, compact_at: u8) -> Option<(String, &'static str)> {
    let pct = pct?;
    let mut text = format!(" · {pct}% ctx");
    if pct >= CTX_WARN_PCT.min(compact_at) {
        let _ = write!(text, " (compact @{compact_at}%)");
    }
    Some((text, ctx_threshold_color(pct, compact_at)))
}

/// chela#1011 UX2 (#1036 R2): one plain (no-colour) spinner frame and the columns it uses.
fn plain_spinner_frame(frame: char, text: &str, seg: Option<&(String, &str)>) -> (String, usize) {
    let seg = seg.map_or("", |(s, _)| s.as_str());
    let width = frame.width().unwrap_or(1) + 1 + text.width() + seg.width();
    (format!("\r{frame} {text}{seg}"), width)
}

/// chela#1011 UX2 (#1036 R2): what the spinner writes when it stops. Colour mode
/// erases the line; plain mode has no escape codes, so it overwrites the last frame's
/// columns with spaces — a shorter line written next leaves no tail.
fn spinner_clear(use_color: bool, drawn: usize) -> String {
    if use_color {
        "\r\x1b[2K".to_string()
    } else {
        format!("\r{}\r", " ".repeat(drawn))
    }
}

/// chela#1011 R1: `s` cut to at most `cols` terminal columns (Unicode width, so wide
/// glyphs count 2), ending in `…` when cut.
fn fit_cols(s: &str, cols: usize) -> String {
    if s.width() <= cols {
        return s.to_string();
    }
    let mut out = String::new();
    let mut used = 0;
    let mut chars = s.chars().peekable();
    while let Some(ch) = chars.next() {
        // chela#1011 UX2 (#1036 R2): a base char + U+FE0F (VS16) is drawn as a 2-column
        // emoji, as `str::width` counts it — keep the pair together and count 2.
        let vs16 = chars.next_if_eq(&'\u{FE0F}');
        let w = ch.width().unwrap_or(0);
        let w = if vs16.is_some() { w.max(2) } else { w };
        if used + w + 1 > cols {
            break;
        }
        used += w;
        out.push(ch);
        out.extend(vs16);
    }
    if cols > 0 {
        out.push('…');
    }
    out
}

/// chela#1011 R1: the spinner's text for one tick, before it is fitted to the row.
struct SpinnerLine<'a> {
    label: &'a str,
    secs: u64,
    time_str: &'a str,
}

impl SpinnerLine<'_> {
    /// Invariant (one row): the label and ctx segment together fit `cols` columns. The
    /// wait text shrinks first (time and ctx stay), the ctx segment goes only when even
    /// `SPINNER_MIN_LABEL` columns would not be left, and the label is cut last.
    fn fit(
        &self,
        pending: Option<String>,
        wait: Option<&str>,
        ctx: Option<u8>,
        compact_at: u8,
        cols: usize,
    ) -> (String, Option<(String, &'static str)>) {
        let seg_cols = |s: &Option<(String, &str)>| s.as_ref().map_or(0, |(t, _)| t.width());
        let mut seg = spinner_ctx_segment(ctx, compact_at);
        if seg_cols(&seg) + SPINNER_MIN_LABEL > cols {
            seg = None;
        }
        let budget = cols.saturating_sub(seg_cols(&seg));
        let text_for = |p: Option<String>, w: Option<&str>| {
            spinner_label_text(self.label, self.secs, self.time_str, p, w)
        };
        let has_pending = pending.is_some();
        let mut text = text_for(pending, wait);
        if let (false, Some(w), true) = (has_pending, wait, text.width() > budget) {
            let fixed = text.width().saturating_sub(w.width());
            text = text_for(None, Some(&fit_cols(w, budget.saturating_sub(fixed))));
        }
        (fit_cols(&text, budget), seg)
    }
}

/// chela#1011 UX1 (item 2): the wait text — sanitised onto one line and capped at
/// `WAIT_LABEL_MAX` chars (a char cut, never a byte slice). Pass `body` only when the
/// call's line was printed (Invariant: the spinner never shows unprinted tool input).
fn wait_label(name: &str, body: Option<&str>) -> String {
    let raw = match body {
        Some(b) if !b.trim().is_empty() => format!("{name} {b}"),
        _ => name.to_string(),
    };
    let clean = sanitize_one_line(&raw);
    if clean.chars().count() <= WAIT_LABEL_MAX {
        return clean;
    }
    let cut: String = clean.chars().take(WAIT_LABEL_MAX - 1).collect();
    format!("{}…", cut.trim_end())
}

/// chela#1011 UX1 (item 7): `HH:MM`, with a `Z` suffix when the time is UTC.
fn fmt_hhmm(hour: u32, min: u32, utc: bool) -> String {
    format!("{hour:02}:{min:02}{}", if utc { "Z" } else { "" })
}

fn utc_hhmm() -> String {
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    let part = |v: u64| u32::try_from(v).unwrap_or(0);
    fmt_hhmm(part(secs / 3600 % 24), part(secs / 60 % 60), true)
}

/// chela#1011 UX1: local wall-clock time, falling back to UTC (`Z`) when unavailable.
#[cfg(unix)]
fn local_hhmm() -> String {
    // SAFETY: `time(NULL)` only returns the clock; `localtime_r` writes into a zeroed,
    // owned `tm` we pass by unique reference and reads only `now` — no shared state.
    let tm = unsafe {
        let now = libc::time(std::ptr::null_mut());
        let mut tm: libc::tm = std::mem::zeroed();
        if libc::localtime_r(&now, &mut tm).is_null() {
            return utc_hhmm();
        }
        tm
    };
    let part = |v: libc::c_int| u32::try_from(v).unwrap_or(0);
    fmt_hhmm(part(tm.tm_hour), part(tm.tm_min), false)
}

#[cfg(not(unix))]
fn local_hhmm() -> String {
    utc_hhmm()
}

/// chela#1011 UX4: widest a label may be in the tray / the `/bg` list.
const TRAY_LABEL_COLS: usize = 24;
const BG_LIST_LABEL_COLS: usize = 40;
const BG_LIST_ID_COLS: usize = 16;
const BG_LIST_MAX: usize = 50;

/// chela#1011 UX4: most chars of a label looked at before it is cut to columns.
const BG_LABEL_MAX_CHARS: usize = 256;

/// chela#1011 UX4: a model- or tool-supplied label on one line, cut to `cols` columns.
/// Review R1 (security): zero-width characters (combining marks, U+200B, U+200D, …) are
/// dropped — `fit_cols` never cuts on them and the block counts rows per `char`, so they
/// would make `status_height` larger than the rows drawn. A U+FE0F right after a kept
/// character stays (`fit_cols` counts that pair as 2 columns).
fn bg_label(label: &str, cols: usize) -> String {
    // A second layer: the producer already ran `visible_one_line` before redacting.
    // BUX-3 #1347 L2: the credential shapes are scrubbed again on the visible form.
    let visible: String = crate::scrub::pattern_scrub(&visible_one_line(label))
        .chars()
        .take(BG_LABEL_MAX_CHARS)
        .collect();
    let clean = visible.trim();
    fit_cols(if clean.is_empty() { "?" } else { clean }, cols)
}

/// chela#1053 M1: [`sanitize_one_line`], then every remaining zero-width character
/// dropped (ZWJ/ZWNJ, combining and other width-0 marks; U+FE0F kept only after a
/// non-ASCII, non-alphanumeric base).
/// What is left is exactly what the terminal shows, so a redactor run on the result
/// sees a secret that zero-width characters had split.
#[must_use]
pub fn visible_one_line(text: &str) -> String {
    let mut visible = String::with_capacity(text.len());
    // BUX-3 #1347 L1: U+FE0F stays only after a non-ASCII, non-alphanumeric base (an
    // emoji such as ❤); after a letter or digit it would hide a split token from `grep`.
    let mut prev: Option<char> = None;
    for ch in sanitize_one_line(text).chars() {
        let vs16_ok =
            ch == '\u{FE0F}' && prev.is_some_and(|p| !p.is_ascii() && !p.is_alphanumeric());
        let keep = ch.width().is_some_and(|w| w > 0) || vs16_ok;
        if keep {
            visible.push(ch);
        }
        prev = (keep && ch != '\u{FE0F}').then_some(ch);
    }
    visible
}

/// chela#1053 M2: `/bg` and the tray row when the background snapshot panicked.
pub const BG_UNAVAILABLE_LIST: &str = "Background: state unavailable";
const BG_UNAVAILABLE_TRAY: &str = "⧗ background state unavailable · /bg";

/// chela#1011 UX6: the one-row busy hint, plain text, at most `cols` columns.
#[must_use]
pub fn input_hint_line(depth: usize, cols: usize) -> String {
    let mut hint = String::from("↵ type to queue · /steer <text> · STOP cancels");
    if depth > 0 {
        let _ = write!(hint, " · ⧗ {depth} queued");
    }
    fit_cols(&hint, cols)
}

/// chela#1011 UX4: the one-row background tray, plain text, `None` when nothing runs.
/// Invariant: the result is one line no wider than `cols`, in columns and in `char`s. The first form that fits
/// wins: every label; the first k labels per group with `+N more`; counts only; a
/// total; that total cut to `cols`.
#[must_use]
pub fn tray_line(views: &[BgView], cols: usize) -> Option<String> {
    if views.is_empty() {
        return None;
    }
    let plural = |noun: &str, n: usize| format!("{n} {noun}{}", if n == 1 { "" } else { "s" });
    let groups: Vec<(&str, Vec<String>)> = [
        (BgViewKind::Agent, "agent"),
        (BgViewKind::Monitor, "monitor"),
    ]
    .into_iter()
    .map(|(kind, noun)| {
        let items = views
            .iter()
            .filter(|v| v.kind == kind)
            .map(|v| {
                let age = format_status_elapsed(v.age.as_secs());
                format!("{} {age}", bg_label(&v.label, TRAY_LABEL_COLS))
            })
            .collect();
        (noun, items)
    })
    .filter(|(_, items): &(&str, Vec<String>)| !items.is_empty())
    .collect();
    let form = |k: Option<usize>| {
        let parts: Vec<String> = groups
            .iter()
            .map(|(noun, items)| match k {
                None => plural(noun, items.len()),
                Some(k) => {
                    let mut shown = items.iter().take(k).cloned().collect::<Vec<_>>().join(", ");
                    if items.len() > k {
                        let _ = write!(shown, ", +{} more", items.len() - k);
                    }
                    format!("{} ({shown})", plural(noun, items.len()))
                }
            })
            .collect();
        format!("⧗ {} · /bg", parts.join(" · "))
    };
    let total = format!("⧗ {} bg · /bg", views.len());
    let most = groups
        .iter()
        .map(|(_, items)| items.len())
        .max()
        .unwrap_or(0);
    (1..=most)
        .rev()
        .map(|k| form(Some(k)))
        .chain([form(None), total.clone()])
        // Review R1: also by `char`s, which is what the block's row count measures.
        .find(|line| line.width() <= cols && line.chars().count() <= cols)
        .or_else(|| Some(fit_cols(&total, cols)))
}

/// chela#567: widest form of the milestone row that fits `cols` (cells and chars); a
/// mark is never cut, so below 4 columns there is no row.
#[must_use]
pub fn milestone_row(fired: &[bool; 4], cols: usize) -> Option<String> {
    let mark = |i: usize| if fired[i] { '✓' } else { '○' };
    let part = |sep: &str| -> Vec<String> {
        (0..4)
            .map(|i| format!("{}{sep}{}", mark(i), Milestone::ALL[i].label()))
            .collect()
    };
    first_fit(
        vec![
            format!("  {}", part(" ").join("  ")),
            format!("  {}", part("").join(" ")),
            (0..4).map(mark).collect(),
        ],
        cols,
    )
}

/// chela#759: widest an agent label or tool name may be in an agent row.
const AGENT_LABEL_COLS: usize = 32;

/// The first of `forms` that fits `cols` in cells and in chars.
fn first_fit(forms: Vec<String>, cols: usize) -> Option<String> {
    forms
        .into_iter()
        .find(|f| f.width() <= cols && f.chars().count() <= cols)
}

/// `head` + the label cut to the room `tail` leaves (at least 4 columns) + `tail`.
fn cut_label_form(head: &str, label: &str, tail: &str, cols: usize) -> Option<String> {
    let fixed = head.width().max(head.chars().count()) + tail.width().max(tail.chars().count());
    let room = cols.checked_sub(fixed).filter(|r| *r >= 4)?;
    Some(format!("{head}{}{tail}", bg_label(label, room)))
}

fn tools_count(n: usize) -> String {
    format!("{n} tool{}", if n == 1 { "" } else { "s" })
}

/// chela#759: one row per running subagent (at most `budget`, then `… +K more agents`).
/// Per row the first form that fits wins; a count, `⧗` and ` (bg)` are never cut, only
/// a label is; a row that cannot fit is omitted.
#[must_use]
pub fn agent_rows(views: &[AgentView], cols: usize, budget: usize) -> Vec<String> {
    let shown = views.len().min(budget);
    let mut rows: Vec<String> = views[..shown]
        .iter()
        .filter_map(|v| {
            let (n, tools) = (v.tools, tools_count(v.tools));
            let age = format_status_elapsed(v.age.as_secs());
            let bg = if v.background { " (bg)" } else { "" };
            let label = bg_label(&v.label, AGENT_LABEL_COLS);
            let tail = format!("{bg} · {tools} · {age}");
            let mut forms: Vec<String> = v
                .last_tool
                .iter()
                .map(|last| {
                    let last = bg_label(last, AGENT_LABEL_COLS);
                    format!("  ⧗ {label}{bg} · {tools} · {last} · {age}")
                })
                .collect();
            forms.push(format!("  ⧗ {label}{tail}"));
            forms.extend(cut_label_form("  ⧗ ", &v.label, &tail, cols));
            forms.extend([format!("  ⧗ {tools} · {age}"), format!("⧗ {n}")]);
            first_fit(forms, cols)
        })
        .collect();
    let more = views.len() - shown;
    if more > 0 {
        let forms = vec![
            format!("  … +{more} more agents"),
            format!("… +{more} more"),
            format!("+{more}"),
        ];
        rows.extend(first_fit(forms, cols));
    }
    rows
}

/// chela#759: a finished subagent's line: `✓` for ok, else `✗` and the fixed status word.
/// The cost goes first, then the label is cut, then `✓ <n> tools`, `✓ <n>`, else `None`.
#[must_use]
pub fn agent_done_line(v: &AgentDoneView, cols: usize) -> Option<String> {
    let status = match v.status {
        "ok" => "",
        s @ ("timeout" | "interrupted") => s,
        _ => "error",
    };
    let mark = if status.is_empty() { "✓" } else { "✗" };
    let status = if status.is_empty() {
        String::new()
    } else {
        format!(" · {status}")
    };
    let (n, tools) = (v.tools, tools_count(v.tools));
    let took = format_status_elapsed(v.took.as_secs());
    let bg = if v.background { " (bg)" } else { "" };
    let cost = v.cost.map(|c| format!(" · ${c:.2}")).unwrap_or_default();
    let label = bg_label(&v.label, AGENT_LABEL_COLS);
    let tail = format!("{bg} · {tools} · {took}{status}");
    let mut forms = vec![
        format!("{mark} {label}{tail}{cost}"),
        format!("{mark} {label}{tail}"),
    ];
    forms.extend(cut_label_form(&format!("{mark} "), &v.label, &tail, cols));
    forms.extend([format!("{mark} {tools}"), format!("{mark} {n}")]);
    first_fit(forms, cols)
}

/// The `/skills` listing as plain text, for the renderer and for a stream-json reply
/// (chela#463): the title, the rows grouped by namespace, and how many matching skills past
/// `max` were left out. With nothing to list the rows are empty and the title is the sentence
/// that says so. `clean` is applied to each namespace, name and description before its row is
/// built (the renderer passes them as they are; a reply makes each one redacted line, so a
/// line break adds no row and the cut of a description cannot leave the start of a key).
#[must_use]
pub fn skill_list_lines(
    skills: &[(String, String)],
    filter: Option<&str>,
    max: usize,
    clean: &dyn Fn(&str) -> String,
) -> (String, Vec<String>, usize) {
    let filtered: Vec<&(String, String)> = if let Some(prefix) = filter {
        skills.iter().filter(|(n, _)| n.contains(prefix)).collect()
    } else {
        skills.iter().collect()
    };

    if filtered.is_empty() {
        let msg = if let Some(prefix) = filter {
            format!("No skills matching \"{prefix}\".")
        } else {
            "No skills discovered.".to_string()
        };
        return (msg, Vec::new(), 0);
    }

    let title = if let Some(prefix) = filter {
        format!("Skills matching \"{prefix}\" ({}):", filtered.len())
    } else {
        format!("Available skills ({}):", filtered.len())
    };

    let mut lines: Vec<String> = Vec::new();
    let mut current_ns = String::new();
    for (name, desc) in filtered.iter().take(max) {
        let ns = name.split(':').next().unwrap_or("core");
        let ns = if name.contains(':') { ns } else { "core" };
        if ns != current_ns {
            if !current_ns.is_empty() {
                lines.push(String::new());
            }
            current_ns = ns.to_string();
            lines.push(format!("  [{}]", clean(ns)));
        }
        let (name, desc) = (clean(name), clean(desc));
        let desc_truncated = if desc.chars().count() > 60 {
            let s: String = desc.chars().take(57).collect();
            format!("{s}...")
        } else {
            desc
        };
        lines.push(format!("    /{name:<40} {desc_truncated}"));
    }
    (title, lines, filtered.len().saturating_sub(max))
}

/// chela#1011 UX4: the `/bg` listing — one row per entry (kind, id, label, age, idle),
/// at most `BG_LIST_MAX` rows.
#[must_use]
pub fn bg_list_lines(views: &[BgView], cols: usize) -> Vec<String> {
    if views.is_empty() {
        return vec!["Background: nothing running".to_string()];
    }
    let mut lines = vec![format!("Background ({})", views.len())];
    let shown = &views[..views.len().min(BG_LIST_MAX)];
    let times: Vec<String> = shown
        .iter()
        .map(|view| {
            let mut t = format_status_elapsed(view.age.as_secs());
            if let Some(idle) = view.idle {
                let _ = write!(t, "  idle {}", format_status_elapsed(idle.as_secs()));
            }
            t
        })
        .collect();
    // BUX-1 P1: the label field shrinks so a row fits `cols` display cells; every row
    // shares it, so the columns stay aligned. Padding counts cells, not chars.
    // BUX-3 #1347 L3: at narrow widths the id column shrinks first (floor 8), then the
    // label keeps a floor of 4 cells; 13 = indent 2 + kind 8 + three single spaces.
    let widest = times.iter().map(|t| t.width()).max().unwrap_or(0);
    let id_cols = BG_LIST_ID_COLS
        .min(cols.saturating_sub(13 + widest + 4))
        .max(8);
    let label_cols = BG_LIST_LABEL_COLS
        .min(cols.saturating_sub(13 + id_cols + widest))
        .max(4);
    let pad = |s: String, n: usize| {
        let fill = n.saturating_sub(s.width());
        s + &" ".repeat(fill)
    };
    for (view, time) in shown.iter().zip(times) {
        let kind = match view.kind {
            BgViewKind::Agent => "agent",
            BgViewKind::Monitor => "monitor",
        };
        let id = pad(bg_label(&view.id, id_cols), id_cols);
        let label = pad(bg_label(&view.label, label_cols), label_cols);
        lines.push(fit_cols(&format!("  {kind:<8} {id} {label} {time}"), cols));
    }
    if views.len() > BG_LIST_MAX {
        lines.push(format!("  … +{} more", views.len() - BG_LIST_MAX));
    }
    lines
}

fn format_elapsed(d: Duration) -> String {
    let secs = d.as_secs();
    if secs >= 60 {
        format!("{}m {}s", secs / 60, secs % 60)
    } else {
        format!("{secs}s")
    }
}

/// chela#827 PR-C (AC-C3): the spinner's displayed phrase. `pending` is
/// `pending_tool()` of the session's interrupt token — `Some(tool)` while a
/// non-preemptible tool (e.g. `await_reply`) is running names it instead of
/// the generic elapsed-time phrase. Pulled out of `start_spinner`'s thread
/// closure so it is testable without capturing stdout from a background
/// thread.
fn spinner_label_text(
    label: &str,
    secs: u64,
    time_str: &str,
    pending: Option<String>,
    wait: Option<&str>,
) -> String {
    // chela#1011 UX1: pending tool, then the printed call, then the model; the ctx
    // segment is separate (`spinner_ctx_segment`) so it keeps its own colour.
    if let Some(tool) = pending {
        return format!("Waiting on {} ({time_str})", sanitize_line(&tool));
    }
    if let Some(wait) = wait {
        return format!("Waiting on {wait} ({time_str})");
    }
    if label == "Thinking" {
        return format!("Waiting on model ({time_str})");
    }
    let phrase = if secs < 15 {
        label
    } else if secs < 45 {
        "Working"
    } else {
        "Still working"
    };
    format!("{phrase}... ({time_str})")
}

#[cfg(test)]
mod spinner_capture_tests {
    use super::*;

    /// A renderer whose spinner thread writes to the fake terminal, returned with its bytes.
    fn spinning(use_color: bool) -> (TextRenderer, Arc<Mutex<Vec<u8>>>) {
        let tty = Arc::new(Mutex::new(Vec::new()));
        let mut r = TextRenderer::with_settings(use_color, 80);
        r.tty = Some(Arc::clone(&tty));
        r.spinner_on_tty = true;
        (r, tty)
    }

    /// Waits (no fixed sleep length asserted) until the spinner has drawn `frames` frames.
    fn drawn(tty: &Arc<Mutex<Vec<u8>>>, frames: usize) {
        let deadline = Instant::now() + Duration::from_secs(20);
        loop {
            let text = String::from_utf8_lossy(&tty.lock().unwrap()).into_owned();
            if text.chars().filter(|c| FRAMES.contains(c)).count() >= frames {
                return;
            }
            assert!(Instant::now() < deadline, "spinner drew nothing: {text:?}");
            thread::sleep(Duration::from_millis(10));
        }
    }

    /// chela#391: a plain spinner's captured bytes carry its frames and label, in order, and
    /// stopping it overwrites exactly the columns of the last frame, then returns the cursor.
    #[test]
    fn plain_spinner_draws_frames_and_stop_clears_the_line() {
        let (mut r, tty) = spinning(false);
        r.start_spinner("Thinking");
        drawn(&tty, 2);
        r.stop_spinner();
        let text = String::from_utf8(tty.lock().unwrap().clone()).expect("utf8");
        assert!(
            !text.contains('\x1b'),
            "plain mode wrote an escape: {text:?}"
        );
        let parts: Vec<&str> = text.split('\r').collect();
        let frames: Vec<char> = parts.iter().filter_map(|p| p.chars().next()).collect();
        assert!(
            frames.starts_with(&FRAMES[..2]),
            "frames out of order: {frames:?}"
        );
        let last = parts
            .iter()
            .rev()
            .find(|p| p.starts_with(FRAMES))
            .expect("a frame");
        assert!(last.contains("Waiting on model"), "label missing: {last:?}");
        let clear = format!("\r{}\r", " ".repeat(last.width()));
        assert!(
            text.ends_with(&clear),
            "line not cleared after the last frame: {text:?}"
        );
    }

    /// chela#391: a coloured spinner draws its frames, then ends by erasing the line.
    #[test]
    fn colour_spinner_draws_frames_and_stop_erases_the_line() {
        let (mut r, tty) = spinning(true);
        r.start_spinner("Thinking");
        drawn(&tty, 1);
        r.stop_spinner();
        let text = String::from_utf8(tty.lock().unwrap().clone()).expect("utf8");
        let drawing = text
            .strip_suffix("\r\x1b[2K")
            .unwrap_or_else(|| panic!("line not erased at stop: {text:?}"));
        assert!(
            drawing.contains("\x1b[2K") && drawing.chars().any(|c| FRAMES.contains(&c)),
            "no frame with a line erase before the stop: {drawing:?}"
        );
    }
}

#[cfg(test)]
mod spinner_label_tests {
    use super::spinner_label_text;

    /// chela#827 PR-C (AC-C3): a pending non-preemptible tool names itself,
    /// taking priority over the generic elapsed-time phrase regardless of
    /// how long the spinner has been running.
    #[test]
    fn pending_tool_names_itself_instead_of_generic_phrase() {
        let text = spinner_label_text(
            "Running tool",
            2,
            "2s",
            Some("await_reply".to_string()),
            None,
        );
        assert_eq!(text, "Waiting on await_reply (2s)");

        let text = spinner_label_text(
            "Running tool",
            90,
            "1m 30s",
            Some("await_reply".to_string()),
            None,
        );
        assert_eq!(text, "Waiting on await_reply (1m 30s)");
    }

    #[test]
    fn no_pending_tool_falls_back_to_elapsed_time_phrases() {
        assert_eq!(
            spinner_label_text("Running tool", 2, "2s", None, None),
            "Running tool... (2s)"
        );
        assert_eq!(
            spinner_label_text("Running tool", 20, "20s", None, None),
            "Working... (20s)"
        );
        assert_eq!(
            spinner_label_text("Running tool", 50, "50s", None, None),
            "Still working... (50s)"
        );
    }

    /// chela#1011 T-W1: a pending non-preemptible tool outranks the printed call.
    #[test]
    fn pending_tool_outranks_the_printed_call() {
        let text = spinner_label_text(
            "Running tool",
            2,
            "2s",
            Some("await_reply".to_string()),
            Some("bash ls"),
        );
        assert_eq!(text, "Waiting on await_reply (2s)");
        assert_eq!(
            spinner_label_text("Running tool", 2, "2s", None, Some("bash ls")),
            "Waiting on bash ls (2s)"
        );
    }

    /// chela#1011 T-W2 / T-W2b: `Thinking` always names the model; other labels keep
    /// their elapsed-time phrases.
    #[test]
    fn thinking_waits_on_model_at_every_elapsed_time() {
        for (secs, t) in [(2, "2s"), (20, "20s"), (50, "50s")] {
            assert_eq!(
                spinner_label_text("Thinking", secs, t, None, None),
                format!("Waiting on model ({t})")
            );
        }
        assert_eq!(
            spinner_label_text("Initializing", 2, "2s", None, None),
            "Initializing... (2s)"
        );
        assert_eq!(
            spinner_label_text("Initializing", 50, "50s", None, None),
            "Still working... (50s)"
        );
    }
}

/// chela#1011 PR-UX1: wait label, live coloured ctx and `done HH:MM`.
#[cfg(test)]
mod ux1_tests {
    use super::*;

    fn bash(cmd: &str) -> String {
        format!(r#"{{"command":"{cmd}"}}"#)
    }

    /// T-W3 (Invariant): an identical repeat and a batch-suppressed call print no
    /// line, so the wait shows the tool name only — never the call's input.
    #[test]
    fn unprinted_calls_wait_on_the_tool_name_only() {
        let mut r = TextRenderer::with_settings(false, 120);
        r.record_lines();
        r.call_t("bash", &bash("echo secret-one"));
        assert!(r.current_wait.as_deref().unwrap().contains("secret-one"));
        r.call_t("bash", &bash("echo secret-one"));
        assert_eq!(r.current_wait.as_deref(), Some("bash"), "identical repeat");
        r.result_t("x", false, Duration::from_millis(1));

        let mut b = TextRenderer::with_settings(false, 120);
        b.record_lines();
        for i in 0..RUN_THRESHOLD {
            b.call_t("read_file", &format!(r#"{{"path":"hidden{i}.rs"}}"#));
        }
        assert!(
            matches!(b.owed.get("c3"), Some(Owed::Hidden(..))),
            "third call hidden"
        );
        assert_eq!(b.current_wait.as_deref(), Some("read_file"), "suppressed");
        let printed = b.recorded_lines().join("\n");
        assert!(
            !printed.contains("hidden2"),
            "the third call printed no line"
        );
        b.result_t("x", false, Duration::from_millis(1));
    }

    /// T-W4 (Invariant): any body — long, Thai, emoji — is cut at the cap on a char
    /// boundary and stays one line.
    /// T-W4b (Invariant, review R1): the whole spinner line — wait, time and ctx segment —
    /// fits the columns it is given, measured in terminal columns (wide glyphs count 2).
    #[test]
    fn spinner_line_fits_the_terminal_columns() {
        let line = SpinnerLine {
            label: "Running tool",
            secs: 90,
            time_str: "1m 30s",
        };
        let cols_of = |(t, s): &(String, Option<(String, &str)>)| {
            t.width() + s.as_ref().map_or(0, |(x, _)| x.width())
        };
        let ascii = wait_label("bash", Some(&"x".repeat(300)));
        let wide = wait_label("bash", Some(&"漢字🦀".repeat(30)));
        let pending = || Some("p".repeat(200));
        for cols in [10, 20, 45, 75, 115] {
            for wait in [ascii.as_str(), wide.as_str()] {
                let fitted = line.fit(None, Some(wait), Some(85), 80, cols);
                assert!(cols_of(&fitted) <= cols, "{cols}: {fitted:?}");
                if cols >= 75 {
                    assert!(fitted.0.ends_with("(1m 30s)"), "time kept: {fitted:?}");
                    assert!(fitted.1.is_some(), "ctx kept at {cols}: {fitted:?}");
                }
            }
            let long_pending = line.fit(pending(), None, Some(85), 80, cols);
            assert!(cols_of(&long_pending) <= cols, "{cols}: {long_pending:?}");
        }
        // A line that already fits is unchanged.
        let short = line.fit(None, Some("bash ls"), Some(42), 80, 75);
        assert_eq!(short.0, "Waiting on bash ls (1m 30s)");
        assert_eq!(short.1.unwrap().0, " · 42% ctx");
        // A very narrow pane drops the ctx segment rather than the whole label.
        assert!(line.fit(None, None, Some(85), 80, 20).1.is_none());
        assert_eq!(fit_cols("漢字", 3), "漢…");
        assert_eq!(fit_cols("abc", 0), "");
    }

    #[test]
    fn wait_label_is_capped_and_multibyte_safe() {
        let long = "x".repeat(300);
        let thai = "สวัสดีครับ".repeat(20);
        let emoji = "🦀🚀".repeat(50);
        for body in [long.as_str(), thai.as_str(), emoji.as_str()] {
            let w = wait_label("bash", Some(body));
            assert!(w.chars().count() <= WAIT_LABEL_MAX, "{w}");
            assert!(w.ends_with('…'), "{w}");
            assert!(w.starts_with("bash "), "{w}");
        }
        assert_eq!(wait_label("bash", Some("ls")), "bash ls");
        assert_eq!(wait_label("bash", Some("  ")), "bash");
    }

    /// T-W5: control characters (ANSI escapes, `\r`) never reach the spinner line.
    #[test]
    fn wait_label_strips_control_characters() {
        let w = wait_label("bash", Some("\x1b[31mred\rover\nnext"));
        assert!(!w.chars().any(char::is_control), "{w:?}");
        assert!(w.contains("red"), "{w:?}");
    }

    /// T-W6: a result clears the wait, so the spinner falls back to the model.
    #[test]
    fn tool_result_clears_the_wait() {
        let mut r = TextRenderer::with_settings(false, 120);
        r.call_t("bash", &bash("ls"));
        assert!(r.current_wait.as_deref().unwrap().starts_with("bash "));
        r.result_t("out", false, Duration::from_millis(1));
        assert!(r.current_wait.is_none());
        r.stop_spinner();
    }

    /// T-W6b: a turn interrupted mid-tool leaves no stale wait for the next turn.
    #[test]
    fn new_turn_clears_a_stale_wait() {
        let mut r = TextRenderer::with_settings(false, 120);
        r.render_turn_start(1);
        r.call_t("bash", &bash("sleep 99"));
        assert!(r.current_wait.is_some());
        r.render_turn_start(2);
        assert!(r.current_wait.is_none());
        r.stop_spinner();
    }

    /// T-C1: the colour boundaries at the default compact point.
    #[test]
    fn ctx_threshold_boundaries() {
        for (pct, code) in [
            (69, "2"),
            (70, "33"),
            (79, "33"),
            (80, "33"),
            (81, "31"),
            (100, "31"),
        ] {
            assert_eq!(ctx_threshold_color(pct, 80), code, "{pct}%");
        }
    }

    /// T-C2: red wins below the warn point; out-of-range thresholds are ignored.
    #[test]
    fn ctx_compact_threshold_setter_and_low_point() {
        assert_eq!(ctx_threshold_color(65, 60), "31");
        let mut r = TextRenderer::with_settings(false, 80);
        r.set_compact_threshold(0);
        assert_eq!(r.compact_at, DEFAULT_COMPACT_AT);
        r.set_compact_threshold(101);
        assert_eq!(r.compact_at, DEFAULT_COMPACT_AT);
        r.set_compact_threshold(75);
        assert_eq!(r.compact_at, 75);
    }

    /// T-C3: no ctx segment while the context use is unknown.
    #[test]
    fn ctx_segment_absent_when_unknown() {
        assert!(spinner_ctx_segment(None, 80).is_none());
        let r = TextRenderer::with_settings(false, 80);
        assert_eq!(r.ctx_live.load(Ordering::Relaxed), CTX_UNKNOWN);
    }

    /// T-C4: the segment text names the compact point from the warn point up.
    #[test]
    fn ctx_segment_text() {
        let text = |p| spinner_ctx_segment(Some(p), 80).unwrap();
        assert_eq!(text(42), (" · 42% ctx".to_string(), "2"));
        assert_eq!(text(72), (" · 72% ctx (compact @80%)".to_string(), "33"));
        assert_eq!(text(85), (" · 85% ctx (compact @80%)".to_string(), "31"));
    }

    /// T-C5: context usage feeds the spinner's live value, clamped to 100.
    #[test]
    fn ctx_live_value_follows_usage() {
        let mut r = TextRenderer::with_settings(false, 80);
        r.render_context_usage(72);
        assert_eq!(r.ctx_live.load(Ordering::Relaxed), 72);
        r.render_context_usage(250);
        assert_eq!(r.ctx_live.load(Ordering::Relaxed), 100);
        assert_eq!(r.last_context_pct, Some(100));
    }

    /// T-C6: `/status` uses the same thresholds — 72 % is yellow.
    #[test]
    fn ctx_status_line_uses_the_same_colour() {
        let mut r = TextRenderer::with_settings(true, 80);
        r.render_context_usage(72);
        let line = r
            .status_lines()
            .into_iter()
            .find(|l| l.contains("Context"))
            .unwrap();
        assert!(line.contains("\x1b[33m72%"), "{line:?}");
    }

    /// T-D1: zero-padded 24 h time, `Z` only for UTC.
    #[test]
    fn hhmm_formatting() {
        assert_eq!(fmt_hhmm(0, 0, false), "00:00");
        assert_eq!(fmt_hhmm(23, 59, false), "23:59");
        assert_eq!(fmt_hhmm(9, 5, true), "09:05Z");
    }

    fn done_time_at(line: &str) -> Option<usize> {
        let at = line.find(" · done ")? + " · done ".len();
        let t: Vec<char> = line[at..].chars().take(6).collect();
        let ok = t.len() >= 5
            && t[2] == ':'
            && [0, 1, 3, 4].iter().all(|&i| t[i].is_ascii_digit())
            && (t.len() == 5 || t[5] == 'Z' || t[5] == ' ');
        ok.then_some(at)
    }

    /// T-D2: the turn-end line carries ` · done HH:MM`, before `[context exhausted]`.
    #[test]
    fn hhmm_on_the_turn_end_line() {
        let mut r = TextRenderer::with_settings(false, 120);
        r.record_lines();
        r.render_turn_start(1);
        r.render_turn_end("done", None, None, true, 1);
        let line = r
            .recorded_lines()
            .iter()
            .find(|l| l.contains("Turn 1"))
            .cloned()
            .unwrap();
        let at = done_time_at(&line).unwrap_or_else(|| panic!("{line:?}"));
        assert!(line.find("[context exhausted]").unwrap() > at, "{line:?}");
    }
}

impl Default for TextRenderer {
    fn default() -> Self {
        Self::new()
    }
}

impl Drop for TextRenderer {
    fn drop(&mut self) {
        self.stop_spinner();
        // R2 I2: notes still queued are written if Drop runs. It does NOT run on a
        // forced `_exit` (or while a strong handle is pinned), so the exit paths flush
        // explicitly with `flush_notes_shared` (S2, chela#1360).
        let mut err = self.term(true);
        for note in self.take_agent_notes() {
            let _ = writeln!(err, "{note}");
        }
    }
}

/// Approximate display width of a string (counting chars). Good enough for terminal
/// layout — full Unicode width (grapheme clusters, CJK double-width) is out of scope
/// without a dependency.
fn display_width(s: &str) -> usize {
    s.chars().count()
}

/// Query the terminal width via ioctl on unix.
fn terminal_width() -> Option<usize> {
    #[cfg(unix)]
    {
        use std::mem::MaybeUninit;
        unsafe {
            let mut ws = MaybeUninit::<libc::winsize>::uninit();
            if libc::ioctl(1, libc::TIOCGWINSZ, ws.as_mut_ptr()) == 0 {
                let ws = ws.assume_init();
                if ws.ws_col > 0 {
                    return Some(ws.ws_col as usize);
                }
            }
        }
        None
    }
    #[cfg(not(unix))]
    {
        None
    }
}

/// Summarise a JSON tool input as `key=value, key=value +N`.
/// Mirrors `summarize_tool_input` in `main.rs`.
fn summarize_tool_input(input: &str) -> String {
    if let Ok(obj) = serde_json::from_str::<serde_json::Value>(input) {
        if let Some(map) = obj.as_object() {
            let parts: Vec<String> = map
                .iter()
                .take(3)
                .map(|(k, v)| {
                    let v_str = match v {
                        serde_json::Value::String(s) => {
                            // chela#533 B12: strip cd-prefix noise from the command field.
                            let s: &str = if k == "command" {
                                strip_cd_prefix(s)
                            } else {
                                s
                            };
                            if s.chars().count() > 40 {
                                let truncated: String = s.chars().take(37).collect();
                                format!("\"{truncated}...\"")
                            } else {
                                format!("\"{s}\"")
                            }
                        }
                        other => {
                            let rendered = other.to_string();
                            if rendered.chars().count() > 40 {
                                let truncated: String = rendered.chars().take(37).collect();
                                format!("{truncated}...")
                            } else {
                                rendered
                            }
                        }
                    };
                    format!("{k}={v_str}")
                })
                .collect();
            let suffix = if map.len() > 3 {
                format!(" +{}", map.len() - 3)
            } else {
                String::new()
            };
            return format!("{}{suffix}", parts.join(", "));
        }
    }
    input.to_string()
}

// --- Markdown block rendering (chela#504) -------------------------------------

/// Truncate at the last word boundary within `max` chars.
fn truncate_at_word(text: &str, max: usize) -> String {
    if text.len() <= max {
        return text.to_string();
    }
    // chela#485 (436-L2): neither cut splits a `[REDACTED:…]` marker.
    let cut = marker_safe_cut(text, text.floor_char_boundary(max));
    let cut = match text[..cut].rfind(' ') {
        Some(pos) if pos > max / 2 => marker_safe_cut(text, pos),
        _ => cut,
    };
    format!("{}…", &text[..cut])
}

/// chela#936: colour + text for a compaction notice. The reason comes from a
/// hook's stderr; the hooks crate already sanitises it, and `sanitize_line`
/// strips any control character again here so the pane is never driven by it.
fn compact_notice_line(code: &str, reason: Option<&str>) -> (&'static str, String) {
    let reason = reason.map(sanitize_one_line);
    let with = |head: &str| match &reason {
        Some(r) if !r.trim().is_empty() => format!("{head}: {}", r.trim()),
        _ => head.to_string(),
    };
    match code {
        "compact_blocked" => ("31", with("✗ /compact blocked by PreCompact hook")),
        "compact_veto_overridden" => (
            "33",
            with("⚠ /compact: PreCompact hook said no — proceeded (fail-open)"),
        ),
        "compact_hook_failed" => ("33", with("⚠ /compact: PreCompact hook failed — proceeded")),
        "post_compact_context_added" => {
            ("2;33", with("/compact: PostCompact resume context added"))
        }
        "post_compact_hook_failed" => ("33", with("⚠ /compact: PostCompact hook failed")),
        "compact_transcript_unavailable" => (
            "33",
            with("⚠ /compact: no transcript for the hooks (transcript_path empty)"),
        ),
        "compact_noop" => ("2", with("/compact: nothing to compact yet")),
        "ledger_digest_shadow" => ("2", with("/compact: ledger digest (shadow)")),
        "ledger_digest_shadow_failed" => ("33", with("⚠ /compact: ledger digest (shadow) failed")),
        "compact_interrupted" => ("33", with("⚠ /compact: interrupted — history untouched")),
        other => ("33", with(&format!("⚠ /compact: {other}"))),
    }
}

/// chela#1045: the reason shown for a failed tool call — the first line of its
/// output, on one line with control characters removed (tool output is untrusted),
/// at most 60 chars. The one source for every tool-error reason line.
/// chela#1142: the fixed label and the first preview line of a failed bash display.
fn failed_reason(display: &ToolDisplay) -> Option<(String, Option<String>)> {
    let label = display.status.label().filter(|_| display.status.failed())?;
    let first = match &display.preview {
        Preview::Lines { lines, .. } => lines.first().cloned(),
        Preview::Unavailable => None,
    };
    Some((label, first))
}

fn error_reason(output: &str) -> String {
    let first = sanitize_one_line(output.lines().next().unwrap_or(""));
    if first.chars().count() <= 60 {
        return first;
    }
    // PR #1353 r10 S2: a cut reason ends in `…`, 60 chars in all.
    let at = first.char_indices().nth(59).map_or(first.len(), |(i, _)| i);
    let cut = marker_safe_cut(&first, at);
    format!("{}…", first[..cut].trim_end())
}

/// End of a `[REDACTED:label]` at `start`, or `None` when this is not a marker (chela#1357,
/// chela#1371). The redactor always writes its `[REDACTED:` prefix, so an opener without the
/// colon (`[REDACTED tail`) is not a marker; the label after it must pass the shared
/// [`crate::scrub::is_marker_label`] (any key shape, no `[REDACTED:`). An unclosed opener is not a
/// marker either.
fn genuine_marker_end(s: &str, start: usize) -> Option<usize> {
    let body = start + "[REDACTED".len();
    if s.as_bytes().get(body) != Some(&b':') {
        return None;
    }
    let label_start = body + 1;
    let close = s[label_start..].find(']')?;
    crate::scrub::is_marker_label(&s[label_start..label_start + close])
        .then_some(label_start + close + 1)
}

/// BUX-1 P1: a cut at byte `at` moved back to the start of a `[REDACTED…]` marker it
/// would split, so a marker is shown whole or not at all. An opener that is not a marker
/// (chela#1357) resumes at the next byte.
fn marker_safe_cut(s: &str, at: usize) -> usize {
    let mut from = 0;
    while let Some(i) = s[from..].find("[REDACTED") {
        let start = from + i;
        if start >= at {
            break;
        }
        let Some(end) = genuine_marker_end(s, start) else {
            from = start + 1;
            continue;
        };
        if at < end {
            return start;
        }
        from = end;
    }
    at
}

/// BUX-1 P1: `s` in at most `cols` display cells; a cut ends in `…` and never splits a
/// `[REDACTED…]` marker.
fn fit_keeping_markers(s: &str, cols: usize) -> String {
    if s.width() <= cols {
        return s.to_string();
    }
    let cut = fit_cols(s, cols);
    let kept = cut.strip_suffix('…').unwrap_or(&cut).len();
    let mut out = s[..marker_safe_cut(s, kept)].trim_end().to_string();
    if cols > 0 {
        out.push('…');
    }
    out
}

/// PR #1353 r8 I1: a run line's head (`├─ {name}: +N more` or `├─ {name}: `) in `cols`
/// cells: the tool name is cut first, then the rest, to `├─ …` at the least.
fn fit_run_head(head: &str, name: &str, cols: usize) -> String {
    let cols = cols.max(4);
    if head.width() <= cols {
        return head.to_string();
    }
    let after = head.strip_prefix("├─ ").and_then(|h| h.strip_prefix(name));
    match after {
        Some(after) if 3 + after.width() < cols => {
            format!("├─ {}{after}", fit_cols(name, cols - 3 - after.width()))
        }
        _ => fit_cols(head, cols),
    }
}

/// PR #1353 r8 S2: a run's first error reason in `room` cells, or `None` for nothing to
/// say. A cut keeps a fixed `exit N` / `signal N` label whole when it fits; a cut stub
/// without one (`"e…"`) is left out. An uncut reason is always kept.
fn fit_run_reason(reason: &str, room: usize) -> Option<String> {
    let fitted = fit_keeping_markers(reason, room);
    if fitted == reason {
        return (!fitted.is_empty()).then_some(fitted);
    }
    let label = reason.split(": ").next().filter(|l| {
        l.starts_with("exit ")
            || l.starts_with("signal ")
            || matches!(*l, "interrupted" | "timed out")
    });
    match label {
        Some(l) if fitted.starts_with(&format!("{l}:")) || fitted.starts_with(&format!("{l}…")) => {
            Some(fitted)
        }
        Some(l) if l.width() < room => Some(format!("{l}…")),
        Some(l) if l.width() == room => Some(l.to_string()),
        Some(_) => None,
        None => (fitted.width() >= 8).then_some(fitted),
    }
}

/// Tab, CR, U+2028 and U+2029. [`separator_forms`] folds each of these to one space
/// on the display form and deletes them on the joined form, so a split token can
/// still be found. [`sanitize_one_line`] folds them, and newlines, to a space. A
/// complete RGI subdivision flag is the other difference: sanitize keeps one, strip
/// drops its tag characters with the rest of Cf.
fn is_token_separator(c: char) -> bool {
    matches!(c, '\t' | '\r' | '\u{2028}' | '\u{2029}')
}

/// Strips control characters (ANSI escapes, bell, null, ...) except
/// \n / \r / \t — same semantics as the old char-by-char filter.
fn sanitize_line(line: &str) -> String {
    line.chars()
        .filter(|c| !c.is_control() || *c == '\n' || *c == '\r' || *c == '\t')
        .collect()
}

/// chela#1114: a character that shows nothing on its own — whitespace, a bidi or format
/// character, ZWNJ/ZWJ (kept by [`sanitize_one_line`]) or another Unicode default-ignorable
/// code point (variation selectors, Hangul fillers, Mongolian selectors), or the braille blank.
fn shows_nothing(c: char) -> bool {
    c.is_whitespace()
        || is_bidi_or_invisible(c)
        || matches!(
            c,
            '\u{200C}'
                | '\u{200D}'
                | '\u{115F}'
                | '\u{1160}'
                | '\u{17B4}'
                | '\u{17B5}'
                | '\u{180B}'..='\u{180F}'
                | '\u{3164}'
                | '\u{FE00}'..='\u{FE0F}'
                | '\u{2800}'
                | '\u{FFA0}'
                | '\u{FFF0}'..='\u{FFF8}'
                | '\u{E0000}'..='\u{E0FFF}'
        )
}

/// chela#877: [`sanitize_line`] folded onto one line — `\n`, `\r`, `\t` and the
/// Unicode line/paragraph separators (U+2028/9) become spaces, so off-process text (a
/// provider error body, a hook reason) can neither drive the terminal nor overwrite or
/// forge a line of its own. chela#1014: bidi controls and every invisible format
/// character (Unicode Cf) are dropped too, so the text cannot reorder or hide what the
/// line shows. ZWNJ/ZWJ (U+200C/D) stay — scripts and emoji sequences need them and they
/// reorder nothing. Other non-ASCII text is kept.
#[must_use]
pub fn sanitize_one_line(text: &str) -> String {
    let chars: Vec<char> = sanitize_line(text).chars().collect();
    let mut out = String::with_capacity(text.len());
    let mut i = 0;
    while i < chars.len() {
        let c = chars[i];
        i += 1;
        match c {
            c if c == '\n' || is_token_separator(c) => out.push(' '),
            // chela#1075 (N8): a subdivision-flag emoji tag sequence is kept whole; any other
            // tag character is dropped below, as it can smuggle hidden ASCII.
            '\u{1F3F4}' => {
                out.push(c);
                if let Some(n) = emoji_tag_len(&chars[i..]) {
                    out.extend(&chars[i..i + n]);
                    i += n;
                }
            }
            c if is_bidi_or_invisible(c) => {}
            c => out.push(c),
        }
    }
    out
}

/// BUX-3 r1 (I2): whether the joined form of [`separator_forms`] keeps `c` (it drops
/// control characters but `\n`, separators, Cf and zero-width characters).
#[must_use]
pub fn joined_keeps(c: char) -> bool {
    (!c.is_control() || c == '\n')
        && !is_token_separator(c)
        && !is_bidi_or_invisible(c)
        && c.width() != Some(0)
}

/// chela#601: [`joined_keeps`], or a break or blank the one-line cleaner turns into a space.
#[must_use]
pub fn shown_or_break(c: char) -> bool {
    is_token_separator(c) || joined_keeps(c)
}

/// Spaced form and separator-deleted form. `joined_at[i]` maps joined byte `i` onto `spaced`.
pub struct SeparatorForms {
    pub spaced: String,
    pub joined: String,
    pub joined_at: Vec<usize>,
}

#[must_use]
pub fn separator_forms(text: &str) -> SeparatorForms {
    let mut spaced = String::with_capacity(text.len());
    let mut joined = String::with_capacity(text.len());
    let mut joined_at = Vec::with_capacity(text.len() + 1);
    let mut end_at = 0usize;
    for c in sanitize_line(text).chars() {
        if is_token_separator(c) {
            spaced.push(' ');
            continue;
        }
        if is_bidi_or_invisible(c) {
            continue;
        }
        let start = spaced.len();
        spaced.push(c);
        // BUX-3 #1142: the joined form also skips every zero-width char (ZWJ/ZWNJ, VS16,
        // combining marks), so a value they split is found; the spaced form keeps them.
        if c.width() == Some(0) {
            continue;
        }
        joined.push(c);
        end_at = spaced.len();
        joined_at.extend((0..c.len_utf8()).map(|i| start + i));
    }
    joined_at.push(end_at);
    SeparatorForms {
        spaced,
        joined,
        joined_at,
    }
}

/// [`TextRenderer::render_error`]'s line, uncoloured. chela#1378: a provider error body can
/// echo a registered value, so `redact` runs before the scrub; chela#464: a JSON body's
/// message, read from the redacted line (else the line).
#[must_use]
pub fn error_line(code: &str, message: &str, redact: &dyn Fn(&str) -> String) -> String {
    let (code, message) = (redact(code), redact(message));
    let message = crate::scrub::error_message_line(&message, redact)
        .unwrap_or_else(|| error_text_line(&message, redact));
    format!("✗ [{}] {message}", crate::scrub::scrub_one_line(&code))
}

/// chela#541 item 6: the error line of a body that is not a JSON message. `redacted` is the
/// text after the caller's redaction; it is scrubbed to one line (the scrub also masks a key or
/// value a ZWNJ/ZWJ splits), and only then are the joiners dropped from what shows. Dropping
/// them can bring a known value together (`s3cr<ZWNJ>et`), so the joined line goes through
/// `redact` and the scrub once more, which only adds masks.
fn error_text_line(redacted: &str, redact: &dyn Fn(&str) -> String) -> String {
    let line = crate::scrub::scrub_one_line(redacted);
    let is_joiner = |c: char| matches!(c, '\u{200C}' | '\u{200D}');
    if !line.contains(is_joiner) {
        return line;
    }
    let joined: String = line.chars().filter(|c| !is_joiner(*c)).collect();
    crate::scrub::scrub_one_line(&redact(&joined))
}

/// chela#1259 / #1261: each [`is_token_separator`] becomes one space (`a<TAB>b` displays as `a b`).
fn strip_hidden(text: &str) -> String {
    separator_forms(text).spaced
}

/// chela#1259: JSON strings through [`strip_hidden`] before redaction; non-JSON stripped as text.
#[must_use]
pub fn strip_tool_input(input: &str) -> String {
    let Ok(value) = serde_json::from_str::<serde_json::Value>(input) else {
        return strip_hidden(input);
    };
    let stripped = strip_json_strings(&value);
    if stripped == value {
        input.to_string()
    } else {
        stripped.to_string()
    }
}

fn strip_json_strings(value: &serde_json::Value) -> serde_json::Value {
    use serde_json::Value;
    match value {
        Value::String(s) => Value::String(strip_hidden(s)),
        Value::Array(items) => Value::Array(items.iter().map(strip_json_strings).collect()),
        Value::Object(map) => Value::Object(
            map.iter()
                .map(|(k, v)| (strip_hidden(k), strip_json_strings(v)))
                .collect(),
        ),
        other => other.clone(),
    }
}

/// chela#1075 (N8): length of an emoji tag sequence body at the start of `rest` — the tag
/// characters then the cancel tag (U+E007F) — when it spells one of the three RGI subdivision
/// flags (England, Scotland, Wales), else `None`. Any other tag run is a hidden-ASCII
/// channel and is dropped. The lookahead is 8 characters, so a long run of black flags with no
/// cancel tag stays linear.
fn emoji_tag_len(rest: &[char]) -> Option<usize> {
    const RGI: [&str; 3] = ["gbeng", "gbsct", "gbwls"];
    let head = &rest[..rest.len().min(8)];
    let end = head.iter().position(|&c| c == '\u{E007F}')?;
    let payload: String = head[..end]
        .iter()
        // PR #1353 r11 S2: a lookahead char below the tag block is no tag (no underflow).
        .map(|&c| {
            (c as u32)
                .checked_sub(0xE0000)
                .and_then(char::from_u32)
                .unwrap_or('?')
        })
        .collect();
    RGI.contains(&payload.as_str()).then_some(end + 1)
}

/// Short name of a hidden character for a refusal that names it; `None` when there is none.
#[must_use]
pub fn hidden_char_name(c: char) -> Option<&'static str> {
    Some(match c {
        '\n' => "line break",
        '\u{00AD}' => "soft hyphen",
        '\u{034F}' => "combining grapheme joiner",
        '\u{061C}' => "arabic letter mark",
        '\u{180E}' => "mongolian vowel separator",
        '\u{200B}' => "zero width space",
        '\u{200C}' => "zero width non-joiner",
        '\u{200D}' => "zero width joiner",
        '\u{200E}' => "left-to-right mark",
        '\u{200F}' => "right-to-left mark",
        '\u{2028}' => "line separator",
        '\u{2029}' => "paragraph separator",
        '\u{202A}' => "left-to-right embedding",
        '\u{202B}' => "right-to-left embedding",
        '\u{202C}' => "pop directional formatting",
        '\u{202D}' => "left-to-right override",
        '\u{202E}' => "right-to-left override",
        '\u{2060}' => "word joiner",
        '\u{2066}' => "left-to-right isolate",
        '\u{2067}' => "right-to-left isolate",
        '\u{2068}' => "first strong isolate",
        '\u{2069}' => "pop directional isolate",
        '\u{FEFF}' => "byte order mark",
        _ => return None,
    })
}

/// A character as a message names it: `U+200B zero width space`, or `U+0007` alone.
#[must_use]
pub fn describe_hidden_char(c: char) -> String {
    match hidden_char_name(c) {
        Some(name) => format!("U+{:04X} {name}", c as u32),
        None => format!("U+{:04X}", c as u32),
    }
}

/// A control character but tab, a line separator, or a character that shows nothing.
fn is_hidden_char(c: char) -> bool {
    bad_steer_char(c.encode_utf8(&mut [0; 4])).is_some()
        || is_bidi_or_invisible(c)
        || matches!(
            c,
            '\u{200C}'
                | '\u{200D}'
                | '\u{115F}'
                | '\u{1160}'
                | '\u{17B4}'
                | '\u{17B5}'
                | '\u{180B}'..='\u{180F}'
                | '\u{3164}'
                | '\u{FE00}'..='\u{FE0F}'
                | '\u{2800}'
                | '\u{FFA0}'
                | '\u{FFF0}'..='\u{FFF8}'
                | '\u{E0000}'..='\u{E0FFF}'
        )
}

/// The first character of `text` a steer line may not carry: a control character but tab, or
/// a line or paragraph separator. Emoji and some scripts need the zero-width ones.
#[must_use]
pub fn bad_steer_char(text: &str) -> Option<char> {
    text.chars()
        .find(|c| c.is_control() && *c != '\t' || matches!(c, '\u{2028}' | '\u{2029}'))
}

fn is_steer_command(line: &str) -> bool {
    line == "/steer"
        || line
            .strip_prefix("/steer")
            .is_some_and(|rest| rest.starts_with(|c: char| c.is_whitespace() || c.is_control()))
}

/// The refusal for a `/steer` line that carries a control character, or for a line that is one
/// only once the characters that show nothing are taken away.
#[must_use]
pub fn steer_refusal(text: &str) -> Option<String> {
    let line = text.trim();
    let bad = if is_steer_command(line) {
        bad_steer_char(line)?
    } else {
        let shown: String = line.chars().filter(|c| !is_hidden_char(*c)).collect();
        is_steer_command(&shown).then_some(())?;
        line.chars().find(|c| is_hidden_char(*c))?
    };
    Some(format!(
        "/steer takes one line, without control characters: {}",
        describe_hidden_char(bad)
    ))
}

/// chela#1014: the Unicode Cf (format) category — bidi embeddings, overrides, isolates
/// and marks, zero-width and invisible operators, the soft hyphen, the BOM, tag
/// characters — plus the combining grapheme joiner (U+034F), minus ZWNJ/ZWJ. The Arabic
/// number signs (U+0600-0605, U+06DD) are Cf but visible and meaningful (they enclose the
/// digits after them), so they stay (chela#1075, N8).
pub fn is_bidi_or_invisible(c: char) -> bool {
    matches!(
        c,
        '\u{00AD}'
            | '\u{034F}'
            | '\u{061C}'
            | '\u{070F}'
            | '\u{0890}'..='\u{0891}'
            | '\u{08E2}'
            | '\u{180E}'
            | '\u{200B}'
            | '\u{200E}'..='\u{200F}'
            | '\u{202A}'..='\u{202E}'
            | '\u{2060}'..='\u{206F}'
            | '\u{FEFF}'
            | '\u{FFF9}'..='\u{FFFB}'
            | '\u{110BD}'
            | '\u{110CD}'
            | '\u{13430}'..='\u{1343F}'
            | '\u{1BCA0}'..='\u{1BCA3}'
            | '\u{1D173}'..='\u{1D17A}'
            | '\u{E0001}'
            | '\u{E0020}'..='\u{E007F}'
    )
}

/// A row of only `---`/`:--:` style cells — the markdown table separator.
fn is_separator_row(line: &str) -> bool {
    let cells = split_row(line);
    !cells.is_empty()
        && cells.iter().all(|c| {
            let t = c.trim();
            !t.is_empty() && t.chars().all(|ch| ch == '-' || ch == ':') && t.contains('-')
        })
}

/// Splits `| a | b |` into cells, stripping outer pipes and trimming.
/// Empty leading/trailing cells from outer pipes are dropped.
fn split_row(line: &str) -> Vec<String> {
    let t = line.trim();
    let inner = t.strip_prefix('|').unwrap_or(t);
    let inner = inner.strip_suffix('|').unwrap_or(inner);
    inner.split('|').map(|c| c.trim().to_string()).collect()
}

/// Starting at `lines[start]`, returns Some(end) when a markdown table
/// (pipe row + separator row) begins there; prose containing pipes is NOT
/// a table — the separator row is required.
fn detect_table_block(lines: &[&str], start: usize) -> Option<usize> {
    let first = *lines.get(start)?;
    if !first.contains('|') || is_separator_row(first) {
        return None;
    }
    let second = *lines.get(start + 1)?;
    if !is_separator_row(second) {
        return None;
    }
    let mut end = start + 2;
    while let Some(l) = lines.get(end) {
        if l.contains('|') && !l.trim().is_empty() {
            end += 1;
        } else {
            break;
        }
    }
    Some(end)
}

/// Parses table lines into cell contents (separator rows skipped,
/// cells sanitized + trimmed).
fn parse_table(lines: &[&str]) -> Vec<Vec<String>> {
    lines
        .iter()
        .filter(|l| !is_separator_row(l))
        .map(|l| {
            split_row(l)
                .into_iter()
                .map(|c| sanitize_line(&c))
                .collect()
        })
        .collect()
}

impl TextRenderer {
    /// Renders parsed rows as a box-drawing table, column widths measured
    /// with UnicodeWidthStr (Thai combining marks are width 0).
    fn render_table(&self, rows: &[Vec<String>]) -> Vec<String> {
        let cols = rows.iter().map(|r| r.len()).max().unwrap_or(0);
        if cols == 0 {
            return Vec::new();
        }
        let widths: Vec<usize> = (0..cols)
            .map(|c| {
                rows.iter()
                    .map(|r| UnicodeWidthStr::width(r.get(c).map(String::as_str).unwrap_or("")))
                    .max()
                    .unwrap_or(0)
            })
            .collect();
        let border = |l: &str, m: &str, r: &str| {
            let seg: Vec<String> = widths.iter().map(|w| "─".repeat(w + 2)).collect();
            self.fmt_color("2", &format!("{l}{}{r}", seg.join(m)))
        };
        let row_line = |cells: &Vec<String>, bold: bool| {
            // Each cell occupies width w + 2 (one space each side), matching
            // the border segments exactly — the alignment invariant.
            let rendered: Vec<String> = (0..cols)
                .map(|c| {
                    let cell = cells.get(c).cloned().unwrap_or_default();
                    let pad = widths[c] - UnicodeWidthStr::width(cell.as_str());
                    let text = format!(" {cell}{} ", " ".repeat(pad));
                    if bold {
                        self.fmt_color("1", &text)
                    } else {
                        text
                    }
                })
                .collect();
            format!(
                "{}{}{}",
                self.fmt_color("2", "│"),
                rendered.join(&self.fmt_color("2", "│")),
                self.fmt_color("2", "│")
            )
        };
        let mut out = vec![border("┌", "┬", "┐")];
        if let Some((header, rest)) = rows.split_first() {
            out.push(row_line(header, true));
            if !rest.is_empty() {
                out.push(border("├", "┼", "┤"));
            }
            for r in rest {
                out.push(row_line(r, false));
            }
        }
        out.push(border("└", "┴", "┘"));
        out
    }

    /// Minimal inline markdown: `## heading` and `**bold**` -> bold,
    /// `` `code` `` -> cyan. Single-pass, no nesting, no regex.
    fn render_markdown_line(&self, line: &str) -> String {
        let t = line.trim_start();
        if let Some(heading) = t.strip_prefix("## ") {
            return self.fmt_color("1", heading);
        }
        if let Some(heading) = t.strip_prefix("# ") {
            return self.fmt_color("1", heading);
        }
        let mut out = String::new();
        let mut rest = line;
        while let Some(pos) = rest.find("**") {
            out.push_str(&rest[..pos]);
            rest = &rest[pos + 2..];
            if let Some(end) = rest.find("**") {
                out.push_str(&self.fmt_color("1", &rest[..end]));
                rest = &rest[end + 2..];
            } else {
                out.push_str("**");
                break;
            }
        }
        out.push_str(rest);
        let mut out2 = String::new();
        let mut rest = out.as_str();
        while let Some(pos) = rest.find('`') {
            out2.push_str(&rest[..pos]);
            rest = &rest[pos + 1..];
            if let Some(end) = rest.find('`') {
                out2.push_str(&self.fmt_color("36", &rest[..end]));
                rest = &rest[end + 1..];
            } else {
                out2.push('`');
                break;
            }
        }
        out2.push_str(rest);
        out2
    }
}

#[cfg(test)]
mod markdown_tests {
    use super::*;

    fn r() -> TextRenderer {
        TextRenderer::with_settings(false, 120)
    }

    #[test]
    fn table_detection_finds_pipe_delimited_block() {
        let lines: Vec<&str> = vec!["| a | b |", "|---|---|", "| 1 | 2 |", "plain"];
        assert_eq!(detect_table_block(&lines, 0), Some(3));
    }

    #[test]
    fn table_detection_skips_non_table() {
        let lines: Vec<&str> = vec!["just prose", "more prose"];
        assert_eq!(detect_table_block(&lines, 0), None);
    }

    #[test]
    fn table_detection_rejects_prose_with_pipes() {
        // Peer-review R1 regression: single pipe line is not a table.
        let lines: Vec<&str> = vec!["options: a | b | c", "next line"];
        assert_eq!(detect_table_block(&lines, 0), None);
    }

    #[test]
    fn table_detection_requires_separator_row() {
        // Header-only pipe lines without |---| are NOT tables.
        let lines: Vec<&str> = vec!["| a | b |", "| 1 | 2 |"];
        assert_eq!(detect_table_block(&lines, 0), None);
    }

    #[test]
    fn separator_row_strips_empty_outer_cells() {
        // Peer-review R1 note: leading/trailing empty cells from outer
        // pipes must not disqualify the separator.
        assert!(is_separator_row("| --- | --- |"));
        assert!(is_separator_row("|:---:|---:|"));
        assert!(is_separator_row("| --- |"));
        assert!(!is_separator_row("| a | --- |"));
        assert!(!is_separator_row("prose"));
    }

    #[test]
    fn table_parse_extracts_cells() {
        let lines: Vec<&str> = vec!["| a | b |", "|---|---|", "| 1 | 2 |"];
        let rows = parse_table(&lines);
        assert_eq!(rows, vec![vec!["a", "b"], vec!["1", "2"]]);
    }

    #[test]
    fn table_parse_handles_empty_cells() {
        let lines: Vec<&str> = vec!["| a |  |", "|---|---|", "|  | v |"];
        let rows = parse_table(&lines);
        assert_eq!(rows.len(), 2);
        assert_eq!(rows[1], vec!["", "v"]);
    }

    #[test]
    fn table_render_aligns_columns() {
        let rows = vec![
            vec!["name".to_string(), "value".to_string()],
            vec!["x".to_string(), "long-value".to_string()],
        ];
        let out = r().render_table(&rows);
        assert_eq!(out.len(), 5); // top, header, sep, data, bottom
                                  // col0 width = 4 ("name"); col1 width = 10 ("long-value").
                                  // Cells are padded to column width; the row wrapper adds one
                                  // decoration space on each side ("│ {cells} │").
        assert!(out[0].contains("┌"), "box top: {}", out[0]);
        assert!(out[0].ends_with("┐"), "box top right: {}", out[0]);
        // Cells are " content<pad> " (w+2) — matching border segments.
        assert!(out[1].contains("│ name │"), "header col0: {}", out[1]);
        assert!(
            out[1].contains("│ value      │"),
            "header col1 pad: {}",
            out[1]
        );
        assert!(out[2].contains("┼"), "box middle: {}", out[2]);
        assert!(out[3].contains("│ x    │"), "data col0 pad: {}", out[3]);
        assert!(out[3].contains("│ long-value │"), "data col1: {}", out[3]);
        assert!(out[4].contains("└"), "box bottom: {}", out[4]);
        // every line has identical display width (alignment invariant)
        let w = unicode_width::UnicodeWidthStr::width;
        let widths: Vec<usize> = out.iter().map(|l| w(l.as_str())).collect();
        assert!(
            widths.iter().all(|x| *x == widths[0]),
            "aligned: {widths:?}"
        );
    }

    #[test]
    fn table_render_handles_thai() {
        // Thai combining marks (tone/vowel above/below) are width 0 —
        // alignment must use display width, not char count.
        let rows = vec![
            vec!["ชื่อ".to_string(), "ค่า".to_string()],
            vec!["abc".to_string(), "x".to_string()],
        ];
        let out = r().render_table(&rows);
        assert!(out.len() == 5);
        // "ชื่อ" is 4 chars but width 3-ish; padding compensates so the
        // border char column lines up (structural assertion: every data
        // line has the same display width).
        let w = |s: &str| unicode_width::UnicodeWidthStr::width(s);
        let header_w = w(&out[1]);
        for line in &out[3..4] {
            assert_eq!(w(line), header_w, "thai row width mismatch");
        }
    }

    #[test]
    fn table_render_single_column() {
        let rows = vec![vec!["only".to_string()], vec!["1".to_string()]];
        let out = r().render_table(&rows);
        assert!(out.len() == 5);
        assert!(out[1].contains("only"));
    }

    #[test]
    fn render_markdown_line_bold() {
        assert_eq!(r().render_markdown_line("a **bold** b"), "a bold b"); // no color -> plain
        assert_eq!(r().render_markdown_line("**x**"), "x");
        assert_eq!(r().render_markdown_line("no pairs"), "no pairs");
        assert_eq!(r().render_markdown_line("odd ** mark"), "odd ** mark");
    }

    #[test]
    fn render_markdown_line_heading() {
        assert_eq!(r().render_markdown_line("## Title"), "Title");
        assert_eq!(r().render_markdown_line("# Title"), "Title");
        assert_eq!(r().render_markdown_line("### deep"), "### deep"); // only h1/h2
    }

    #[test]
    fn render_markdown_line_code() {
        assert_eq!(r().render_markdown_line("use `foo` here"), "use foo here");
        assert_eq!(r().render_markdown_line("odd ` mark"), "odd ` mark");
    }

    #[test]
    fn sanitize_line_strips_control_chars() {
        assert_eq!(sanitize_line("a\u{07}b"), "ab"); // bell
        assert_eq!(sanitize_line("a\u{1b}[31mred\u{1b}[0m"), "a[31mred[0m"); // ANSI stripped as ctrl
        assert_eq!(sanitize_line("a\u{00}b"), "ab"); // null
        assert_eq!(sanitize_line("a\tb"), "a\tb"); // tab kept
    }

    #[test]
    fn render_message_with_table() {
        let mut renderer = TextRenderer::with_settings(false, 120);
        renderer.render_message("Header text\n\n| a | b |\n|---|---|\n| 1 | 2 |\n\nFooter");
        // structural: no panic, delivery not failed
        assert!(!renderer
            .delivery_failed
            .load(std::sync::atomic::Ordering::Relaxed));
    }

    #[test]
    fn render_message_without_table() {
        let mut renderer = TextRenderer::with_settings(false, 120);
        renderer.render_message("plain text only");
        assert!(!renderer
            .delivery_failed
            .load(std::sync::atomic::Ordering::Relaxed));
    }

    #[test]
    fn render_message_sanitizes_model_output() {
        // Peer-review R1 regression: ANSI escapes in model text stripped.
        let mut renderer = TextRenderer::with_settings(false, 120);
        renderer.render_message("ok\u{1b}[2K\u{07}done");
        assert!(!renderer
            .delivery_failed
            .load(std::sync::atomic::Ordering::Relaxed));
    }

    #[test]
    fn render_message_empty() {
        let mut renderer = TextRenderer::with_settings(false, 120);
        renderer.render_message("   ");
        assert!(!renderer
            .delivery_failed
            .load(std::sync::atomic::Ordering::Relaxed));
    }
}

#[cfg(test)]
mod status_line_tests {
    use super::*;

    fn renderer() -> TextRenderer {
        TextRenderer::with_settings(false, 120)
    }

    fn sample() -> TaskStatus {
        TaskStatus {
            label: "#348 status line".to_string(),
            phase: "executing".to_string(),
            phase_step: None,
            phase_total: None,
            acs: vec![
                (
                    "AC1".to_string(),
                    "TaskState struct".to_string(),
                    AcMark::Passed,
                ),
                (
                    "AC2".to_string(),
                    "Phase transitions".to_string(),
                    AcMark::Passed,
                ),
                (
                    "AC3".to_string(),
                    "Auto-callback".to_string(),
                    AcMark::Pending,
                ),
                (
                    "AC4".to_string(),
                    "Turn-based nudge".to_string(),
                    AcMark::Pending,
                ),
            ],
        }
    }

    #[test]
    fn passed_count_counts_only_passed() {
        assert_eq!(sample().passed_count(), 2);
    }

    #[test]
    fn block_lines_shape_header_acs() {
        let r = renderer();
        let lines = r.build_task_status_lines(&sample());
        // chela#554: compact branch removed — header + one row per AC.
        assert_eq!(lines.len(), 1 + 4, "header + 4 AC rows");
        assert!(lines[0].contains("#348 status line"), "label: {}", lines[0]);
        assert!(lines[0].contains("executing"), "phase: {}", lines[0]);
        assert!(lines[0].contains("2/4"), "count: {}", lines[0]);
        // Multi-line: each AC id and description on its own row.
        assert!(lines[1].contains("AC1"), "ac1 row: {}", lines[1]);
        assert!(lines[3].contains("AC3"), "ac3 row: {}", lines[3]);
        assert!(lines[1].contains("TaskState struct"), "desc: {}", lines[1]);
    }

    #[test]
    fn failed_ac_gets_cross_icon() {
        let mut s = sample();
        s.acs[3].2 = AcMark::Failed;
        let r = renderer();
        let lines = r.build_task_status_lines(&s);
        // chela#554: multi-line — failed AC is its own row with ✗.
        assert!(lines[4].contains("AC4"), "failed row: {}", lines[4]);
        assert!(lines[4].contains("✗"), "cross icon: {}", lines[4]);
        assert!(lines[0].contains("2/4"), "count: {}", lines[0]);
    }

    #[test]
    fn render_task_status_sets_height_and_clears() {
        let mut r = renderer();
        assert_eq!(r.status_height, 0);
        r.render_task_status(sample());
        assert_eq!(
            r.status_height, 5,
            "chela#554: header + 4 AC rows (no compact branch)"
        );
        r.clear_status_block();
        assert_eq!(r.status_height, 0);
    }

    #[test]
    fn reset_session_drops_block_state() {
        let mut r = renderer();
        r.render_task_status(sample());
        r.reset_session();
        assert!(r.task_status.is_none(), "next task starts clean");
        assert_eq!(r.status_height, 0);
    }

    #[test]
    fn long_ac_description_truncated() {
        let s = TaskStatus {
            label: "L".to_string(),
            phase: "planning".to_string(),
            phase_step: None,
            phase_total: None,
            acs: vec![("AC9".to_string(), "x".repeat(300), AcMark::Pending)],
        };
        let r = renderer();
        let lines = r.build_task_status_lines(&s);
        // chela#551: no separator; header at [0], AC at [1].
        assert!(
            lines[1].chars().count() <= 122,
            "truncated: {}",
            lines[1].chars().count()
        );
        assert!(
            lines[1].contains("…") || lines[1].len() < 300,
            "truncated: {}",
            lines[1]
        );
    }

    #[test]
    fn render_task_status_dedups_unchanged_snapshot() {
        let mut r = renderer();
        r.render_task_status(sample());
        let h1 = r.status_height;
        // Re-render the SAME snapshot: no-op (review M1) — height unchanged,
        // and the block was not cleared+repinned (no state change).
        r.render_task_status(sample());
        assert_eq!(r.status_height, h1);
        // A CHANGED snapshot re-renders.
        let mut changed = sample();
        changed.acs[2].2 = AcMark::Passed;
        r.render_task_status(changed);
        assert!(r.status_height > 0);
    }

    #[test]
    fn goal_and_ac_text_sanitized_to_single_line() {
        let s = TaskStatus {
            label: "line1\nline2\x1b[2Jboom".to_string(),
            phase: "executing".to_string(),
            phase_step: None,
            phase_total: None,
            acs: vec![(
                "AC1".to_string(),
                "desc\nsecond\x1b[31mred".to_string(),
                AcMark::Pending,
            )],
        };
        let r = renderer();
        let lines = r.build_task_status_lines(&s);
        // chela#551: no separator; header at [0], AC at [1].
        assert_eq!(lines.len(), 2, "one line per block row — no wrapping");
        assert!(!lines[0].contains("line2"), "label keeps first line only");
        assert!(!lines[0].contains("\x1b"), "no raw ESC in label");
        assert!(!lines[1].contains("second"), "desc keeps first line only");
        assert!(!lines[1].contains("\x1b"), "no raw ESC in desc");
    }

    /// chela#485 (436-L2): the goal (50) and AC (40) width cuts never split a marker: it is
    /// shown whole or not at all, at the character cut and at the word cut.
    #[test]
    fn goal_and_ac_cuts_keep_markers_whole() {
        let marker = "[REDACTED:github-token]";
        for lead in 0..60 {
            for space in [false, true] {
                let mut text = "a".repeat(lead);
                if space && lead > 2 {
                    text.replace_range(lead - 2..lead - 1, " ");
                }
                text.push_str(marker);
                text.push_str(" tail tail tail tail tail tail tail");
                for max in [40, 50] {
                    let cut = truncate_at_word(&text, max);
                    let shown = cut.strip_suffix('…').unwrap_or(&cut);
                    assert!(text.starts_with(shown), "{text:?} -> {cut:?}");
                    if let Some(at) = shown.find("[REDACTED") {
                        assert!(shown[at..].starts_with(marker), "{text:?} -> {cut:?}");
                    }
                }
            }
        }
        // A label with a space: the word cut is moved back too.
        let spaced = format!("{}[REDACTED:my key]{}", "a".repeat(22), "b".repeat(30));
        assert_eq!(
            truncate_at_word(&spaced, 40),
            format!("{}…", "a".repeat(22))
        );
        let s = TaskStatus {
            label: format!("{}{marker} more words", "g".repeat(40)),
            phase: "executing".to_string(),
            phase_step: None,
            phase_total: None,
            acs: vec![(
                "AC1".to_string(),
                format!("check {}{marker} x", "d".repeat(25)),
                AcMark::Pending,
            )],
        };
        let lines = renderer().build_task_status_lines(&s);
        assert_eq!(lines.len(), 2, "{lines:?}");
        for line in &lines {
            assert!(
                !line.contains("[REDACTED") || line.contains(marker),
                "{line:?}"
            );
        }
    }

    #[test]
    fn ac_rows_capped_with_more_line() {
        let acs = (0..20)
            .map(|i| (format!("AC{i}"), format!("d{i}"), AcMark::Pending))
            .collect();
        let s = TaskStatus {
            label: "big".to_string(),
            phase: "planning".to_string(),
            phase_step: None,
            phase_total: None,
            acs,
        };
        let r = renderer();
        let lines = r.build_task_status_lines(&s);
        // chela#554: multi-line with MAX_AC_ROWS=15 cap — header + 15 + more.
        assert_eq!(lines.len(), 1 + 15 + 1, "capped: {lines:?}");
        assert!(lines[0].contains("0/20"), "counts in header: {}", lines[0]);
        assert!(lines.last().unwrap().contains("+5 more"), "overflow marker");
    }

    #[test]
    fn task_separator_clears_block_for_next_task() {
        let mut r = renderer();
        r.render_task_status(sample());
        assert!(r.status_height > 0);
        // The separator is the real interactive task boundary (review M3):
        // the completed task's checklist must not leak into the next task.
        r.render_task_separator(1, 3, "$0.50", "done");
        assert!(r.task_status.is_none(), "boundary clears block");
        assert_eq!(r.status_height, 0);
    }

    /// chela#863 review: the separator line must carry the cost label
    /// (as produced by `task_cost_label` in the binary) verbatim, "n/a"
    /// included — `write_line` goes straight to the real stdout fd, so this
    /// exercises the extracted pure formatter instead of capturing output.
    #[test]
    fn task_separator_line_carries_cost_label_verbatim() {
        assert_eq!(
            super::fmt_task_separator_line(1, 3, "$0.50", "done"),
            "── Task 1 complete ── 3 turns · $0.50 · done ──"
        );
        assert_eq!(
            super::fmt_task_separator_line(2, 1, "n/a", "done_failure"),
            "── Task 2 complete ── 1 turns · n/a · done_failure ──"
        );
    }

    #[test]
    fn empty_ac_list_still_renders_header() {
        let s = TaskStatus {
            label: "goal only".to_string(),
            phase: "planning".to_string(),
            phase_step: None,
            phase_total: None,
            acs: vec![],
        };
        let r = renderer();
        let lines = r.build_task_status_lines(&s);
        // chela#551: no separator; header only.
        assert_eq!(lines.len(), 1);
        assert!(lines[0].contains("0/0"), "count: {}", lines[0]);
    }

    // chela#549: prompt_block clears stale status when task logically done.

    #[test]
    fn prompt_block_clears_status_when_all_acs_passed() {
        let mut r = renderer();
        r.render_task_status(TaskStatus {
            label: "task".to_string(),
            phase: "verifying".to_string(),
            phase_step: None,
            phase_total: None,
            acs: vec![
                ("ac1".into(), "first".into(), AcMark::Passed),
                ("ac2".into(), "second".into(), AcMark::Passed),
            ],
        });
        assert!(r.task_status.is_some());
        assert!(r.status_height > 0);
        r.render_prompt_block();
        assert!(
            r.task_status.is_none(),
            "status must be cleared when all ACs passed"
        );
        assert_eq!(r.status_height, 0);
    }

    #[test]
    fn prompt_block_clears_status_when_phase_is_done() {
        let mut r = renderer();
        r.render_task_status(TaskStatus {
            label: "task".to_string(),
            phase: "done".to_string(),
            phase_step: None,
            phase_total: None,
            acs: vec![
                ("ac1".into(), "first".into(), AcMark::Passed),
                ("ac2".into(), "second".into(), AcMark::Pending),
            ],
        });
        assert!(r.task_status.is_some());
        r.render_prompt_block();
        assert!(
            r.task_status.is_none(),
            "status must be cleared when phase is done"
        );
    }

    #[test]
    fn prompt_block_keeps_status_when_task_in_progress() {
        let mut r = renderer();
        r.render_task_status(TaskStatus {
            label: "task".to_string(),
            phase: "executing".to_string(),
            phase_step: None,
            phase_total: None,
            acs: vec![
                ("ac1".into(), "first".into(), AcMark::Passed),
                ("ac2".into(), "second".into(), AcMark::Pending),
            ],
        });
        assert!(r.task_status.is_some());
        r.render_prompt_block();
        assert!(
            r.task_status.is_some(),
            "status must persist when task still in progress"
        );
    }

    #[test]
    fn prompt_block_no_panic_without_status() {
        let mut r = renderer();
        assert!(r.task_status.is_none());
        r.render_prompt_block();
        assert!(r.task_status.is_none());
    }

    #[test]
    fn step_progress_shown_in_header() {
        let s = TaskStatus {
            label: "task".to_string(),
            phase: "executing".to_string(),
            phase_step: Some(3),
            phase_total: Some(8),
            acs: vec![("AC1".to_string(), "first".to_string(), AcMark::Pending)],
        };
        let r = renderer();
        let lines = r.build_task_status_lines(&s);
        assert!(
            lines[0].contains("executing 3/8"),
            "step in header: {}",
            lines[0]
        );
    }

    #[test]
    fn step_progress_omitted_when_absent() {
        let s = TaskStatus {
            label: "task".to_string(),
            phase: "planning".to_string(),
            phase_step: None,
            phase_total: None,
            acs: vec![],
        };
        let r = renderer();
        let lines = r.build_task_status_lines(&s);
        assert!(lines[0].contains("planning"), "phase shown: {}", lines[0]);
        // No step/total digits after the phase name.
        assert!(
            !lines[0].contains("planning 0/"),
            "no step digits: {}",
            lines[0]
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A6.33 boundary 4: a one-shot teardown drops the renderer while a panic unwinds. If
    /// the spinner thread had panicked and stderr is closed, `stop_spinner` in Drop must not
    /// panic again (a second panic during an unwind aborts the process). A child process
    /// runs with its stderr pipe closed, so the result is deterministic.
    #[test]
    fn spinner_drop_during_unwind_with_closed_stderr_does_not_abort() {
        const CHILD: &str = "CHELA_TEST_SPINNER_DROP_CHILD";
        if std::env::var_os(CHILD).is_some() {
            let mut renderer = TextRenderer::new();
            renderer.spinner_handle = Some(thread::spawn(|| panic!("spinner")));
            let unwound = std::panic::catch_unwind(std::panic::AssertUnwindSafe(move || {
                let _renderer = renderer;
                panic!("teardown");
            }));
            assert!(unwound.is_err());
            return;
        }
        // The read end is closed before the child starts: its first stderr write gets EPIPE.
        let (reader, writer) = std::io::pipe().unwrap();
        drop(reader);
        let name = "text::tests::spinner_drop_during_unwind_with_closed_stderr_does_not_abort";
        let status = std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--exact", name, "--nocapture"])
            .env(CHILD, "1")
            .stdout(std::process::Stdio::null())
            .stderr(writer)
            .status()
            .unwrap();
        assert!(status.success(), "child aborted or failed: {status:?}");
    }

    // ---- chela#517 tests ----

    #[test]
    fn bash_description_preferred_over_command_b1() {
        let r = bash_call_summary(
            r#"{"command":"sleep 75; cat /x","description":"Check reply status"}"#,
        );
        assert_eq!(r, "\"Check reply status\"");
        // No description → falls back to the generic summary.
        let r = bash_call_summary(r#"{"command":"ls -la"}"#);
        assert!(r.contains("command"));
        // Malformed JSON → fallback, no panic.
        let r = bash_call_summary("not json");
        assert!(!r.is_empty());
        // Empty description → fallback (not quoted empty string).
        let r = bash_call_summary(r#"{"command":"ls","description":"  "}"#);
        assert!(r.contains("command"));
    }

    #[test]
    fn error_reason_extracted_first_line_b2() {
        let mut renderer = TextRenderer::with_settings(false, 120);
        renderer.render_turn_start(1);
        // Must not panic on multi-line / empty / long errors; visual check is
        // via no-panic + state (stdout not captured here).
        renderer.call_t("bash", r#"{"command":"x"}"#);
        renderer.result_t(
            "unknown param: ref
second line",
            true,
            Duration::from_secs_f64(0.1),
        );
        renderer.call_t("bash", r#"{"command":"y"}"#);
        renderer.result_t("", true, Duration::from_secs_f64(0.0));
        let long: String = "e".repeat(200);
        renderer.call_t("bash", r#"{"command":"z"}"#);
        renderer.result_t(&long, true, Duration::from_secs_f64(0.0));
    }

    #[test]
    fn consecutive_identical_calls_collapse_b4() {
        // chela#1011 UX2: ported from the B4 fields to the recorded output.
        let mut renderer = TextRenderer::with_settings(false, 120);
        renderer.record_lines();
        renderer.render_turn_start(1);
        let input = r#"{"command":"sleep 75; cat /reply","description":"poll"}"#;
        for _ in 0..15 {
            renderer.call_t("bash", input);
        }
        // A different tool flushes the run: 1 printed line + one marker.
        renderer.call_t("read_file", r#"{"path":"x"}"#);
        renderer.result_t("ok", false, Duration::from_secs_f64(1.0));
        let lines = renderer.recorded_lines().join("\n");
        assert_eq!(lines.matches("├─ bash:").count(), 2, "{lines}");
        assert!(lines.contains("[×15, no change]"), "{lines}");
        // Turn end with an open run flushes too.
        renderer.call_t("bash", input);
        renderer.call_t("bash", input);
        renderer.render_turn_end("done", Some(0.01), None, false, 2);
        assert!(renderer.run.is_none());
        assert!(renderer
            .recorded_lines()
            .join("\n")
            .contains("[×2, no change]"));
    }

    // chela#547: render_info_block — structure, color gating, re-arm.
    #[test]
    fn info_block_structure_color_and_rearm() {
        let mut renderer = TextRenderer::with_settings(false, 120);
        renderer.render_turn_start(1);
        renderer.render_prompt_block();
        renderer.render_info_block("Model", &["Current: glm-5.3", "Chain:   a → b"]);
        // chela#543: output invalidated the prompt — next render runs.
        assert!(!renderer.prompt_rendered);
        renderer.render_prompt_block();
        assert!(renderer.prompt_rendered);
    }

    // chela#538: /model color tokens — #530 status bar style, gated on
    // use_color, byte-identical plain text when off.
    #[test]
    fn model_chain_entry_colors_and_plain_forms() {
        let color = TextRenderer::with_settings(true, 120);
        let active = color.fmt_model_chain_entry("glm-5.3", true);
        assert!(
            active.contains("\x1b[1mglm-5.3"),
            "bold white name: {active:?}"
        );
        assert!(
            active.contains("\x1b[32m [active]"),
            "green marker: {active:?}"
        );
        let idle = color.fmt_model_chain_entry("gpt-5.5", false);
        assert!(!idle.contains("[active]"));

        let plain = TextRenderer::with_settings(false, 120);
        assert_eq!(
            plain.fmt_model_chain_entry("glm-5.3", true),
            "glm-5.3 [active]"
        );
        assert_eq!(plain.fmt_model_chain_entry("gpt-5.5", false), "gpt-5.5");
        assert_eq!(plain.fmt_chain_separator(), " → ");
    }

    #[test]
    fn model_list_entry_auth_tags() {
        let plain = TextRenderer::with_settings(false, 120);
        assert_eq!(plain.fmt_provider_header("zai"), "zai:");
        assert_eq!(
            plain.fmt_model_list_line("glm-5.3", true, Some(true)),
            "  glm-5.3 [active] [ok]"
        );
        assert_eq!(
            plain.fmt_model_list_line("gpt-5.5", false, Some(false)),
            "  gpt-5.5 [expired]"
        );
        assert_eq!(plain.fmt_model_list_line("m", false, None), "  m");

        let color = TextRenderer::with_settings(true, 120);
        let line = color.fmt_model_list_line("glm-5.3", true, Some(true));
        assert!(line.contains("\x1b[1mglm-5.3"));
        assert!(line.contains("\x1b[32m [active]"));
        assert!(line.contains("\x1b[32m [ok]"));
    }

    // chela#538: the assembled compact chain — provider/ prefix stripped
    // (that lives in --list), active marker kept, → separators, <80 cols.
    #[test]
    fn model_chain_compact_format_assembled() {
        let renderer = TextRenderer::with_settings(false, 80);
        let chain = [
            renderer.fmt_model_chain_entry("glm-5.3", true),
            renderer.fmt_model_chain_entry("gpt-5.5", false),
            renderer.fmt_model_chain_entry("claude-sonnet-5", false),
        ]
        .join(&renderer.fmt_chain_separator());
        assert_eq!(chain, "glm-5.3 [active] → gpt-5.5 → claude-sonnet-5");
        assert!(chain.chars().count() < 80, "must not wrap on 80 cols");
    }

    #[test]
    fn model_banner_cyan_when_colored_plain_when_not() {
        let color = TextRenderer::with_settings(true, 120);
        let banner = color.fmt_model_banner("glm-5.3", "gpt-5.5");
        assert!(
            banner.starts_with("\x1b[1;36m═══ MODEL:"),
            "cyan bold banner: {banner:?}"
        );
        assert!(banner.ends_with("\x1b[0m"));

        let plain = TextRenderer::with_settings(false, 120);
        assert_eq!(
            plain.fmt_model_banner("glm-5.3", "gpt-5.5"),
            "═══ MODEL: glm-5.3 → gpt-5.5 ═══"
        );
    }

    /// chela#936 AC2: a blocked `/compact` re-arms the prompt, so the next
    /// `render_prompt_block` draws a fresh one instead of leaving the old
    /// `❯ /compact` line on screen.
    #[test]
    fn compact_notice_re_arms_the_prompt() {
        let mut renderer = TextRenderer::with_settings(false, 120);
        renderer.render_prompt_block();
        assert!(renderer.prompt_rendered);
        renderer.record_lines();
        renderer.render_compact_notice("compact_blocked", Some("state stale"), false);
        assert!(!renderer.prompt_rendered);
        assert_eq!(
            renderer.recorded_lines(),
            ["✗ /compact blocked by PreCompact hook: state stale"]
        );
        renderer.render_prompt_block();
        assert!(renderer.prompt_rendered);
        let lines = renderer.recorded_lines();
        assert!(lines.len() > 1, "a fresh prompt block was drawn: {lines:?}");
        assert!(lines[1].starts_with('─'), "{lines:?}");
    }

    /// chela#986 R1: the spinner comes back only for an auto (mid-turn)
    /// compaction; a manual `/compact` runs between turns.
    #[test]
    fn compact_notice_restarts_the_spinner_only_mid_turn() {
        let mut renderer = TextRenderer::with_settings(false, 120);
        renderer.render_compact_notice("compact_blocked", None, false);
        assert!(renderer.spinner_handle.is_none(), "manual: no spinner");
        renderer.render_compact_notice("compact_veto_overridden", None, true);
        assert!(renderer.spinner_handle.is_some(), "auto: spinner restarted");
        renderer.stop_spinner();
        assert!(renderer.spinner_handle.is_none());
    }

    #[test]
    fn compact_notice_lines_name_each_code() {
        let cases = [
            (
                "compact_blocked",
                Some("stale"),
                "31",
                "✗ /compact blocked by PreCompact hook: stale",
            ),
            (
                "compact_veto_overridden",
                Some("stale"),
                "33",
                "⚠ /compact: PreCompact hook said no — proceeded (fail-open): stale",
            ),
            (
                "compact_hook_failed",
                Some("timed out"),
                "33",
                "⚠ /compact: PreCompact hook failed — proceeded: timed out",
            ),
            (
                "post_compact_context_added",
                Some("5 bytes"),
                "2;33",
                "/compact: PostCompact resume context added: 5 bytes",
            ),
            (
                "post_compact_hook_failed",
                Some("timed out"),
                "33",
                "⚠ /compact: PostCompact hook failed: timed out",
            ),
            (
                "compact_transcript_unavailable",
                Some("disk full"),
                "33",
                "⚠ /compact: no transcript for the hooks (transcript_path empty): disk full",
            ),
            (
                "compact_noop",
                None,
                "2",
                "/compact: nothing to compact yet",
            ),
            (
                "compact_interrupted",
                None,
                "33",
                "⚠ /compact: interrupted — history untouched",
            ),
            (
                "compact_blocked",
                None,
                "31",
                "✗ /compact blocked by PreCompact hook",
            ),
            (
                "compact_blocked",
                Some("  "),
                "31",
                "✗ /compact blocked by PreCompact hook",
            ),
            (
                "ledger_digest_shadow",
                Some("queues=1"),
                "2",
                "/compact: ledger digest (shadow): queues=1",
            ),
            (
                "ledger_digest_shadow_failed",
                Some("no"),
                "33",
                "⚠ /compact: ledger digest (shadow) failed: no",
            ),
            ("brand_new", Some("x"), "33", "⚠ /compact: brand_new: x"),
        ];
        for (code, reason, color, want) in cases {
            assert_eq!(
                compact_notice_line(code, reason),
                (color, want.to_string()),
                "{code}"
            );
        }
    }

    #[test]
    fn compact_notice_reason_cannot_drive_the_terminal() {
        let (_, line) = compact_notice_line("compact_blocked", Some("a\x1b]52;c;evil\x07b\nc"));
        assert!(!line.chars().any(char::is_control), "{line:?}");
        assert!(line.ends_with("a]52;c;evilb c"), "{line:?}");
    }

    // chela#877: a hostile provider error body (OSC 52, BEL, CR, LF) is inert
    // and stays on the one error line.
    #[test]
    fn render_error_cannot_drive_the_terminal() {
        let mut renderer = TextRenderer::with_settings(false, 120);
        renderer.record_lines();
        renderer.render_error(
            "api\x1b[2J",
            "a\x1b]52;c;ZXZpbA==\x07b\rc\nd\u{202E}e",
            true,
        );
        assert_eq!(
            renderer.recorded_lines(),
            ["✗ [api[2J] a]52;c;ZXZpbA==b c de"]
        );
        // chela#1014 addendum D: a provider error body's credential is scrubbed.
        let tok = format!("ghp_{}", "R".repeat(36));
        renderer.render_error("e", &format!("x {tok}"), true);
        assert_eq!(
            renderer.recorded_lines().last().unwrap(),
            "✗ [e] x [REDACTED:github-token]"
        );
    }

    /// chela#1378: an error line passes through the installed display redactor, so a
    /// registered secret value echoed by a provider body never reaches the terminal.
    #[test]
    fn render_error_applies_the_display_redactor() {
        let mut renderer = TextRenderer::with_settings(false, 120);
        renderer.record_lines();
        renderer.set_display_redactor(Arc::new(|text: &str| {
            text.replace("QaSyntheticBlueCedar7174", "[REDACTED:MY_KEY]")
        }));
        renderer.render_error(
            "provider",
            "HTTP 400: invalid key QaSyntheticBlueCedar7174",
            true,
        );
        assert_eq!(
            renderer.recorded_lines(),
            ["✗ [provider] HTTP 400: invalid key [REDACTED:MY_KEY]"]
        );
    }

    /// chela#541 item 6: the non-JSON error line shows no ZWNJ/ZWJ, dropped after the
    /// redaction; a key and a known value they split stay masked.
    #[test]
    fn render_error_non_json_line_drops_joiners_after_redaction() {
        for z in ['\u{200C}', '\u{200D}'] {
            let mut renderer = TextRenderer::with_settings(false, 200);
            renderer.record_lines();
            renderer.set_display_redactor(Arc::new(|text: &str| {
                text.replace("QaSyntheticBlueCedar7174", "[REDACTED:MY_KEY]")
            }));
            let tok = format!("ghp_{}{z}{}", "R".repeat(18), "R".repeat(18));
            renderer.render_error(
                "provider",
                &format!("HTTP 400: bad a{z}b {tok} QaSynthetic{z}BlueCedar7174 end"),
                true,
            );
            let line = renderer.recorded_lines().last().unwrap().clone();
            assert!(!line.contains(['\u{200C}', '\u{200D}']), "{line:?}");
            assert!(line.contains("bad ab "), "{line:?}");
            assert!(!line.contains("RRRR"), "{line:?}");
            assert!(!line.contains("BlueCedar"), "{line:?}");
            assert!(line.ends_with(" end"), "{line:?}");
        }
    }

    #[test]
    fn sanitize_one_line_keeps_non_ascii_and_drops_c1() {
        assert_eq!(sanitize_one_line("โควต้าหมด ✓"), "โควต้าหมด ✓");
        assert_eq!(sanitize_one_line("a\u{9b}31mb\u{7f}"), "a31mb");
        assert_eq!(sanitize_one_line("x\r\ny\tz"), "x  y z");
        assert_eq!(sanitize_one_line(""), "");
    }

    #[test]
    fn sanitize_one_line_drops_bidi_and_invisible_format_chars() {
        // T15 (chela#1014): no bidi control or invisible char survives; ZWJ and
        // Thai/emoji text are kept.
        let hostile = "a\u{202E}txt.exe\u{202C}b\u{2066}c\u{2069}\u{200B}d\u{200E}\u{200F}\u{061C}\u{2060}\u{FEFF}e";
        assert_eq!(sanitize_one_line(hostile), "atxt.exebcde");
        assert_eq!(sanitize_one_line("ไทย 👨\u{200D}💻"), "ไทย 👨\u{200D}💻");
        let out = sanitize_one_line(&format!(
            "x{}y",
            ('\u{202A}'..='\u{202E}').collect::<String>()
        ));
        assert_eq!(out, "xy");
        // Addendum D: U+2028/9 fold to a space; the rest of Cf goes, ZWNJ/ZWJ stay.
        let cf = "a\u{2028}b\u{2029}c\u{00AD}\u{034F}\u{180E}\u{2065}\u{E0041}\u{0600}d\u{200C}e";
        assert_eq!(sanitize_one_line(cf), "a b c\u{0600}d\u{200C}e");
    }

    /// chela#1075 (N8): Arabic number signs survive; a well-formed emoji tag sequence is kept
    /// PR #1353 r11 S2: a black flag followed by a non-tag char and then a cancel tag does
    /// not underflow (it panicked in debug builds); the non-tag char stays, the tag goes.
    #[test]
    fn emoji_tag_len_ignores_non_tag_lookahead() {
        assert_eq!(emoji_tag_len(&['a', '\u{E007F}']), None);
        assert_eq!(sanitize_one_line("\u{1F3F4}a\u{E007F}"), "\u{1F3F4}a");
        assert_eq!(
            visible_one_line("x \u{1F3F4}\0\u{E007F} y"),
            "x \u{1F3F4} y"
        );
        let compat = crate::main_compat::sanitize_one_line("\u{1F3F4}a\u{E007F}");
        assert_eq!(compat, "\u{1F3F4}a");
    }

    /// but a stray or hidden-ASCII tag run is still dropped.
    #[test]
    fn sanitize_one_line_n8_arabic_signs_and_emoji_tag_sequences() {
        let ar = "\u{0600}123 \u{06DD}\u{0661}";
        assert_eq!(sanitize_one_line(ar), ar);
        let england = "\u{1F3F4}\u{E0067}\u{E0062}\u{E0065}\u{E006E}\u{E0067}\u{E007F}";
        assert_eq!(
            sanitize_one_line(&format!("a{england}b")),
            format!("a{england}b")
        );
        // Tags with no black-flag base, a run that never ends, or a non-subdivision payload
        // (an upper-case tag, a space tag) are dropped; the flag itself stays.
        assert_eq!(sanitize_one_line("a\u{E0067}\u{E0062}\u{E007F}b"), "ab");
        assert_eq!(
            sanitize_one_line("\u{1F3F4}\u{E0067}\u{E0062}"),
            "\u{1F3F4}"
        );
        assert_eq!(
            sanitize_one_line("\u{1F3F4}\u{E0041}\u{E0042}\u{E007F}"),
            "\u{1F3F4}"
        );
        let long = format!("\u{1F3F4}{}\u{E007F}", "\u{E0061}".repeat(8));
        assert_eq!(sanitize_one_line(&long), "\u{1F3F4}");
        // I1: only the three RGI payloads are kept; another well-formed run is dropped.
        let tags = |s: &str| {
            s.chars()
                .map(|c| char::from_u32(c as u32 + 0xE0000).unwrap())
                .collect::<String>()
        };
        for ok in ["gbeng", "gbsct", "gbwls"] {
            let flag = format!("\u{1F3F4}{}\u{E007F}", tags(ok));
            assert_eq!(sanitize_one_line(&flag), flag, "{ok}");
        }
        for bad in ["usca", "hi", "gbxyz", "gbeng1"] {
            let flag = format!("\u{1F3F4}{}\u{E007F}", tags(bad));
            assert_eq!(sanitize_one_line(&flag), "\u{1F3F4}", "{bad}");
        }
        // A long run of black flags with no cancel tag is linear and keeps each flag.
        let many = "\u{1F3F4}".repeat(50_000);
        assert_eq!(sanitize_one_line(&many), many);
    }

    #[test]
    fn not_recording_keeps_nothing() {
        let mut renderer = TextRenderer::with_settings(false, 120);
        renderer.write_line("x");
        assert!(renderer.recorded_lines().is_empty());
    }

    // chela#543: write_line auto re-arms the prompt flag.
    #[test]
    fn write_line_re_arms_prompt_for_next_render() {
        let mut renderer = TextRenderer::with_settings(false, 120);
        renderer.render_turn_start(1);
        renderer.render_prompt_block();
        assert!(renderer.prompt_rendered);
        // A non-task command's output scrolled the prompt away — the flag
        // must drop so the next render_prompt_block actually renders.
        renderer.write_line("Current: glm-5.3");
        assert!(!renderer.prompt_rendered);
        renderer.render_prompt_block();
        assert!(renderer.prompt_rendered);
    }

    #[test]
    fn double_prompt_guard_b7() {
        let mut renderer = TextRenderer::with_settings(false, 120);
        renderer.render_turn_start(1);
        renderer.render_prompt_block();
        assert!(renderer.prompt_rendered);
        // Second render is skipped (no panic, flag still set).
        renderer.render_prompt_block();
        assert!(renderer.prompt_rendered);
        // New turn re-arms.
        renderer.render_turn_start(2);
        assert!(!renderer.prompt_rendered);
        renderer.render_prompt_block();
        assert!(renderer.prompt_rendered);
    }

    #[test]
    fn status_header_has_elapsed_model_cost_segments_b8_b9_b10() {
        let mut renderer = TextRenderer::with_settings(false, 120);
        renderer.set_model_name("glm-5.3");
        renderer.render_turn_start(1);
        renderer.render_context_usage(12);
        renderer.render_turn_end("done", Some(1.42), None, false, 1);
        let status = TaskStatus {
            label: "goal".to_string(),
            phase: "executing".to_string(),
            phase_step: None,
            phase_total: None,
            acs: vec![("ac1".into(), "one".into(), AcMark::Passed)],
        };
        let lines = renderer.build_task_status_lines(&status);
        let header = lines.iter().find(|l| l.contains("goal")).expect("header");
        assert!(header.contains("glm-5.3"), "model in header: {header}");
        assert!(header.contains("$1.42"), "cost in header: {header}");
        assert!(header.contains("1/1"), "ac count: {header}");
        // Elapsed segment present (Ns form — session just started).
        assert!(header.contains("s"), "elapsed in header: {header}");
    }

    #[test]
    fn status_header_omits_unknown_segments_b9_b10() {
        let renderer = TextRenderer::with_settings(false, 120);
        let status = TaskStatus {
            label: "goal".to_string(),
            phase: "planning".to_string(),
            phase_step: None,
            phase_total: None,
            acs: vec![("ac1".into(), "one".into(), AcMark::Pending)],
        };
        let lines = renderer.build_task_status_lines(&status);
        let header = lines.iter().find(|l| l.contains("goal")).expect("header");
        assert!(!header.contains("$"), "no cost placeholder: {header}");
        // model_name empty — no dangling separator; only one `·`-joined pair set.
        assert!(!header.ends_with("·"), "no trailing separator: {header}");
    }

    // chela#554: the B11 compact branch is gone — every AC count renders
    // multi-line with descriptions. This replaces the B11 compact test.
    #[test]
    fn five_acs_show_descriptions_554() {
        let renderer = TextRenderer::with_settings(false, 120);
        let status = TaskStatus {
            label: "goal".to_string(),
            phase: "executing".to_string(),
            phase_step: None,
            phase_total: None,
            acs: vec![
                ("ac1".into(), "first".into(), AcMark::Passed),
                ("ac2".into(), "second".into(), AcMark::Passed),
                ("ac3".into(), "third".into(), AcMark::Pending),
                ("ac4".into(), "fourth".into(), AcMark::Pending),
                ("ac5".into(), "fifth".into(), AcMark::Pending),
            ],
        };
        let lines = renderer.build_task_status_lines(&status);
        // header + 5 AC rows, no compact line.
        assert_eq!(lines.len(), 1 + 5, "multi-line for 5 ACs: {lines:?}");
        for (expected, line) in ["ac1", "ac2", "ac3", "ac4", "ac5"]
            .iter()
            .zip(lines.iter().skip(1))
        {
            assert!(line.contains(expected), "id {expected}: {line}");
        }
        // Descriptions visible — the whole point of #554.
        assert!(lines[1].contains("first"), "desc: {}", lines[1]);
        assert!(lines[3].contains("third"), "desc: {}", lines[3]);

        // ≤3 unchanged multi-line format.
        let small = TaskStatus {
            label: "goal".to_string(),
            phase: "executing".to_string(),
            phase_step: None,
            phase_total: None,
            acs: vec![
                ("ac1".into(), "first".into(), AcMark::Passed),
                ("ac2".into(), "second".into(), AcMark::Pending),
            ],
        };
        let lines = renderer.build_task_status_lines(&small);
        assert_eq!(lines.len(), 1 + 2, "multi-line stays: {lines:?}");
    }

    // ---- chela#554 Item 4 / AC7: visual-row status height ----

    #[test]
    fn strip_ansi_width_counts_display_columns_only() {
        assert_eq!(strip_ansi_display_width("plain"), 5);
        // Color wraps add zero columns.
        assert_eq!(strip_ansi_display_width("\u{1b}[32mok\u{1b}[0m"), 2);
        // Mixed content and multi-digit codes.
        assert_eq!(strip_ansi_display_width("\u{1b}[1;36m❯\u{1b}[0m rest"), 6); // ❯ + space + rest
                                                                                // Bare ESC without CSI is skipped as one char (defensive).
        assert_eq!(strip_ansi_display_width("a\u{1b}b"), 2);
    }

    #[test]
    fn visual_rows_fits_or_wraps() {
        assert_eq!(visual_rows(10, 80), 1);
        assert_eq!(visual_rows(80, 80), 1);
        assert_eq!(visual_rows(81, 80), 2);
        assert_eq!(visual_rows(93, 86), 2); // the exact #554 header shape
        assert_eq!(visual_rows(160, 80), 2);
        assert_eq!(visual_rows(161, 80), 3);
        assert_eq!(visual_rows(0, 80), 1); // empty line still occupies a row
    }

    #[test]
    fn status_height_counts_wrapped_header_rows_554() {
        // The exact #554 field evidence: 86-col pane, header assembled from
        // goal(50) + phase + elapsed + model + cost + AC count ≈ 93 cols.
        // The height must count the wrapped row or the clear leaves the
        // first row pinned (the repeated-status-bar bug).
        let mut r = TextRenderer::with_settings(false, 86);
        r.set_model_name("glm-5.3");
        r.cost.usd = 11.83;
        let status = TaskStatus {
            label: "Implement chela#554 status bar AC counter fix now".to_string(),
            phase: "executing".to_string(),
            phase_step: None,
            phase_total: None,
            acs: vec![("ac1".into(), "one".into(), AcMark::Pending)],
        };
        r.render_task_status(status);
        // Header wraps to 2 rows on 86 cols + 1 AC row = 3 visual rows.
        assert_eq!(r.status_height, 3, "wrapped header counted");
        // Same block on a wide terminal: header fits, 2 logical = 2 visual.
        let mut wide = TextRenderer::with_settings(false, 200);
        wide.set_model_name("glm-5.3");
        wide.cost.usd = 11.83;
        wide.render_task_status(TaskStatus {
            label: "Implement chela#554 status bar AC counter fix now".to_string(),
            phase: "executing".to_string(),
            phase_step: None,
            phase_total: None,
            acs: vec![("ac1".into(), "one".into(), AcMark::Pending)],
        });
        assert_eq!(wide.status_height, 2, "unwrapped stays logical count");
    }

    #[test]
    fn max_ac_rows_cap_still_applies_554() {
        let renderer = TextRenderer::with_settings(false, 120);
        let acs: Vec<(String, String, AcMark)> = (1..=20)
            .map(|n| (format!("ac{n}"), format!("desc {n}"), AcMark::Pending))
            .collect();
        let status = TaskStatus {
            label: "goal".to_string(),
            phase: "executing".to_string(),
            phase_step: None,
            phase_total: None,
            acs,
        };
        let lines = renderer.build_task_status_lines(&status);
        // header + 15 rows + 1 "… +5 more" = 17
        assert_eq!(lines.len(), 1 + 15 + 1, "cap: {lines:?}");
        assert!(lines.last().unwrap().contains("+5 more"), "{lines:?}");
        assert!(!lines.iter().any(|l| l.contains("ac16")), "16th hidden");
    }

    #[test]
    fn spinner_context_snapshot_and_notification_b3() {
        let mut renderer = TextRenderer::with_settings(false, 120);
        renderer.render_turn_start(1);
        renderer.render_context_usage(12);
        // B3: render_notification mirrors policy block — must not panic and
        // leaves the spinner running again.
        renderer.render_notification("delegation", "Ping from chela-dev");
        renderer.render_notification("phase", "executing");
        renderer.render_notification("unknown-kind", "still renders");
        // B6: snapshot fields exist and render via turn flow without panic.
        renderer.render_turn_end("done", Some(16.4), None, false, 3);
    }

    #[test]
    fn format_status_elapsed_units() {
        assert_eq!(format_status_elapsed(45), "45s");
        assert_eq!(format_status_elapsed(59), "59s");
        assert_eq!(format_status_elapsed(60), "1m");
        assert_eq!(format_status_elapsed(195), "3m");
        assert_eq!(format_status_elapsed(3600), "1h 00m");
        assert_eq!(format_status_elapsed(7500), "2h 05m");
    }

    #[test]
    fn render_tool_call_formats_correctly() {
        // Verify tool call renders with the expected prefix
        let mut renderer = TextRenderer::with_settings(false, 120);
        // We can't easily capture stdout in a unit test, but we can verify
        // the renderer doesn't panic and the state updates correctly
        renderer.render_turn_start(1);
        renderer.call_t("Bash", r#"{"command":"ls -la"}"#);
        assert_eq!(renderer.tool_count, 1);
    }

    #[test]
    fn render_tool_result_ok() {
        let mut renderer = TextRenderer::with_settings(false, 120);
        renderer.render_turn_start(1);
        renderer.call_t("Bash", r#"{"command":"ls"}"#);
        renderer.result_t("output text here", false, Duration::from_secs_f64(2.3));
        assert_eq!(renderer.tool_count, 1);
    }

    #[test]
    fn render_tool_result_error() {
        let mut renderer = TextRenderer::with_settings(false, 120);
        renderer.render_turn_start(1);
        renderer.call_t("Bash", r#"{"command":"false"}"#);
        renderer.result_t("command failed", true, Duration::from_secs_f64(0.1));
        assert_eq!(renderer.tool_count, 1);
    }

    #[test]
    fn render_turn_end_with_cost() {
        let mut renderer = TextRenderer::with_settings(false, 120);
        renderer.render_turn_start(1);
        renderer.last_context_pct = Some(34);
        renderer.tool_count = 4;
        renderer.render_turn_end("done", Some(1.67), None, false, 3);
        // Verify state — no panic, turn tracked
        assert_eq!(renderer.turn, 1);
    }

    #[test]
    fn render_turn_end_zero_cost() {
        let mut renderer = TextRenderer::with_settings(false, 120);
        renderer.render_turn_start(1);
        renderer.render_turn_end("done", None, None, false, 1);
        assert_eq!(renderer.turn, 1);
    }

    #[test]
    fn no_color_strips_ansi() {
        let renderer = TextRenderer::with_settings(false, 120);
        let result = renderer.fmt_color("31", "hello");
        assert!(
            !result.contains('\x1b'),
            "no ANSI when use_color=false: {result}"
        );
        assert_eq!(result, "hello");
    }

    #[test]
    fn color_adds_ansi() {
        let renderer = TextRenderer::with_settings(true, 120);
        let result = renderer.fmt_color("31", "hello");
        assert!(
            result.contains('\x1b'),
            "ANSI expected when use_color=true: {result}"
        );
        assert!(result.starts_with("\x1b[31m"));
        assert!(result.ends_with("\x1b[0m"));
    }

    #[test]
    fn truncation_utf8_safe() {
        let renderer = TextRenderer::with_settings(false, 30);
        let thai = "สวัสดีครับนี่คือข้อความภาษาไทยที่ยาวมาก";
        let result = renderer.truncate(thai, 8);
        // Should truncate safely without panicking on char boundaries
        assert!(
            result.chars().count() <= 22,
            "should respect budget: {result}"
        );
        if result.len() < thai.len() {
            assert!(
                result.ends_with("..."),
                "should end with ellipsis: {result}"
            );
        }
    }

    #[test]
    fn truncation_short_string_not_truncated() {
        let renderer = TextRenderer::with_settings(false, 120);
        let short = "hello world";
        let result = renderer.truncate(short, 0);
        assert_eq!(result, "hello world");
    }

    #[test]
    fn truncation_multiline_takes_first_line() {
        let renderer = TextRenderer::with_settings(false, 120);
        let multi = "first line\nsecond line\nthird line";
        let result = renderer.truncate(multi, 0);
        assert_eq!(result, "first line");
    }

    #[test]
    fn summarize_tool_input_formats_json() {
        let input = r#"{"command":"ls -la","file_path":"/src/main.rs"}"#;
        let result = summarize_tool_input(input);
        assert!(result.contains("command="), "{result}");
        assert!(result.contains("file_path="), "{result}");
    }

    #[test]
    fn summarize_tool_input_passes_non_json() {
        let input = "not json";
        assert_eq!(summarize_tool_input(input), input);
    }

    // --- chela#533 B12: strip_cd_prefix -------------------------------

    #[test]
    fn strip_cd_prefix_strips_and_ampersand() {
        assert_eq!(
            strip_cd_prefix("cd /home/goko/repos/chela-wt-517 && rtk read src/main.rs"),
            "rtk read src/main.rs"
        );
    }

    #[test]
    fn strip_cd_prefix_strips_semicolon() {
        assert_eq!(strip_cd_prefix("cd /tmp/foo; ls -la"), "ls -la");
    }

    #[test]
    fn strip_cd_prefix_leaves_non_cd_commands_untouched() {
        assert_eq!(
            strip_cd_prefix("cargo test --workspace"),
            "cargo test --workspace"
        );
    }

    #[test]
    fn strip_cd_prefix_leaves_non_leading_cd_untouched() {
        let cmd = "mkdir x && cd x && ls";
        assert_eq!(strip_cd_prefix(cmd), cmd);
    }

    #[test]
    fn summarize_tool_input_strips_cd_prefix_from_command_key() {
        let input = r#"{"command":"cd /tmp/wt && cargo build"}"#;
        let result = summarize_tool_input(input);
        assert!(result.contains("cargo build"), "{result}");
        assert!(!result.contains("cd /tmp/wt"), "{result}");
    }

    // --- chela#533 B13: extract_cat_grep_filename ---------------------

    #[test]
    fn extract_cat_grep_filename_from_cat() {
        assert_eq!(
            extract_cat_grep_filename("cat crates/chela-kernel/src/conversation.rs"),
            Some("conversation.rs".to_string())
        );
    }

    #[test]
    fn extract_cat_grep_filename_from_grep() {
        assert_eq!(
            extract_cat_grep_filename(r#"grep -n "fn foo" src/lib.rs"#),
            Some("lib.rs".to_string())
        );
    }

    #[test]
    fn extract_cat_grep_filename_strips_cd_prefix_first() {
        assert_eq!(
            extract_cat_grep_filename("cd /tmp/wt && cat text.rs"),
            Some("text.rs".to_string())
        );
    }

    #[test]
    fn extract_cat_grep_filename_none_for_other_commands() {
        assert_eq!(extract_cat_grep_filename("cargo test --workspace"), None);
    }

    #[test]
    fn extract_cat_grep_filename_none_for_bare_cat() {
        assert_eq!(extract_cat_grep_filename("cat"), None);
    }

    #[test]
    fn render_tool_result_shows_bash_cat_filename() {
        let mut renderer = TextRenderer::with_settings(false, 120);
        renderer.render_turn_start(1);
        renderer.call_t("bash", r#"{"command":"cat crates/x/src/text.rs"}"#);
        assert_eq!(
            renderer.last_bash_filename,
            Some("text.rs".to_string()),
            "filename tracked after a cat call"
        );
        renderer.result_t("contents", false, Duration::from_secs_f64(0.1));
        assert!(
            renderer.last_bash_filename.is_none(),
            "filename consumed by render_tool_result"
        );
    }

    /// chela#1114 item 2: the cat/grep filename is scrubbed before it is stored, so the
    /// result line carries neither an escape, a bidi override nor a key-shaped name.
    #[test]
    fn cat_filename_is_scrubbed_before_display() {
        let mut renderer = TextRenderer::with_settings(false, 120);
        renderer.record_lines();
        renderer.render_turn_start(1);
        renderer.call_t(
            "bash",
            r#"{"command":"cat /tmp/\u001b[2Jsk-ant-abcdefghijklmnopqrstuvwx\u202e.txt"}"#,
        );
        assert_eq!(
            renderer.last_bash_filename.as_deref(),
            Some("[2J[REDACTED:api-key].txt")
        );
        renderer.result_t("contents", false, Duration::from_secs_f64(0.1));
        assert_eq!(
            renderer.recorded_lines().last().map(String::as_str),
            Some("│  └─ ✓ [2J[REDACTED:api-key].txt (8 chars) 0.1s")
        );
    }

    /// chela#1114 item 2: a name made only of invisible characters is dropped, so the
    /// result line falls back to its `(N chars)` form.
    #[test]
    fn invisible_only_filename_falls_back() {
        let mut renderer = TextRenderer::with_settings(false, 120);
        renderer.render_turn_start(1);
        renderer.record_lines();
        renderer.call_t("bash", r#"{"command":"cat \"\u200b\u202e\""}"#);
        assert_eq!(renderer.last_bash_filename, None);
        renderer.result_t("contents", false, Duration::from_secs_f64(0.1));
        assert_eq!(
            renderer.recorded_lines().last().map(String::as_str),
            Some("│  └─ ✓ (8 chars) 0.1s")
        );
    }

    /// chela#1114 item 2 (tester): a cat/grep name made only of ZWJ or ZWNJ, which the
    /// one-line scrub keeps for scripts and emoji, shows nothing, so it falls back too.
    #[test]
    fn joiner_only_filename_falls_back() {
        let commands = [
            r#"{"command":"cat \"\u200d\""}"#,
            r#"{"command":"cat \"\u200c\""}"#,
            r#"{"command":"grep foo \"\u200d\""}"#,
            r#"{"command":"grep foo \"\u200c\""}"#,
            r#"{"command":"cat \"\u2800\""}"#,
            r#"{"command":"cat \"\ufff0\""}"#,
            r#"{"command":"cat \"\udb40\udc00\""}"#,
        ];
        for command in commands {
            let mut renderer = TextRenderer::with_settings(false, 120);
            renderer.render_turn_start(1);
            renderer.record_lines();
            renderer.call_t("bash", command);
            assert_eq!(renderer.last_bash_filename, None, "{command}");
            renderer.result_t("contents", false, Duration::from_secs_f64(0.1));
            assert_eq!(
                renderer.recorded_lines().last().map(String::as_str),
                Some("│  └─ ✓ (8 chars) 0.1s"),
                "{command}"
            );
        }
    }

    /// chela#1140 (A1): the `├─ bash:` line drops ESC, BEL and bidi from a description
    /// and from a command summary. The CSI payload `[2J` stays, so `abcd` reads `a[2Jbcd`.
    #[test]
    fn a1_tool_call_summary_strips_controls_and_bidi() {
        let mut renderer = TextRenderer::with_settings(false, 120);
        renderer.record_lines();
        renderer.call_t(
            "bash",
            r#"{"command":"ls","description":"a\u001b[2Jb\u202Ec\u0007d"}"#,
        );
        renderer.call_t("bash", r#"{"command":"echo \u001b]0;x\u0007 hi"}"#);
        let lines = renderer.recorded_lines();
        assert!(!lines.is_empty(), "both calls render");
        for line in lines {
            assert!(
                !line.contains('\u{1b}') && !line.contains('\u{202E}') && !line.contains('\u{7}'),
                "{line:?}"
            );
        }
        let joined = lines.join("\n");
        assert!(joined.contains("a[2Jbcd"), "{joined:?}");
        assert!(joined.contains("echo ]0;x hi"), "{joined:?}");
    }

    // --- chela#533 B14, now chela#1011 UX2 `ToolRun`: same-tool runs collapse ---

    fn recorded_text(r: &TextRenderer) -> String {
        r.recorded_lines().join("\n")
    }

    #[test]
    fn batch_mode_engages_after_threshold_same_name_calls() {
        let mut renderer = TextRenderer::with_settings(false, 120);
        renderer.record_lines();
        renderer.render_turn_start(1);
        for i in 0..5 {
            renderer.call_t("bash", &format!(r#"{{"command":"cat file{i}.rs"}}"#));
            renderer.result_t("data", false, Duration::from_millis(100));
        }
        assert_eq!(renderer.tool_count, 5, "every call still counted");
        // First 2 calls render individually; calls 3-5 are hidden in the run.
        let text = recorded_text(&renderer);
        assert!(
            text.contains("file1.rs") && !text.contains("file2.rs"),
            "{text}"
        );
        assert_eq!(renderer.run.as_ref().map(|r| r.hidden), Some(3));
    }

    #[test]
    fn batch_flushes_on_different_tool_call() {
        let mut renderer = TextRenderer::with_settings(false, 120);
        renderer.record_lines();
        renderer.render_turn_start(1);
        for i in 0..4 {
            renderer.call_t("bash", &format!(r#"{{"command":"cat f{i}.rs"}}"#));
            renderer.result_t("data", false, Duration::from_millis(50));
        }
        renderer.call_t("read_file", r#"{"path":"x"}"#);
        let text = recorded_text(&renderer);
        assert!(text.contains("├─ bash: +2 more calls ("), "{text}");
        assert_eq!(
            renderer.run.as_ref().map(|r| r.name.as_str()),
            Some("read_file")
        );
    }

    #[test]
    fn batch_flushes_on_turn_end() {
        let mut renderer = TextRenderer::with_settings(false, 120);
        renderer.record_lines();
        renderer.render_turn_start(1);
        for i in 0..4 {
            renderer.call_t("bash", &format!(r#"{{"command":"cat f{i}.rs"}}"#));
            renderer.result_t("data", false, Duration::from_millis(50));
        }
        renderer.render_turn_end("done", None, None, false, 4);
        assert!(renderer.run.is_none(), "turn end flushes the run");
        assert!(recorded_text(&renderer).contains("+2 more calls"));
    }

    #[test]
    fn identical_repeat_run_does_not_enter_batch_mode() {
        // An identical run keeps the `[×N, no change]` marker, never `+N more`.
        let mut renderer = TextRenderer::with_settings(false, 120);
        renderer.record_lines();
        renderer.render_turn_start(1);
        for _ in 0..5 {
            renderer.call_t("bash", r#"{"command":"poll reply"}"#);
        }
        renderer.render_turn_end("done", None, None, false, 5);
        let text = recorded_text(&renderer);
        assert!(text.contains("[×5, no change]"), "{text}");
        assert!(!text.contains("more call"), "{text}");
    }

    /// chela#1355: identity is the FULL redacted input, never the width-truncated body.
    /// Four calls whose inputs differ only at the end must never print the identical-run
    /// marker at any width, and must show the distinct form where the line fits.
    #[test]
    fn distinct_tail_calls_never_collapse_as_identical() {
        let name = "mcp__github_enterprise_server__create_pull_request_review_comment";
        let call =
            |tail: char| format!(r#"{{"body":"012345678901234567890123456789012345{tail}"}}"#);
        for cols in 20..=200 {
            let mut renderer = TextRenderer::with_settings(false, cols);
            renderer.record_lines();
            renderer.render_turn_start(1);
            for tail in ['a', 'b', 'c', 'd'] {
                renderer.call_t(name, &call(tail));
            }
            renderer.render_turn_end("done", None, None, false, 4);
            let text = recorded_text(&renderer);
            assert!(!text.contains("[×"), "width {cols} collapsed: {text:?}");
            if cols >= 120 {
                assert!(text.contains("+2 more calls"), "width {cols}: {text:?}");
            }
        }
    }

    /// chela#1355 guard: four calls with the SAME full input still collapse as one run.
    #[test]
    fn identical_full_inputs_still_collapse() {
        let name = "mcp__github_enterprise_server__create_pull_request_review_comment";
        let input = r#"{"body":"012345678901234567890123456789012345a"}"#;
        let mut renderer = TextRenderer::with_settings(false, 120);
        renderer.record_lines();
        renderer.render_turn_start(1);
        for _ in 0..4 {
            renderer.call_t(name, input);
        }
        renderer.render_turn_end("done", None, None, false, 4);
        let text = recorded_text(&renderer);
        assert!(text.contains("[×4, no change]"), "{text:?}");
        assert!(!text.contains("more call"), "{text:?}");
    }

    #[test]
    fn task_state_tools_exempt_from_batching() {
        let mut renderer = TextRenderer::with_settings(false, 120);
        renderer.record_lines();
        renderer.render_turn_start(1);
        for i in 0..8 {
            renderer.call_t(
                "update_task_ac",
                &format!(r#"{{"id":"ac{i}","status":"passed"}}"#),
            );
            renderer.result_t("ok", false, Duration::from_millis(10));
        }
        assert_eq!(renderer.tool_count, 8, "every call counted");
        let text = recorded_text(&renderer);
        assert_eq!(text.matches("├─ update_task_ac:").count(), 8, "{text}");
        assert!(renderer.run.is_none(), "task-state tools never open a run");
    }

    /// chela#1095 (AC-1095-7): each `goal_status` answer is a state transition too.
    #[test]
    fn goal_status_exempt_from_batching() {
        let mut renderer = TextRenderer::with_settings(false, 120);
        renderer.record_lines();
        renderer.render_turn_start(1);
        for _ in 0..8 {
            renderer.call_t("goal_status", r#"{"status":"continue"}"#);
            renderer.result_t("ok", false, Duration::from_millis(10));
        }
        assert_eq!(renderer.tool_count, 8, "every call counted");
        let text = recorded_text(&renderer);
        assert_eq!(text.matches("├─ goal_status:").count(), 8, "{text}");
        assert!(!text.contains("[×"), "goal_status never collapses: {text}");
        assert!(
            !text.contains("more call"),
            "goal_status never collapses: {text}"
        );
        assert!(renderer.run.is_none(), "goal tools never open a run");
    }

    #[test]
    fn context_usage_updates_state() {
        let mut renderer = TextRenderer::with_settings(false, 120);
        assert_eq!(renderer.last_context_pct, None);
        renderer.render_context_usage(42);
        assert_eq!(renderer.last_context_pct, Some(42));
    }

    #[test]
    fn delivery_failed_starts_false() {
        let renderer = TextRenderer::with_settings(false, 120);
        assert!(!renderer.delivery_failed());
    }

    /// chela#869: an unpriced turn makes `/status`, the session-end line and the status
    /// header read `n/a` / `$X + n/a` — never the priced turns' sum as if it were exact.
    #[test]
    fn unpriced_turn_makes_session_cost_partial_on_every_surface() {
        let unpriced = UsageTotals {
            calls: 1,
            unpriced_calls: 1,
            ..Default::default()
        };
        let priced = UsageTotals {
            calls: 1,
            ..Default::default()
        };
        let cost_line = |r: &TextRenderer| {
            r.status_lines()
                .into_iter()
                .find(|l| l.contains("Cost"))
                .unwrap()
        };
        let mut r = TextRenderer::with_settings(false, 200);
        r.render_turn_start(1);
        r.render_turn_end("done", None, Some(&unpriced), false, 1);
        assert!(cost_line(&r).ends_with("n/a"), "{}", cost_line(&r));
        assert!(!cost_line(&r).contains('$'), "{}", cost_line(&r));
        r.render_turn_start(2);
        r.render_turn_end("done", Some(3.4), Some(&priced), false, 1);
        assert!(cost_line(&r).ends_with("$3.40 + n/a"), "{}", cost_line(&r));
        assert_eq!(r.session_cost(), "$3.40 + n/a");
        // A sub-cent partial total still shows in the header.
        let mut h = TextRenderer::with_settings(false, 200);
        h.render_turn_end("done", None, Some(&unpriced), false, 1);
        let lines = h.build_task_status_lines(&TaskStatus {
            label: "goal".to_string(),
            phase: "executing".to_string(),
            phase_step: None,
            phase_total: None,
            acs: vec![],
        });
        let header = lines.join("\n");
        assert!(header.contains("n/a"), "{header}");
        // Exact spend keeps the plain figure.
        let mut e = TextRenderer::with_settings(false, 200);
        e.render_turn_end("done", Some(1.5), Some(&priced), false, 1);
        assert_eq!(e.session_cost(), "$1.50");
    }

    #[test]
    fn reset_session_clears_task_state_preserves_metadata() {
        let mut r = TextRenderer::with_settings(false, 80);
        r.set_interactive(true);
        r.cost.usd = 1.5;
        r.turn = 3;
        r.tool_count = 10;
        r.last_context_pct = Some(45);

        r.reset_session();

        assert_eq!(r.turn, 0);
        assert_eq!(r.tool_count, 0);
        assert_eq!(r.cost, CostTally::default());
        assert!(r.last_context_pct.is_none());
        assert!(r.interactive, "interactive flag must be preserved");
    }
}

#[cfg(test)]
mod markdown_edge_probe {
    use super::*;
    #[test]
    fn fence_probe_unbalanced_delims() {
        let r = TextRenderer::with_settings(false, 120);
        // unbalanced ** and ` must not leak ANSI (no color -> no ANSI at all)
        assert_eq!(r.render_markdown_line("odd ** bold"), "odd ** bold");
        assert_eq!(r.render_markdown_line("odd ` code"), "odd ` code");
        // with color: ensure any emitted escape is paired (reset present)
        let c = TextRenderer::with_settings(true, 120);
        let s1 = c.render_markdown_line("**b**");
        let s2 = c.render_markdown_line("`c`");
        assert!(s1.matches("\x1b[0m").count() >= 1, "{s1:?}");
        assert!(s2.matches("\x1b[0m").count() >= 1, "{s2:?}");
        // unbalanced with color: no escape emitted at all
        assert_eq!(c.render_markdown_line("odd ** b"), "odd ** b");
        assert_eq!(c.render_markdown_line("odd ` c"), "odd ` c");
    }
    #[test]
    fn fence_probe_trailing_pipe_prose() {
        // trailing prose line with pipe: swallowed into table? detect requires
        // pipe AND continuation — prose after blank line stops the block.
        let lines: Vec<&str> = vec!["| a |", "|---|", "| 1 |", "", "prose | pipe"];
        assert_eq!(detect_table_block(&lines, 0), Some(3));
        // but direct continuation line with pipe IS included (by design — md tables
        // have no blank lines; a following pipe-line looks like a row)
        let lines2: Vec<&str> = vec!["| a |", "|---|", "trailing | row"];
        assert_eq!(detect_table_block(&lines2, 0), Some(3));
    }
    #[test]
    fn fence_probe_wide_cell_no_clamp() {
        // cells wider than terminal are NOT clamped — renders full width.
        let wide = "x".repeat(300);
        let rows = vec![vec!["h".to_string()], vec![wide.clone()]];
        let out = TextRenderer::with_settings(false, 80).render_table(&rows);
        let w = unicode_width::UnicodeWidthStr::width(out[3].as_str());
        assert!(
            w > 300,
            "wide cell renders unclamped (documented limitation)"
        );
    }
}

/// chela#1011 PR-UX2: one collapse rule (`ToolRun`), step and per-AC time, and the
/// three display Mediums from the PR #1036 review (Task 3b).
#[cfg(test)]
mod ux2_tests {
    use super::*;

    fn rec() -> TextRenderer {
        let mut r = TextRenderer::with_settings(false, 120);
        r.record_lines();
        r.render_turn_start(1);
        r
    }

    fn call(r: &mut TextRenderer, tool: &str, arg: &str) {
        r.call_t(tool, &format!(r#"{{"command":"{arg}"}}"#));
    }

    fn result(r: &mut TextRenderer, is_error: bool) {
        r.result_t("data", is_error, Duration::from_millis(100));
    }

    fn text(r: &TextRenderer) -> String {
        r.recorded_lines().join("\n")
    }

    fn summaries(r: &TextRenderer) -> Vec<String> {
        r.recorded_lines()
            .iter()
            .filter(|l| {
                l.contains("no change]") || l.contains(" more call") || l.contains("collapsed call")
            })
            .cloned()
            .collect()
    }

    /// Calls accounted for by the recorded output (Invariant I1): every call line,
    /// plus the hidden calls each summary line counts. `[×N` is the whole run, whose
    /// first call is the printed line above it, so it hides N - 1.
    fn accounted_calls(r: &TextRenderer) -> usize {
        r.recorded_lines()
            .iter()
            .filter(|l| l.starts_with("├─ "))
            .map(|l| {
                if let Some(at) = l.find("[×") {
                    let n: usize = l[at + "[×".len()..]
                        .split(',')
                        .next()
                        .unwrap()
                        .parse()
                        .unwrap();
                    n - 1
                } else if let Some(at) = l.find(": +") {
                    l[at + 3..].split(' ').next().unwrap().parse().unwrap()
                } else {
                    1
                }
            })
            .sum()
    }

    /// T-R1: call → result ×5, identical — the usual poll order now collapses.
    #[test]
    fn run_identical_with_results_collapses() {
        let mut r = rec();
        for _ in 0..5 {
            call(&mut r, "bash", "poll");
            result(&mut r, false);
        }
        r.render_turn_end("done", None, None, false, 5);
        let t = text(&r);
        assert_eq!(
            t.matches("├─ bash: command=").count(),
            2,
            "call + marker: {t}"
        );
        assert_eq!(t.matches("│  └─").count(), 1, "one result line: {t}");
        assert!(t.contains("[×5, no change]"), "{t}");
    }

    /// T-R2: 15 identical calls with no result between them (the old B4 shape).
    #[test]
    fn run_identical_without_results_collapses() {
        let mut r = rec();
        for _ in 0..15 {
            call(&mut r, "bash", "poll");
        }
        r.render_turn_end("done", None, None, false, 15);
        assert!(text(&r).contains("[×15, no change]"), "{}", text(&r));
        assert!(r.owed.is_empty(), "turn end clears owed results");
    }

    /// T-R3: five different bodies → 2 call lines + `+3 more calls (KB, s)`.
    #[test]
    fn run_mixed_shows_hidden_count_size_and_time() {
        let mut r = rec();
        for i in 0..5 {
            call(&mut r, "bash", &format!("cat f{i}.rs"));
            result(&mut r, false);
        }
        r.render_turn_end("done", None, None, false, 5);
        let t = text(&r);
        assert!(
            t.contains("f0.rs") && t.contains("f1.rs") && !t.contains("f2.rs"),
            "{t}"
        );
        assert!(t.contains("├─ bash: +3 more calls (0.0KB, 0.3s) ✓"), "{t}");
    }

    /// T-R4: a run of two different bodies prints both lines and no summary.
    #[test]
    fn run_of_two_prints_no_summary() {
        let mut r = rec();
        for i in 0..2 {
            call(&mut r, "bash", &format!("cat f{i}.rs"));
            result(&mut r, false);
        }
        r.render_turn_end("done", None, None, false, 2);
        assert!(summaries(&r).is_empty(), "{}", text(&r));
        assert_eq!(text(&r).matches("├─ bash:").count(), 2);
    }

    /// T-R5: a task-state call inside a run is printed and does not split it.
    #[test]
    fn run_survives_a_task_state_call() {
        let mut r = rec();
        for i in 0..2 {
            call(&mut r, "bash", &format!("cat f{i}.rs"));
            result(&mut r, false);
        }
        r.call_t("update_task_ac", r#"{"id":"ac1","status":"passed"}"#);
        result(&mut r, false);
        for i in 2..4 {
            call(&mut r, "bash", &format!("cat f{i}.rs"));
            result(&mut r, false);
        }
        r.render_turn_end("done", None, None, false, 5);
        let t = text(&r);
        assert!(t.contains("├─ update_task_ac:"), "{t}");
        assert_eq!(
            summaries(&r),
            ["├─ bash: +2 more calls (0.0KB, 0.2s) ✓"],
            "{t}"
        );
    }

    /// T-R6 (I2): a hidden call's error is never lost.
    #[test]
    fn run_hidden_errors_are_shown() {
        let mut r = rec();
        for i in 0..3 {
            call(&mut r, "bash", &format!("cat f{i}.rs"));
            result(&mut r, i == 2);
        }
        r.render_turn_end("done", None, None, false, 3);
        assert_eq!(
            summaries(&r),
            ["├─ bash: +1 more call (0.0KB, 0.1s, 1 error) ✗ \"data\""]
        );

        let mut r = rec();
        for i in 0..2 {
            call(&mut r, "bash", "poll");
            result(&mut r, i == 1);
        }
        r.render_turn_end("done", None, None, false, 2);
        let s = summaries(&r);
        assert_eq!(s.len(), 1);
        assert!(
            s[0].ends_with("[×2, no change] · 1 error ✗ \"data\""),
            "{s:?}"
        );
    }

    /// BUX-2 review r1: an error inside the still-open run says why on the summary line,
    /// like a late error: the redacted reason (`shown`), markers whole, the line within
    /// the width; the first error's reason is the one shown.
    #[test]
    fn open_run_error_shows_its_redacted_reason() {
        let raw = format!("auth failed for ghp_{}", "Q".repeat(36));
        let shown = format!("auth failed for [REDACTED:github-token] {}", "z".repeat(40));
        for width in [80usize, 120] {
            for identical in [true, false] {
                let mut r = TextRenderer::with_settings(false, width);
                r.record_lines();
                r.render_turn_start(1);
                for i in 0..4 {
                    let arg = if identical {
                        "poll".to_string()
                    } else {
                        format!("cat f{i}")
                    };
                    r.render_tool_call(
                        &format!("c{i}"),
                        "bash",
                        &format!(r#"{{"command":"{arg}"}}"#),
                    );
                }
                r.render_tool_result_shown("c2", &raw, &shown, true, Duration::from_millis(100));
                r.render_tool_result_shown(
                    "c3",
                    "later",
                    "later",
                    true,
                    Duration::from_millis(100),
                );
                r.render_turn_end("done", None, None, false, 3);
                let line = summaries(&r).pop().expect("summary");
                assert!(line.contains("2 errors"), "{line}");
                assert!(
                    line.contains("\"auth failed for"),
                    "{width} {identical}: {line}"
                );
                assert!(!line.contains("later") && !line.contains("ghp_"), "{line}");
                assert!(line.width() <= width, "{width}: {} {line}", line.width());
                assert_markers_whole(&line);
            }
        }
    }

    /// T-R7: assistant text, another tool and turn end each flush exactly once.
    #[test]
    fn run_flushes_exactly_once() {
        let mut r = rec();
        for _ in 0..3 {
            call(&mut r, "bash", "poll");
        }
        r.render_message("thinking out loud");
        r.render_message("more text");
        assert_eq!(summaries(&r).len(), 1, "assistant text: {}", text(&r));

        let mut r = rec();
        for _ in 0..3 {
            call(&mut r, "bash", "poll");
        }
        r.call_t("read_file", r#"{"path":"x"}"#);
        r.render_turn_end("done", None, None, false, 4);
        assert_eq!(summaries(&r).len(), 1, "other tool: {}", text(&r));

        let mut r = rec();
        for _ in 0..3 {
            call(&mut r, "bash", "poll");
        }
        r.render_turn_end("done", None, None, false, 3);
        r.render_turn_end("done", None, None, false, 0);
        assert_eq!(summaries(&r).len(), 1, "turn end: {}", text(&r));
    }

    /// T-R8: `A, A, A, B` — once a body differs the run is mixed, not `no change`.
    #[test]
    fn run_turns_mixed_when_a_body_differs() {
        let mut r = rec();
        for arg in ["a", "a", "a", "b"] {
            call(&mut r, "bash", arg);
            result(&mut r, false);
        }
        r.render_turn_end("done", None, None, false, 4);
        let s = summaries(&r);
        assert_eq!(s.len(), 1);
        assert!(s[0].starts_with("├─ bash: +3 more calls ("), "{s:?}");
    }

    /// T-R9 (I1): 12 calls over 3 runs — printed lines + hidden counts == 12.
    #[test]
    fn run_accounting_counts_every_call_once() {
        let mut r = rec();
        for _ in 0..4 {
            call(&mut r, "bash", "poll");
            result(&mut r, false);
        }
        for i in 0..5 {
            r.call_t("read_file", &format!(r#"{{"path":"p{i}"}}"#));
            result(&mut r, false);
        }
        for arg in ["g", "g", "h"] {
            call(&mut r, "grep", arg);
            result(&mut r, false);
        }
        r.render_turn_end("done", None, None, false, 12);
        assert_eq!(summaries(&r).len(), 3, "{}", text(&r));
        assert_eq!(accounted_calls(&r), 12, "{}", text(&r));
        assert_eq!(r.tool_count, 12);
    }

    /// T-R10 (I2, review R1): the kernel announces every call of a message before any
    /// result — `A×3, read_file`, then the results. A's late results are never counted
    /// into the read_file run; a late *error* still shows, as a name-and-count line.
    #[test]
    fn run_late_results_never_misattributed_and_errors_kept() {
        let mut r = rec();
        for arg in ["a", "a", "a"] {
            call(&mut r, "bash", arg);
        }
        r.call_t("read_file", r#"{"path":"x"}"#);
        for i in 0..4 {
            result(&mut r, i == 2);
        }
        let run = r.run.as_ref().unwrap();
        assert_eq!(
            (run.name.as_str(), run.results, run.errors),
            ("read_file", 0, 0)
        );
        let t = text(&r);
        assert_eq!(
            t.matches("│  └─").count(),
            2,
            "only the printed calls' results: {t}"
        );
        assert_eq!(
            summaries(&r),
            [
                "├─ bash: command=\"a\" [×3, no change]",
                "├─ bash: a collapsed call failed ✗ \"data\""
            ]
        );
        assert!(r.owed.is_empty());
    }

    /// T-R11 (I2, review R1): different bodies, a later tool, then results — the hidden
    /// call's error is shown even though its run's summary was already printed.
    #[test]
    fn run_error_after_flush_is_shown() {
        let mut r = rec();
        for i in 0..3 {
            call(&mut r, "bash", &format!("cat f{i}.rs"));
        }
        r.render_message("checking the files");
        for i in 0..3 {
            result(&mut r, i == 2);
        }
        let t = text(&r);
        assert!(t.contains("├─ bash: +1 more call\n"), "{t}");
        assert!(t.contains("├─ bash: a collapsed call failed ✗"), "{t}");
    }

    /// T-R12 (I1/I2, review R1): a turn that ends without `render_turn_end` (an error
    /// turn) leaves no run open and owes no result to the next turn.
    #[test]
    fn new_turn_flushes_a_stale_run_and_queue() {
        let mut r = rec();
        for _ in 0..3 {
            call(&mut r, "bash", "poll");
        }
        r.render_turn_start(2);
        assert!(r.run.is_none() && r.owed.is_empty());
        assert_eq!(summaries(&r), ["├─ bash: command=\"poll\" [×3, no change]"]);
        call(&mut r, "bash", "ls");
        result(&mut r, true);
        assert!(
            text(&r).contains("│  └─ ✗"),
            "the new turn's result prints: {}",
            text(&r)
        );
    }

    /// T-R13 (review R1): a skill step's result has no call of its own; it is printed and
    /// does not shift which call later results belong to.
    #[test]
    fn unmatched_result_does_not_shift_the_queue() {
        let mut r = rec();
        for i in 0..3 {
            call(&mut r, "bash", &format!("cat f{i}.rs"));
        }
        r.render_tool_result("step-1", "step out", true, Duration::from_millis(5));
        for _ in 0..3 {
            result(&mut r, false);
        }
        assert_eq!(r.run.as_ref().map(|run| run.results), Some(1));
        assert_eq!(text(&r).matches("│  └─").count(), 3, "{}", text(&r));
    }

    // --- chela#1011 UX2 v2: RESULT-OWNERSHIP-BY-ID, one test per boundary case ---

    fn call_id(r: &mut TextRenderer, id: &str, tool: &str, arg: &str) {
        r.render_tool_call(id, tool, &format!(r#"{{"command":"{arg}"}}"#));
    }

    fn result_id(r: &mut TextRenderer, id: &str, is_error: bool) {
        r.render_tool_result(id, "data", is_error, Duration::from_millis(100));
    }

    fn error_lines(r: &TextRenderer) -> usize {
        text(r).matches("│  └─ ✗").count()
    }

    /// T-I1 (B1): results in call order, each removes its own id.
    #[test]
    fn result_by_id_normal_order() {
        let mut r = rec();
        for id in ["c1", "c2", "c3"] {
            call_id(&mut r, id, "bash", "poll");
        }
        for id in ["c1", "c2", "c3"] {
            result_id(&mut r, id, false);
        }
        r.render_turn_end("done", None, None, false, 3);
        assert_eq!(summaries(&r), ["├─ bash: command=\"poll\" [×3, no change]"]);
        assert!(r.owed.is_empty());
    }

    /// Turn 1 announces 3 bash calls (the 3rd hidden) and fails before any result;
    /// the next turn reuses the same turn number (kernel rollback).
    fn aborted_turn(r: &mut TextRenderer) {
        for (i, id) in ["c1", "c2", "c3"].into_iter().enumerate() {
            call_id(r, id, "bash", &format!("cat f{i}.rs"));
        }
        r.render_turn_start(1);
    }

    /// T-I2 (B2): same turn number, new ids — nothing of the failed turn is owed.
    #[test]
    fn aborted_turn_same_number_owes_nothing_to_the_next() {
        let mut r = rec();
        aborted_turn(&mut r);
        r.render_tool_call("n1", "read_file", r#"{"path":"x"}"#);
        result_id(&mut r, "n1", true);
        assert_eq!(error_lines(&r), 1, "{}", text(&r));
        assert!(
            summaries(&r).contains(&"├─ bash: +1 more call".to_string()),
            "the old run closed with no results: {}",
            text(&r)
        );
    }

    /// T-I3 (B3): the next turn reuses a failed call's id — the latest call owns it.
    #[test]
    fn aborted_turn_reused_ids_latest_call_owns() {
        let mut r = rec();
        aborted_turn(&mut r);
        r.render_tool_call("c3", "read_file", r#"{"path":"x"}"#);
        result_id(&mut r, "c3", true);
        assert_eq!(error_lines(&r), 1, "shown in full: {}", text(&r));
        assert!(!text(&r).contains("collapsed call failed"), "{}", text(&r));
    }

    /// T-I4 (B4): a result whose id was never announced is shown in full, and does not
    /// disturb the calls that were.
    #[test]
    fn unknown_id_is_shown_in_full() {
        let mut r = rec();
        call_id(&mut r, "c1", "bash", "ls");
        result_id(&mut r, "step-1", true);
        result_id(&mut r, "c1", false);
        assert_eq!(error_lines(&r), 1, "{}", text(&r));
        assert_eq!(text(&r).matches("│  └─").count(), 2, "{}", text(&r));
        assert!(r.owed.is_empty());
    }

    /// T-I5 (B5): results out of call order still match their own calls.
    #[test]
    fn out_of_order_results_match_their_calls() {
        let mut r = rec();
        call_id(&mut r, "a", "bash", "poll");
        call_id(&mut r, "b", "bash", "poll");
        result_id(&mut r, "b", true);
        result_id(&mut r, "a", false);
        assert_eq!(text(&r).matches("│  └─ ✓").count(), 1, "{}", text(&r));
        assert_eq!(error_lines(&r), 0, "{}", text(&r));
        assert_eq!(r.run.as_ref().map(|run| run.errors), Some(1));
    }

    /// T-I6 (B6): two calls share one id; neither error is dropped.
    #[test]
    fn duplicate_id_never_drops_an_error() {
        let mut r = rec();
        call_id(&mut r, "subprocess", "bash", "poll");
        call_id(&mut r, "subprocess", "bash", "poll");
        result_id(&mut r, "subprocess", true);
        result_id(&mut r, "subprocess", true);
        assert_eq!(r.run.as_ref().map(|run| run.errors), Some(1), "counted");
        assert_eq!(error_lines(&r), 1, "shown in full: {}", text(&r));
        r.render_turn_end("done", None, None, false, 2);
        assert!(
            summaries(&r)[0].ends_with("· 1 error ✗ \"data\""),
            "{:?}",
            summaries(&r)
        );
    }

    /// T-I7 (B7): a hidden call's result after its run closed — an error gets its
    /// own line, a success prints nothing.
    #[test]
    fn late_hidden_result_after_flush() {
        let mut r = rec();
        for id in ["c1", "c2", "c3"] {
            call_id(&mut r, id, "bash", "poll");
        }
        r.render_tool_call("c4", "read_file", r#"{"path":"x"}"#);
        let before = r.recorded_lines().len();
        result_id(&mut r, "c2", true);
        assert_eq!(r.recorded_lines().len(), before + 1);
        assert_eq!(
            r.recorded_lines().last().map(String::as_str),
            Some("├─ bash: a collapsed call failed ✗ \"data\"")
        );
        result_id(&mut r, "c3", false);
        assert_eq!(
            r.recorded_lines().len(),
            before + 1,
            "a late success adds nothing"
        );
        assert_eq!(r.run.as_ref().map(|run| run.results), Some(0));
    }

    // --- chela#1045: a late error from a collapsed call shows its reason ---

    /// Three hidden `bash` calls `c1..c3`, then a `read_file` call that closes their run.
    fn closed_hidden_run() -> TextRenderer {
        let mut r = rec();
        for id in ["c1", "c2", "c3"] {
            call_id(&mut r, id, "bash", "poll");
        }
        r.render_tool_call("c4", "read_file", r#"{"path":"x"}"#);
        r
    }

    fn late_error(r: &mut TextRenderer, id: &str, output: &str) -> String {
        r.render_tool_result(id, output, true, Duration::from_millis(100));
        r.recorded_lines().last().cloned().unwrap_or_default()
    }

    /// T1 (B1): the late line carries the first line of the error output.
    #[test]
    fn late_error_shows_its_reason() {
        let mut r = closed_hidden_run();
        assert_eq!(
            late_error(&mut r, "c2", "No such file"),
            "├─ bash: a collapsed call failed ✗ \"No such file\""
        );
    }

    /// T2 (B2): only the first line of a multi-line output is shown.
    #[test]
    fn late_error_reason_is_the_first_line_only() {
        let mut r = closed_hidden_run();
        let line = late_error(&mut r, "c2", "first\nsecond");
        assert!(line.ends_with("✗ \"first\""), "B2: {line:?}");
        assert!(
            !r.recorded_lines().iter().any(|l| l.contains("second")),
            "B2: {:?}",
            r.recorded_lines()
        );
    }

    /// T3 (B3): a first line longer than 60 chars is cut to 60 chars, the last one a `…`
    /// (PR #1353 r10 S2).
    #[test]
    fn late_error_reason_is_cut_to_60_chars() {
        let mut r = closed_hidden_run();
        let line = late_error(&mut r, "c2", &"x".repeat(80));
        let quoted = line
            .split_once('"')
            .and_then(|(_, rest)| rest.strip_suffix('"'))
            .unwrap_or_default();
        assert_eq!(quoted, format!("{}…", "x".repeat(59)), "B3: {line:?}");
    }

    /// BUX-1 P1: a `[REDACTED…]` marker is either whole in `line` or absent; no prefix
    /// of one (`[REDACTED:`, `[RED`, `[`) is left in front of a cut.
    fn assert_markers_whole(line: &str) {
        let mut rest = line.to_string();
        while let Some(start) = rest.find("[REDACTED") {
            let end = rest[start..]
                .find(']')
                .map(|i| start + i + 1)
                .unwrap_or_else(|| panic!("open marker in {line:?}"));
            let name = &rest[start + "[REDACTED".len()..end - 1];
            // chela#1371: a label is any key shape (`.`, `/`, space, non-ASCII all legal),
            // so only a missing `:`/empty label, a `[`, a quote or a cut `…` is a split.
            let label = name.strip_prefix(':').unwrap_or("");
            assert!(
                crate::scrub::is_marker_label(label) && !label.contains(['"', '…']),
                "marker cut in {line:?}"
            );
            rest.replace_range(start..end, "");
        }
        for partial in ["[R", "[…", "[\""] {
            assert!(!rest.contains(partial), "part of a marker in {line:?}");
        }
    }

    /// BUX-1 P1: the late line fits the renderer width in display cells; a cut ends in
    /// `…` and never goes through a `[REDACTED:…]` marker (whole or dropped).
    #[test]
    fn late_error_line_fits_the_width_and_keeps_markers_whole() {
        let output =
            "curl: (22) 401 for bux:[REDACTED:BUX_SECRET] with [REDACTED:github-token] tail";
        for cols in 20..=130 {
            let mut r = TextRenderer::with_settings(false, cols);
            r.record_lines();
            for id in ["c1", "c2", "c3"] {
                call_id(&mut r, id, "bash", "poll");
            }
            r.render_tool_call("c4", "read_file", r#"{"path":"x"}"#);
            let line = late_error(&mut r, "c2", output);
            let head = if cols >= 36 {
                "├─ bash: a collapsed call failed ✗"
            } else {
                "├─ bash: a"
            };
            assert!(line.starts_with(head), "{cols}: {line:?}");
            assert!(
                line.width() <= cols,
                "{cols}: {} cells: {line:?}",
                line.width()
            );
            assert_markers_whole(&line);
        }
        let late_at = |cols: usize| {
            let mut r = TextRenderer::with_settings(false, cols);
            r.record_lines();
            for id in ["c1", "c2", "c3"] {
                call_id(&mut r, id, "bash", "poll");
            }
            r.render_tool_call("c4", "read_file", r#"{"path":"x"}"#);
            late_error(&mut r, "c2", output)
        };
        // 80: the first marker would end one cell past the room, so it is dropped whole.
        let line = late_at(80);
        assert!(line.ends_with("bux:…\""), "cut with an ellipsis: {line:?}");
        // 120: the 60-char cap lands inside the second marker, which is dropped whole.
        let line = late_at(120);
        assert!(line.ends_with("[REDACTED:BUX_SECRET] with…\""), "{line:?}");
    }

    /// PR #1353 r11 S3: an unclosed `[REDACTED` with no `]` at the start of a long line is
    /// cut at the cap, not to a bare `…`. chela#1371: a `[REDACTED:<label>]` carrying the
    /// redactor's `:` prefix is a genuine marker whatever the label (keys may hold spaces,
    /// `.`, `/`, non-ASCII), so it is dropped whole, never cut.
    #[test]
    fn error_reason_cuts_an_unclosed_marker_at_the_cap() {
        let unclosed = format!("[REDACTED{}", "x".repeat(80));
        let reason = error_reason(&unclosed);
        assert_eq!(reason.chars().count(), 60, "{reason:?}");
        assert!(
            reason.starts_with("[REDACTED") && reason.ends_with('…'),
            "{reason:?}"
        );
        // A colon-prefixed label with spaces is a key, so the marker goes whole (fix r2).
        let spaced = format!("[REDACTED:K and then {}] end", "y".repeat(70));
        assert_eq!(error_reason(&spaced), "…", "{spaced:?}");
        let genuine = format!("[REDACTED:{}] tail", "K".repeat(60));
        assert_eq!(error_reason(&genuine), "…");
    }

    /// chela#1357: an unclosed `[REDACTED ` (a space before the next `]`) must not pair with a
    /// later genuine marker. Every cap is either before that marker or after it.
    #[test]
    fn unclosed_opener_cannot_cut_inside_a_later_marker() {
        let marker = "[REDACTED:SECRET_KEY_NAME]";
        let line = format!("[REDACTED {} {marker} tail…", "a".repeat(40));
        let start = line.find(marker).expect("marker");
        let end = start + marker.len();
        for at in 0..=line.len() {
            let cut = marker_safe_cut(&line, at);
            assert!(
                cut <= start || cut >= end,
                "cap {at} cut {cut} inside {start}..{end}"
            );
            if (start..end).contains(&at) {
                assert_eq!(cut, start, "cap {at} should drop the marker whole");
            }
            if at >= end {
                assert!(cut >= end, "cap {at} cut {cut} dropped a finished marker");
            }
        }
        for pad in 0..marker.len() {
            let padded = format!("[REDACTED {} {marker} {}", "b".repeat(pad), "z".repeat(80));
            let reason = error_reason(&padded);
            let body = reason.strip_suffix('…').unwrap_or(&reason);
            let split = body.rfind("[REDACTED:").is_some_and(|i| {
                let rest = &body[i..];
                rest.len() < marker.len() && marker.starts_with(rest)
            });
            assert!(!split, "pad {pad}: {reason}");
        }
    }

    /// chela#1371 r3: a dotenv key may contain `[` (and a trailing `]`), so the redactor
    /// emits genuine markers like `[REDACTED:MY[KEY]`, `[REDACTED:[X]` and
    /// `[REDACTED:k[0]]`. The cut must keep each whole (to its first `]`) at every cap, and
    /// never leave a partial `[REDACTED:` tail. `is_marker_label` used to reject any `[`,
    /// which split these: the binary printed `unknown skill: qqqqqqqq[REDACTED:MY[K…`.
    #[test]
    fn marker_safe_cut_keeps_bracket_keys_whole() {
        for key in ["MY[KEY", "k[0]", "[X"] {
            let marker = format!("[REDACTED:{key}]");
            let line = format!("unknown skill: {}{marker} tail", "q".repeat(40));
            let start = line.find(&marker).expect("marker");
            // The marker ends at the FIRST `]` after the label starts; for `k[0]` that is
            // the `]` inside the key, leaving the emitted marker's own `]` as plain text.
            let body = start + "[REDACTED:".len();
            let end = body + line[body..].find(']').expect("close") + 1;
            for at in 0..=line.len() {
                let cut = marker_safe_cut(&line, at);
                assert!(
                    cut <= start || cut >= end,
                    "key {key:?} cap {at} cut {cut} inside {start}..{end}"
                );
                if (start..end).contains(&at) {
                    assert_eq!(
                        cut, start,
                        "key {key:?} cap {at} must drop the marker whole"
                    );
                }
            }
            for pad in 0..marker.len() + 4 {
                let out = error_reason(&format!(
                    "unknown skill: {}{marker} tail",
                    "q".repeat(40 + pad)
                ));
                assert!(
                    out.chars().count() <= 60,
                    "key {key:?} pad {pad}: {} chars: {out:?}",
                    out.chars().count()
                );
                assert_markers_whole(&out);
            }
        }
    }

    /// chela#1371 r3: the real `unknown skill: qqqqqqqq[REDACTED:MY[K…` line shape.
    #[test]
    fn unknown_skill_reason_keeps_a_bracket_key_marker_whole() {
        for key in ["MY[KEY", "k[0]", "[X"] {
            let marker = format!("[REDACTED:{key}]");
            for pad in 0..40 {
                let output = format!(
                    "unknown skill: {}{marker}. Available: nope",
                    "q".repeat(pad)
                );
                let reason = error_reason(&output);
                assert!(
                    reason.chars().count() <= 60,
                    "key {key:?} {pad}: {reason:?}"
                );
                assert_markers_whole(&reason);
            }
        }
        let mut r = rec();
        r.render_tool_call("p1", "read_file", r#"{"path":"x"}"#);
        let output = "unknown skill: qqqqqqqq[REDACTED:MY[KEY]";
        r.render_tool_result("p1", output, true, Duration::from_millis(100));
        let printed = r.recorded_lines().last().cloned().unwrap_or_default();
        assert_markers_whole(&printed);
    }

    /// chela#1371: a genuine marker for a key with `.`, `/`, non-ASCII or a space must be
    /// dropped whole — never split — at every cap position, and the reason stays within the
    /// 60-character cap. The old `genuine_marker_end` allowed only `:`/alnum/`_`/`-`, so a
    /// key like `MY.KEY` was split: the real binary printed
    /// `unknown skill: qqqqqqqq[REDACTED:MY.K…`.
    #[test]
    fn marker_safe_cut_keeps_every_genuine_label_whole() {
        for key in ["MY.KEY", "a.b-c", "MY/KEY", "DÉMO", "MY KEY"] {
            let marker = format!("[REDACTED:{key}]");
            let line = format!("unknown skill: {}{marker} tail", "q".repeat(40));
            let start = line.find(&marker).expect("marker");
            let end = start + marker.len();
            for at in 0..=line.len() {
                let cut = marker_safe_cut(&line, at);
                assert!(
                    cut <= start || cut >= end,
                    "key {key:?} cap {at} cut {cut} inside {start}..{end}"
                );
                if (start..end).contains(&at) {
                    assert_eq!(
                        cut, start,
                        "key {key:?} cap {at} must drop the marker whole"
                    );
                }
            }
            for pad in 0..marker.len() + 4 {
                let out = error_reason(&format!(
                    "unknown skill: {}{marker} tail",
                    "q".repeat(40 + pad)
                ));
                assert!(
                    out.chars().count() <= 60,
                    "key {key:?} pad {pad}: {} chars: {out:?}",
                    out.chars().count()
                );
                assert_markers_whole(&out);
            }
        }
    }

    /// chela#1371: the real `unknown skill: <value>` line shape, with a dotted key redacted
    /// to a marker, keeps the marker whole through the renderer too.
    #[test]
    fn unknown_skill_reason_keeps_a_dotted_key_marker_whole() {
        let marker = "[REDACTED:MY.KEY]";
        for pad in 0..40 {
            let output = format!(
                "unknown skill: {}{marker}. Available: nope",
                "q".repeat(pad)
            );
            let reason = error_reason(&output);
            assert!(reason.chars().count() <= 60, "{pad}: {reason:?}");
            assert_markers_whole(&reason);
        }
        let mut r = rec();
        r.render_tool_call("p1", "read_file", r#"{"path":"x"}"#);
        let output = format!("unknown skill: qqqqqqqq{marker}");
        r.render_tool_result("p1", &output, true, Duration::from_millis(100));
        let printed = r.recorded_lines().last().cloned().unwrap_or_default();
        assert_markers_whole(&printed);
    }

    /// BUX-1 P1: the 60-char reason cap (B3) never cuts through a marker either, on the
    /// late line and on a printed call's `│  └─ ✗` line.
    #[test]
    fn error_reason_cap_keeps_markers_whole() {
        for pad in 0..70 {
            let output = format!("{}[REDACTED:github-token] end", "x".repeat(pad));
            let reason = error_reason(&output);
            assert!(reason.chars().count() <= 60, "{pad}: {reason:?}");
            assert_markers_whole(&reason);
        }
        let mut r = rec();
        r.render_tool_call("p1", "read_file", r#"{"path":"x"}"#);
        let output = format!("{}[REDACTED:github-token]", "y".repeat(50));
        r.render_tool_result("p1", &output, true, Duration::from_millis(100));
        let printed = r.recorded_lines().last().cloned().unwrap_or_default();
        assert_markers_whole(&printed);
    }

    /// T4 (B4): with no reason the late line is the bare line, with no empty quotes.
    #[test]
    fn late_error_without_a_reason_keeps_the_bare_line() {
        for (case, output) in [("empty output", ""), ("empty first line", "\nlater")] {
            let mut r = closed_hidden_run();
            assert_eq!(
                late_error(&mut r, "c2", output),
                "├─ bash: a collapsed call failed ✗",
                "B4 {case}"
            );
        }
    }

    /// T5 (B5): control characters in the reason never reach the terminal, on the late
    /// line and on a printed call's `│  └─ ✗` line.
    #[test]
    fn tool_error_reason_cannot_drive_the_terminal() {
        let hostile = "a\u{1b}[2Jb\rc\td\u{9b}e";
        let mut r = closed_hidden_run();
        let late = late_error(&mut r, "c2", hostile);
        assert!(!late.chars().any(char::is_control), "late: {late:?}");
        assert!(late.contains("\"a[2Jb c de\""), "late: {late:?}");

        let mut r = rec();
        r.render_tool_call("p1", "read_file", r#"{"path":"x"}"#);
        r.render_tool_result("p1", hostile, true, Duration::from_millis(100));
        let printed = r.recorded_lines().last().cloned().unwrap_or_default();
        assert!(printed.starts_with("│  └─ ✗"), "printed: {printed:?}");
        assert!(
            !printed.chars().any(char::is_control),
            "printed: {printed:?}"
        );
        assert!(printed.contains("\"a[2Jb c de\""), "printed: {printed:?}");
    }

    /// T6 (B6): a late error adds exactly one line, a late success adds none, and a
    /// printed call's control-free error line is unchanged.
    #[test]
    fn late_error_is_one_line_and_other_output_is_unchanged() {
        let mut r = closed_hidden_run();
        let before = r.recorded_lines().len();
        late_error(&mut r, "c2", "boom\nmore");
        assert_eq!(r.recorded_lines().len(), before + 1, "late error: one line");
        r.render_tool_result("c3", "fine", false, Duration::from_millis(100));
        assert_eq!(r.recorded_lines().len(), before + 1, "late success: none");

        let mut r = rec();
        r.render_tool_call("p1", "read_file", r#"{"path":"x"}"#);
        r.render_tool_result("p1", "command failed", true, Duration::from_millis(100));
        assert_eq!(
            r.recorded_lines().last().map(String::as_str),
            Some("│  └─ ✗ \"command failed\" 0.1s")
        );
    }

    /// T-I8 (B8): a turn that ends in an error prints the open run's summary first.
    #[test]
    fn error_exit_prints_the_run_summary_first() {
        let mut r = rec();
        for id in ["c1", "c2", "c3"] {
            call_id(&mut r, id, "bash", "poll");
        }
        r.render_error("turn_error", "x", true);
        let lines = r.recorded_lines();
        let summary = lines.iter().position(|l| l.contains("[×3, no change]"));
        let error = lines.iter().position(|l| l.contains("[turn_error]"));
        assert!(summary.is_some() && summary < error, "{lines:?}");
    }

    /// T-I9 (B9): a result for an id cleared at turn end is shown in full.
    #[test]
    fn cleared_id_is_shown_in_full() {
        let mut r = rec();
        call_id(&mut r, "c1", "bash", "poll");
        call_id(&mut r, "c2", "bash", "poll");
        r.render_turn_end("done", None, None, false, 2);
        assert!(r.owed.is_empty());
        result_id(&mut r, "c2", true);
        assert_eq!(error_lines(&r), 1, "{}", text(&r));
    }

    fn status(label: &str, step: Option<u32>, acs: &[(&str, AcMark)]) -> TaskStatus {
        TaskStatus {
            label: label.to_string(),
            phase: "executing".to_string(),
            phase_step: step,
            phase_total: step.map(|_| 3),
            acs: acs
                .iter()
                .map(|(id, mark)| ((*id).to_string(), format!("desc {id}"), *mark))
                .collect(),
        }
    }

    fn show(r: &mut TextRenderer, at: Instant, s: TaskStatus) -> Vec<String> {
        r.status_clock = Some(at);
        r.render_task_status(s.clone());
        r.build_task_status_lines(&s)
    }

    fn row<'a>(lines: &'a [String], id: &str) -> &'a str {
        lines
            .iter()
            .find(|l| l.contains(&format!(" {id} ")))
            .unwrap()
    }

    /// T-S1: `step` only with a step number; it restarts on a step or phase change.
    #[test]
    fn status_step_time_tracks_the_current_step() {
        let t0 = Instant::now();
        let mut r = TextRenderer::with_settings(false, 120);
        show(&mut r, t0, status("g", Some(1), &[]));
        r.status_clock = Some(t0 + Duration::from_secs(720));
        let s = status("g", Some(1), &[]);
        assert!(r.build_task_status_lines(&s)[0].contains("executing 1/3  ·  step 12m  ·"));
        let lines = show(
            &mut r,
            t0 + Duration::from_secs(720),
            status("g", Some(2), &[]),
        );
        assert!(lines[0].contains("step 0s"), "{}", lines[0]);
        let mut other = status("g", Some(2), &[]);
        other.phase = "verifying".to_string();
        let lines = show(&mut r, t0 + Duration::from_secs(900), other);
        assert!(lines[0].contains("step 0s"), "{}", lines[0]);
        let lines = show(
            &mut r,
            t0 + Duration::from_secs(999),
            status("g", None, &[]),
        );
        assert!(!lines[0].contains("step "), "{}", lines[0]);
    }

    /// T-S2: pending at t0, passed at t0+480 s → `(8m)`.
    #[test]
    fn status_passed_ac_shows_its_time() {
        let t0 = Instant::now();
        let mut r = TextRenderer::with_settings(false, 120);
        show(&mut r, t0, status("g", None, &[("ac1", AcMark::Pending)]));
        let at = t0 + Duration::from_secs(480);
        let lines = show(&mut r, at, status("g", None, &[("ac1", AcMark::Passed)]));
        assert!(row(&lines, "ac1").ends_with("desc ac1 (8m)"), "{lines:?}");
    }

    /// T-S3: an AC that is already passed when first seen shows no time.
    #[test]
    fn status_ac_first_seen_passed_has_no_time() {
        let t0 = Instant::now();
        let mut r = TextRenderer::with_settings(false, 120);
        show(&mut r, t0, status("g", Some(1), &[("ac1", AcMark::Passed)]));
        let at = t0 + Duration::from_secs(300);
        let lines = show(&mut r, at, status("g", Some(2), &[("ac1", AcMark::Passed)]));
        assert!(row(&lines, "ac1").ends_with("desc ac1"), "{lines:?}");
    }

    /// T-S4: passed → pending hides the time; passed again counts from first sighting.
    #[test]
    fn status_reopened_ac_counts_from_first_sighting() {
        let t0 = Instant::now();
        let secs = |n| t0 + Duration::from_secs(n);
        let mut r = TextRenderer::with_settings(false, 120);
        show(&mut r, t0, status("g", None, &[("ac1", AcMark::Pending)]));
        let lines = show(
            &mut r,
            secs(60),
            status("g", None, &[("ac1", AcMark::Passed)]),
        );
        assert!(row(&lines, "ac1").ends_with("(1m)"), "{lines:?}");
        let lines = show(
            &mut r,
            secs(120),
            status("g", None, &[("ac1", AcMark::Pending)]),
        );
        assert!(row(&lines, "ac1").ends_with("desc ac1"), "{lines:?}");
        let lines = show(
            &mut r,
            secs(300),
            status("g", None, &[("ac1", AcMark::Passed)]),
        );
        assert!(row(&lines, "ac1").ends_with("(5m)"), "{lines:?}");
    }

    /// T-S5 (I3): with the step segment and an AC time, `status_height` is the
    /// visual row count of the built block at width 40.
    #[test]
    fn status_height_matches_visual_rows_with_timers() {
        let t0 = Instant::now();
        let mut r = TextRenderer::with_settings(false, 40);
        r.set_model_name("claude-sonnet-long-model-name");
        let acs = [("ac1", AcMark::Pending), ("ac2", AcMark::Pending)];
        show(
            &mut r,
            t0,
            status("a fairly long goal label here", Some(1), &acs),
        );
        let s = status(
            "a fairly long goal label here",
            Some(1),
            &[("ac1", AcMark::Passed), ("ac2", AcMark::Pending)],
        );
        let lines = show(&mut r, t0 + Duration::from_secs(480), s);
        assert!(lines[0].contains("step 8m"), "{}", lines[0]);
        assert!(row(&lines, "ac1").ends_with("(8m)"));
        let rows: usize = lines
            .iter()
            .map(|l| visual_rows(strip_ansi_display_width(l), 40))
            .sum();
        assert!(rows > lines.len(), "the header wraps at 40 columns");
        assert_eq!(r.status_height, rows);
    }

    /// T-S6: a new task label starts the timers over (a new task may reuse `ac1`).
    #[test]
    fn status_new_label_clears_timers() {
        let t0 = Instant::now();
        let mut r = TextRenderer::with_settings(false, 120);
        show(
            &mut r,
            t0,
            status("task A", Some(1), &[("ac1", AcMark::Pending)]),
        );
        let at = t0 + Duration::from_secs(480);
        let lines = show(
            &mut r,
            at,
            status("task B", Some(1), &[("ac1", AcMark::Passed)]),
        );
        assert!(row(&lines, "ac1").ends_with("desc ac1"), "{lines:?}");
        assert!(lines[0].contains("step 0s"), "{}", lines[0]);
        r.clear_task_status();
        assert!(r.step_since.is_none() && r.ac_times.is_empty());
    }

    /// T-W5 (Task 3b): VS16 emoji (`⚠️` = U+26A0 U+FE0F, 2 columns) never overflow.
    #[test]
    fn fit_cols_counts_vs16_emoji_as_two_columns() {
        let warn = "⚠\u{FE0F}".repeat(30);
        assert_eq!("⚠\u{FE0F}".width(), 2);
        for cols in 0..70 {
            let cut = fit_cols(&warn, cols);
            assert!(cut.width() <= cols, "{cols}: {cut:?} is {}", cut.width());
            assert!(!cut.contains("⚠…"), "a VS16 pair is never split: {cut:?}");
        }
        let line = SpinnerLine {
            label: "Running tool",
            secs: 9,
            time_str: "9s",
        };
        let wait = wait_label("bash", Some(&warn));
        for cols in [20, 45, 77] {
            let (t, seg) = line.fit(None, Some(&wait), Some(85), 80, cols);
            let w = t.width() + seg.map_or(0, |(s, _)| s.width());
            assert!(w <= cols, "{cols}: {t:?}");
        }
    }

    fn paint(row: &mut Vec<char>, s: &str) {
        let mut col = 0;
        for ch in s.chars() {
            if ch == '\r' {
                col = 0;
                continue;
            }
            if col < row.len() {
                row[col] = ch;
            } else {
                row.push(ch);
            }
            col += 1;
        }
    }

    /// T-W6 (Task 3b): stopping a plain spinner leaves no tail under a shorter line.
    #[test]
    fn plain_spinner_stop_leaves_no_tail() {
        let seg = (" · 85% ctx (compact @80%)".to_string(), "31");
        let (frame, drawn) = plain_spinner_frame(
            '⠋',
            "Waiting on bash cargo test --workspace (1m 2s)",
            Some(&seg),
        );
        let mut row = Vec::new();
        paint(&mut row, &frame);
        assert_eq!(row.len(), drawn, "the width counts every drawn column");
        paint(&mut row, &spinner_clear(false, drawn));
        paint(&mut row, "├─ bash: ls");
        let shown: String = row.into_iter().collect();
        assert_eq!(shown.trim_end(), "├─ bash: ls");
        assert_eq!(spinner_clear(true, drawn), "\r\x1b[2K");
    }

    /// T-W7 (Task 3b): red follows `UsageTracker::should_compact` (`> 80.0`), so
    /// exactly the compact point is yellow and one above is red.
    #[test]
    fn ctx_red_matches_the_compaction_rule() {
        assert_eq!(ctx_threshold_color(80, 80), "33");
        assert_eq!(ctx_threshold_color(81, 80), "31");
        assert_eq!(spinner_ctx_segment(Some(80), 80).unwrap().1, "33");
    }
}

/// chela#1011 PR-UX4: background tray row and `/bg` listing.
#[cfg(test)]
mod ux4_tests {
    use super::*;

    fn view(kind: BgViewKind, label: &str, secs: u64) -> BgView {
        BgView {
            id: format!("id-{label}"),
            kind,
            label: label.to_string(),
            age: Duration::from_secs(secs),
            idle: None,
        }
    }

    fn agent(label: &str, secs: u64) -> BgView {
        view(BgViewKind::Agent, label, secs)
    }

    fn status() -> TaskStatus {
        TaskStatus {
            label: "Fix parser".to_string(),
            phase: "executing".to_string(),
            phase_step: Some(3),
            phase_total: Some(7),
            acs: vec![("ac1".to_string(), "desc".to_string(), AcMark::Pending)],
        }
    }

    fn handle_from(views: &Arc<Mutex<Vec<BgView>>>) -> BackgroundHandle {
        let views = Arc::clone(views);
        Arc::new(move || views.lock().expect("lock").clone())
    }

    /// T19a: nothing running → no tray.
    #[test]
    fn tray_is_absent_when_nothing_runs() {
        assert_eq!(tray_line(&[], 80), None);
    }

    /// T19b: one agent, and singular/plural.
    #[test]
    fn tray_names_one_agent_and_pluralises() {
        assert_eq!(
            tray_line(&[agent("code-reviewer", 240)], 80).as_deref(),
            Some("⧗ 1 agent (code-reviewer 4m) · /bg")
        );
        let two = [
            agent("code-reviewer", 240),
            agent("security-reviewer", 60),
            view(BgViewKind::Monitor, "ci watch", 720),
        ];
        assert_eq!(
            tray_line(&two, 200).as_deref(),
            Some("⧗ 2 agents (code-reviewer 4m, security-reviewer 1m) · 1 monitor (ci watch 12m) · /bg")
        );
    }

    /// T19c: 50 agents and 3 monitors still fit one 80-column row, with `+N more`.
    #[test]
    fn tray_overflow_is_one_row_with_more() {
        let mut views: Vec<BgView> = (0..50).map(|i| agent(&format!("agent-{i}"), 60)).collect();
        views.extend((0..3).map(|i| view(BgViewKind::Monitor, &format!("mon-{i}"), 60)));
        let tray = tray_line(&views, 80).expect("tray");
        assert!(tray.width() <= 80, "{tray}");
        assert!(!tray.contains('\n'));
        assert!(tray.contains('+') && tray.contains("more"), "{tray}");
    }

    /// T19d: every width from wide to tiny gives one line no wider than the terminal.
    #[test]
    fn tray_never_exceeds_the_width() {
        let mut views: Vec<BgView> = (0..50).map(|i| agent(&format!("agent-{i}"), 60)).collect();
        views.push(view(BgViewKind::Monitor, "ci watch", 60));
        for set in [&views[..1], &views[..]] {
            for cols in [200, 80, 40, 20, 8] {
                let tray = tray_line(set, cols).expect("tray");
                assert!(tray.width() <= cols, "{cols}: {tray:?}");
                assert!(!tray.contains('\n'), "{tray:?}");
            }
        }
    }

    /// T19e (I: rows on screen == `status_height`): the tray row is counted, and when the
    /// last entry ends between two re-pins the next re-pin drops it and the height.
    #[test]
    fn status_height_follows_the_tray_between_repins() {
        let mut r = TextRenderer::with_settings(false, 80);
        r.is_tty = true;
        let views = Arc::new(Mutex::new(vec![
            agent("code-reviewer", 240),
            agent("sec", 60),
        ]));
        r.set_background_handle(handle_from(&views));
        let base = r.block_rows(&r.build_task_status_lines(&status()));
        r.render_task_status(status());
        assert_eq!(r.status_height, base + 1);
        assert!(r
            .status_block_lines(&status())
            .last()
            .unwrap()
            .contains("⧗ 2 agents"));
        views.lock().expect("lock").clear();
        r.write_line("x");
        assert_eq!(r.status_height, base);
        assert!(!r
            .status_block_lines(&status())
            .iter()
            .any(|l| l.contains('⧗')));
    }

    /// T19f: no tray in non-TTY (piped) output.
    #[test]
    fn no_tray_when_not_a_tty() {
        let mut r = TextRenderer::with_settings(false, 80);
        let views = Arc::new(Mutex::new(vec![agent("code-reviewer", 240)]));
        r.set_background_handle(handle_from(&views));
        let lines = r.status_block_lines(&status());
        assert_eq!(lines, r.build_task_status_lines(&status()));
    }

    /// T19g, chela#1053 M2: a handle that panics does not take the renderer down and
    /// never reads as "nothing running": `/bg` and the tray say the state is unavailable,
    /// stderr says so once, and the block's height still matches its rows (AC3).
    #[test]
    fn a_panicking_handle_reads_state_unavailable() {
        let mut r = TextRenderer::with_settings(false, 80);
        r.is_tty = true;
        r.set_background_handle(Arc::new(|| panic!("background state poisoned")));
        let lines = r.status_block_lines(&status());
        assert_eq!(lines.len(), r.build_task_status_lines(&status()).len() + 1);
        assert_eq!(
            lines.last().map(String::as_str),
            Some("⧗ background state unavailable · /bg")
        );
        r.render_task_status(status());
        assert_eq!(
            r.status_height,
            r.block_rows(&r.status_block_lines(&status()))
        );
        r.record_lines();
        r.render_bg_list();
        r.render_bg_list();
        assert_eq!(
            r.recorded_lines(),
            [
                "Background: state unavailable",
                "Background: state unavailable"
            ]
        );
        assert!(
            r.bg_panic_logged.load(Ordering::SeqCst),
            "the panic is reported on stderr, once per renderer"
        );
    }

    /// chela#1053 M3: an unchanged snapshot still re-pins when only the tray changed, so
    /// an idle prompt never keeps a stale tray.
    #[test]
    fn unchanged_snapshot_repins_when_the_tray_changed() {
        let views = Arc::new(Mutex::new(vec![agent("rev", 5)]));
        let mut r = TextRenderer::with_settings(false, 120);
        r.is_tty = true;
        r.set_background_handle(handle_from(&views));
        r.render_task_status(status());
        assert!(
            r.last_block.iter().any(|l| l.contains("1 agent")),
            "{:?}",
            r.last_block
        );
        views.lock().unwrap().clear();
        r.render_task_status(status());
        assert!(
            !r.last_block.iter().any(|l| l.contains('⧗')),
            "the stale tray was re-pinned away: {:?}",
            r.last_block
        );
    }

    /// chela#1078 r1 (#1053 M3): the ticking step timer is not a change, so an identical
    /// block is not printed again.
    #[test]
    fn unchanged_snapshot_is_not_repinned_when_only_the_timer_ticks() {
        let t0 = Instant::now();
        let mut r = TextRenderer::with_settings(false, 120);
        r.is_tty = true;
        r.status_clock = Some(t0);
        r.render_task_status(status());
        let first = r.last_block.clone();
        r.status_clock = Some(t0 + Duration::from_secs(90));
        r.render_task_status(status());
        assert_eq!(
            r.last_block, first,
            "no second print for an identical block"
        );
    }

    /// chela#1078 r1: the hint refresh at an idle prompt (nothing changed) writes nothing.
    #[test]
    fn refresh_is_a_no_op_when_the_hint_did_not_change() {
        let depth = Arc::new(Mutex::new(Some(2)));
        let t0 = Instant::now();
        let mut r = hint_renderer(120, &depth);
        r.status_clock = Some(t0);
        r.render_task_status(status());
        let first = r.last_block.clone();
        r.status_clock = Some(t0 + Duration::from_secs(90));
        r.refresh_status_block();
        assert_eq!(r.last_block, first);
    }

    /// chela#1078 r1: a refresh mid-turn keeps the spinner (same label, same clock).
    #[test]
    fn refresh_resumes_a_running_spinner() {
        let depth = Arc::new(Mutex::new(Some(0)));
        let mut r = hint_renderer(120, &depth);
        r.render_task_status(status());
        r.start_spinner("Thinking");
        let started = r.spinner_started;
        *depth.lock().unwrap() = Some(1);
        r.refresh_status_block();
        assert!(r.spinner_handle.is_some());
        assert!(
            !r.spinner_stop.load(Ordering::Relaxed),
            "spinner still running"
        );
        assert_eq!(r.spinner_label, "Thinking");
        assert_eq!(r.spinner_started, started);
        r.stop_spinner();
    }

    /// chela#1078 r1: no spinner is started by a refresh when none was running.
    #[test]
    fn refresh_does_not_start_a_spinner_that_was_not_running() {
        let depth = Arc::new(Mutex::new(Some(0)));
        let mut r = hint_renderer(120, &depth);
        r.render_task_status(status());
        *depth.lock().unwrap() = Some(1);
        r.refresh_status_block();
        assert!(r.spinner_handle.is_none());
    }

    /// chela#1078 r1: the queue-change hook recovers a poisoned renderer lock.
    #[test]
    fn refresh_shared_recovers_a_poisoned_lock() {
        let depth = Arc::new(Mutex::new(Some(3)));
        let mut r = hint_renderer(120, &depth);
        r.render_task_status(status());
        let shared = Arc::new(Mutex::new(r));
        let poisoner = Arc::clone(&shared);
        let _ = thread::spawn(move || {
            let _guard = poisoner.lock().unwrap();
            panic!("poison the renderer");
        })
        .join();
        assert!(shared.is_poisoned());
        *depth.lock().unwrap() = Some(2);
        refresh_shared(&shared);
        let r = shared.lock().unwrap_or_else(|e| e.into_inner());
        assert!(
            r.last_block.iter().any(|l| l.ends_with("⧗ 2 queued")),
            "{:?}",
            r.last_block
        );
    }

    /// chela#1078 r1: a briefly busy renderer is waited for, so the count is not left stale.
    #[test]
    fn refresh_shared_waits_out_a_briefly_busy_renderer() {
        let depth = Arc::new(Mutex::new(Some(3)));
        let mut r = hint_renderer(120, &depth);
        r.render_task_status(status());
        let shared = Arc::new(Mutex::new(r));
        let holder = Arc::clone(&shared);
        let guard = shared.lock().unwrap();
        let t = thread::spawn(move || {
            *depth.lock().unwrap() = Some(2);
            refresh_shared(&holder);
        });
        thread::sleep(Duration::from_millis(20));
        drop(guard);
        t.join().unwrap();
        let r = shared.lock().unwrap();
        assert!(
            r.last_block.iter().any(|l| l.ends_with("⧗ 2 queued")),
            "{:?}",
            r.last_block
        );
    }

    /// chela#1078 r1: a panicking hint handle says so once on stderr (see `input_hint`),
    /// is no hint, and never takes the renderer down.
    #[test]
    fn panicking_hint_handle_is_logged_once_and_gives_none() {
        let mut r = TextRenderer::with_settings(false, 80);
        r.set_input_hint_handle(Arc::new(|| panic!("hint boom")));
        assert_eq!(r.input_hint(), None);
        assert!(r.hint_panic_logged.load(Ordering::SeqCst));
        assert_eq!(r.input_hint(), None);
    }

    /// BUX-3 #1347 L1: U+FE0F after an ASCII letter or digit, or after any alphanumeric,
    /// is dropped, so `g\u{FE0F}hp_` joins into a scrubbable token; an emoji keeps it.
    #[test]
    fn visible_one_line_drops_vs16_after_ascii() {
        let tail = "a".repeat(36);
        assert_eq!(
            visible_one_line(&format!("g\u{FE0F}hp_{tail}")),
            format!("ghp_{tail}")
        );
        assert_eq!(visible_one_line("\u{2764}\u{FE0F}"), "\u{2764}\u{FE0F}");
        assert_eq!(visible_one_line("\u{2600}\u{FE0F}"), "\u{2600}\u{FE0F}");
        assert_eq!(visible_one_line("\u{E9}\u{FE0F}"), "\u{E9}");
        assert_eq!(visible_one_line("7\u{FE0F}"), "7");
        assert_eq!(
            visible_one_line("\u{2764}\u{FE0F}\u{FE0F}"),
            "\u{2764}\u{FE0F}"
        );
    }

    /// BUX-3 #1347 L2: a raw label that never went through a producer pass still loses
    /// its credential shape in the tray and `/bg` (the renderer's own second layer).
    #[test]
    fn bg_label_scrubs_a_vs16_split_token_without_a_producer_pass() {
        let views = [BgView {
            kind: BgViewKind::Monitor,
            id: "00000001".into(),
            label: format!("gh g\u{FE0F}hp_{}", "a".repeat(36)),
            age: Duration::from_secs(5),
            idle: None,
        }];
        for cols in [40, 80, 120, 200] {
            let tray = tray_line(&views, cols).unwrap_or_default();
            let list = bg_list_lines(&views, cols).join("\n");
            for shown in [&tray, &list] {
                assert!(!shown.contains("hp_"), "{cols}: {shown}");
            }
        }
        assert!(bg_list_lines(&views, 200)[1].contains("[REDACTED:github-token]"));
    }

    /// BUX-3 #1347 L3: at narrow widths every `/bg` row still fits and keeps a label
    /// prefix (the id column shrinks first).
    #[test]
    fn bg_list_lines_keeps_a_label_prefix_at_narrow_widths() {
        let views = [
            BgView {
                kind: BgViewKind::Monitor,
                id: "00000001".into(),
                label: "vs watch the build".into(),
                age: Duration::from_secs(12),
                idle: Some(Duration::from_secs(5)),
            },
            BgView {
                kind: BgViewKind::Agent,
                id: "call_0123456789abcdef".into(),
                label: "vs reviewer".into(),
                age: Duration::from_secs(12),
                idle: None,
            },
        ];
        for cols in [30, 40, 44] {
            let lines = bg_list_lines(&views, cols);
            for row in &lines {
                assert!(row.width() <= cols, "{cols}: {row:?}");
            }
            for row in &lines[1..] {
                assert!(row.contains("vs"), "{cols}: no label cell in {row:?}");
            }
        }
        // 80 and 120 keep today's columns: a 16-cell id, the full label.
        let wide = bg_list_lines(&views, 120);
        assert!(wide[2].contains("call_0123456789…"), "{:?}", wide[2]);
    }

    /// chela#1053 M1: zero-width characters that split a secret are gone before any
    /// redactor sees the label, and `bg_label` keeps its own strip as a second layer.
    #[test]
    fn visible_one_line_joins_a_zero_width_split_secret() {
        for split in [
            "sek\u{200B}ritvalue",
            "sek\u{200D}ritvalue",
            "sek\u{2060}ritvalue",
        ] {
            assert_eq!(visible_one_line(split), "sekritvalue", "{split:?}");
            assert_eq!(bg_label(split, 40), "sekritvalue", "{split:?}");
        }
        assert_eq!(visible_one_line("a\u{2028}b"), "a b");
        assert_eq!(
            visible_one_line("ok \u{2764}\u{FE0F}"),
            "ok \u{2764}\u{FE0F}"
        );
        let views = [BgView {
            kind: BgViewKind::Monitor,
            id: "m1".into(),
            label: "poll [REDACTED:K]".into(),
            age: Duration::from_secs(60),
            idle: None,
        }];
        let tray = tray_line(&views, 120).unwrap();
        let list = bg_list_lines(&views, 200).join("\n");
        for text in [&tray, &list] {
            assert!(text.contains("[REDACTED:K]"), "{text}");
            assert!(!text.contains("sekrit"), "{text}");
        }
    }

    // --- chela#1011 UX6: busy hint row ----------------------------------------

    /// chela#1078 M2: a refresh after the queue depth changed records the new depth
    /// (the stdin thread calls it through the queue's change hook).
    #[test]
    fn refresh_records_the_new_queue_depth() {
        let depth = Arc::new(Mutex::new(Some(3)));
        let mut r = hint_renderer(120, &depth);
        r.render_task_status(status());
        assert!(
            r.last_block.iter().any(|l| l.ends_with("⧗ 3 queued")),
            "{:?}",
            r.last_block
        );
        *depth.lock().unwrap() = Some(2);
        r.refresh_status_block();
        assert!(
            r.last_block.iter().any(|l| l.ends_with("⧗ 2 queued")),
            "{:?}",
            r.last_block
        );
    }

    /// chela#1078 M4: once the turn ends (the handle gives `None`), a refresh drops the
    /// hint row.
    #[test]
    fn refresh_drops_the_hint_row_when_the_turn_ends() {
        let depth = Arc::new(Mutex::new(Some(1)));
        let mut r = hint_renderer(120, &depth);
        r.render_task_status(status());
        assert!(r.last_block.iter().any(|l| l.contains("type to queue")));
        *depth.lock().unwrap() = None;
        r.refresh_status_block();
        assert!(
            !r.last_block.iter().any(|l| l.contains("type to queue")),
            "{:?}",
            r.last_block
        );
        assert_eq!(r.status_height, r.block_rows(&r.last_block));
    }

    /// chela#1086 M3: `/status` names the intent nudge only where it was set.
    #[test]
    fn status_names_the_intent_nudge_when_set() {
        let mut r = TextRenderer::with_settings(false, 120);
        assert!(!r.status_lines().iter().any(|l| l.contains("intent nudge")));
        r.set_intent_nudge(true);
        assert_eq!(
            r.status_lines().last().map(String::as_str),
            Some("  Nudge      intent nudge: on")
        );
        r.set_intent_nudge(false);
        assert_eq!(
            r.status_lines().last().map(String::as_str),
            Some("  Nudge      intent nudge: off")
        );
    }

    fn hint_from(depth: &Arc<Mutex<Option<usize>>>) -> InputHintHandle {
        let depth = Arc::clone(depth);
        Arc::new(move || *depth.lock().expect("lock"))
    }

    fn hint_renderer(cols: usize, depth: &Arc<Mutex<Option<usize>>>) -> TextRenderer {
        let mut r = TextRenderer::with_settings(false, cols);
        r.is_tty = true;
        r.set_input_hint_handle(hint_from(depth));
        r
    }

    /// T25r (B25): idle (`None`) adds no row.
    #[test]
    fn idle_hint_adds_no_row() {
        let r = hint_renderer(80, &Arc::new(Mutex::new(None)));
        assert_eq!(
            r.status_block_lines(&status()),
            r.build_task_status_lines(&status())
        );
    }

    /// T26 (B26): a turn running with nothing waiting shows the hint without `⧗`.
    #[test]
    fn busy_hint_without_waiting_lines_has_no_count() {
        let r = hint_renderer(80, &Arc::new(Mutex::new(Some(0))));
        let lines = r.status_block_lines(&status());
        let last = lines.last().unwrap();
        assert!(last.contains("type to queue"), "{last}");
        assert!(!last.contains('⧗'), "{last}");
    }

    /// T26b (AC5): `⧗ N queued` when lines wait, and the row is counted.
    #[test]
    fn busy_hint_shows_the_count_and_is_counted() {
        let mut r = hint_renderer(80, &Arc::new(Mutex::new(Some(3))));
        let base = r.block_rows(&r.build_task_status_lines(&status()));
        r.render_task_status(status());
        assert_eq!(r.status_height, base + 1);
        let lines = r.status_block_lines(&status());
        assert!(lines.last().unwrap().contains("⧗ 3 queued"));
    }

    /// T31 (B31): at 30 columns the hint is one row no wider than the terminal, and the
    /// block's height equals the rows of the lines written.
    #[test]
    fn busy_hint_fits_a_narrow_terminal() {
        let hint = input_hint_line(3, 30);
        assert!(hint.width() <= 30, "{hint}");
        assert!(hint.chars().count() <= 30, "{hint}");
        assert!(!hint.contains('\n'));
        for cols in [8, 20, 30, 200] {
            assert!(input_hint_line(12_345, cols).width() <= cols);
        }
        let mut r = hint_renderer(30, &Arc::new(Mutex::new(Some(3))));
        r.render_task_status(status());
        let lines = r.status_block_lines(&status());
        assert_eq!(r.status_height, r.block_rows(&lines));
    }

    /// T34 (B34): the turn ends while the block is pinned — the refresh drops the row.
    #[test]
    fn refresh_drops_the_hint_when_the_turn_ends() {
        let depth = Arc::new(Mutex::new(Some(1)));
        let mut r = hint_renderer(80, &depth);
        let base = r.block_rows(&r.build_task_status_lines(&status()));
        r.render_task_status(status());
        assert_eq!(r.status_height, base + 1);
        *depth.lock().expect("lock") = None;
        r.refresh_status_block();
        assert_eq!(r.status_height, base);
        assert!(!r
            .status_block_lines(&status())
            .iter()
            .any(|l| l.contains("type to queue")));
    }

    /// A refresh with no block shown draws nothing.
    #[test]
    fn refresh_without_a_pinned_block_draws_nothing() {
        let mut r = hint_renderer(80, &Arc::new(Mutex::new(Some(1))));
        r.refresh_status_block();
        assert_eq!(r.status_height, 0);
    }

    /// T-nontty: no hint row in piped output.
    #[test]
    fn no_hint_when_not_a_tty() {
        let mut r = TextRenderer::with_settings(false, 80);
        r.set_input_hint_handle(hint_from(&Arc::new(Mutex::new(Some(2)))));
        assert_eq!(
            r.status_block_lines(&status()),
            r.build_task_status_lines(&status())
        );
    }

    /// T-panic: a panicking handle gives no row and the renderer keeps working.
    #[test]
    fn a_panicking_hint_handle_gives_no_row() {
        let mut r = TextRenderer::with_settings(false, 80);
        r.is_tty = true;
        r.set_input_hint_handle(Arc::new(|| panic!("queue state poisoned")));
        assert_eq!(
            r.status_block_lines(&status()),
            r.build_task_status_lines(&status())
        );
        r.render_task_status(status());
        r.refresh_status_block();
        assert_eq!(
            r.status_height,
            r.block_rows(&r.build_task_status_lines(&status()))
        );
    }

    /// T20a: control characters and escape sequences never reach the tray or `/bg`.
    #[test]
    fn tray_and_list_strip_control_characters() {
        let views = [view(BgViewKind::Monitor, "ci\x1b[2J\x07\nwatch", 60)];
        let tray = tray_line(&views, 200).expect("tray");
        assert!(!tray.chars().any(char::is_control), "{tray:?}");
        for line in bg_list_lines(&views, 200) {
            assert!(!line.chars().any(char::is_control), "{line:?}");
        }
    }

    /// T20b: a long, CJK or emoji label takes at most 24 columns in the tray.
    #[test]
    fn tray_labels_are_capped() {
        for label in [
            "x".repeat(500),
            "漢字".repeat(100),
            "🦀⚠\u{FE0F}".repeat(80),
        ] {
            let cut = bg_label(&label, TRAY_LABEL_COLS);
            assert!(cut.width() <= TRAY_LABEL_COLS, "{cut}");
            let tray = tray_line(&[agent(&label, 60)], 200).expect("tray");
            assert!(tray.contains(&cut), "{tray}");
            assert!(tray.width() <= 200);
        }
    }

    /// T24: `/bg` lists nothing, a few entries, and caps at 50 rows.
    #[test]
    fn bg_list_rows() {
        assert_eq!(bg_list_lines(&[], 200), ["Background: nothing running"]);
        let three = [
            agent("code-reviewer", 240),
            agent("security-reviewer", 60),
            view(BgViewKind::Monitor, "ci watch", 720),
        ];
        let lines = bg_list_lines(&three, 200);
        assert_eq!(lines.len(), 4);
        assert_eq!(lines[0], "Background (3)");
        assert!(
            lines[1].starts_with("  agent    id-code-reviewer"),
            "{}",
            lines[1]
        );
        assert!(
            lines[3].contains("monitor") && lines[3].ends_with("12m"),
            "{}",
            lines[3]
        );
        let sixty: Vec<BgView> = (0..60).map(|i| agent(&format!("a{i}"), 1)).collect();
        let lines = bg_list_lines(&sixty, 200);
        assert_eq!(lines.len(), 52);
        assert_eq!(lines.last().map(String::as_str), Some("  … +10 more"));
        let mut idle = agent("busy", 300);
        idle.idle = Some(Duration::from_secs(60));
        assert!(bg_list_lines(&[idle], 200)[1].ends_with("5m  idle 1m"));
    }

    /// BUX-1 P1: every `/bg` row fits the renderer width in display cells, columns stay
    /// aligned, and at 120 columns and wider the rows keep their 40-column label field.
    /// chela#463 V22: `/skills` in the text renderer writes what it wrote before its rows
    /// moved to `skill_list_lines`, which a stream-json reply now shares.
    #[test]
    fn skill_list_text_output_is_unchanged() {
        let skill = |name: &str, desc: &str| (name.to_string(), desc.to_string());
        let skills = [
            skill("alpha", "first"),
            skill("beta", &"d".repeat(61)),
            skill("team:gamma", &"e".repeat(60)),
        ];
        let written = |filter: Option<&str>, skills: &[(String, String)]| {
            let mut r = TextRenderer::with_settings(false, 120);
            r.record_lines();
            r.render_skill_list(skills, filter);
            r.recorded_lines().to_vec()
        };
        let row = |name: &str, desc: &str| format!("    /{name:<40} {desc}");
        assert_eq!(
            written(None, &skills),
            [
                String::new(),
                "Available skills (3):".into(),
                "  [core]".into(),
                row("alpha", "first"),
                row("beta", &format!("{}...", "d".repeat(57))),
                String::new(),
                "  [team]".into(),
                row("team:gamma", &"e".repeat(60)),
                String::new(),
                "Type /skills <prefix> to filter.".into(),
            ]
        );
        assert_eq!(
            written(Some("amm"), &skills),
            [
                String::new(),
                "Skills matching \"amm\" (1):".into(),
                "  [team]".into(),
                row("team:gamma", &"e".repeat(60)),
                String::new(),
                "Type /skills <prefix> to filter.".into(),
            ]
        );
        let none = |text: &str| vec![String::new(), "Skills".into(), text.into(), String::new()];
        assert_eq!(
            written(Some("zzz"), &skills),
            none("No skills matching \"zzz\".")
        );
        assert_eq!(written(None, &[]), none("No skills discovered."));
        // The shared rows: empty with the sentence as the title when nothing is listed.
        let plain = &str::to_string;
        assert_eq!(
            skill_list_lines(&skills, Some("zzz"), usize::MAX, plain),
            ("No skills matching \"zzz\".".to_string(), Vec::new(), 0)
        );
        let (title, rows, more) = skill_list_lines(&skills, None, usize::MAX, plain);
        assert_eq!(
            (title.as_str(), rows.len(), more),
            ("Available skills (3):", 6, 0)
        );
        // chela#463 round 1: a reply's limit counts skills (the title still counts them all),
        // and its cleaning is applied to each name and description BEFORE the row is built
        // and cut; the namespace is the one of the name as it is on disk.
        let upper = |text: &str| text.replace(':', ";").to_uppercase();
        let (title, rows, more) = skill_list_lines(&skills, None, 2, &upper);
        assert_eq!((title.as_str(), more), ("Available skills (3):", 1));
        assert_eq!(
            rows,
            [
                "  [CORE]".to_string(),
                row("ALPHA", "FIRST"),
                row("BETA", &format!("{}...", "D".repeat(57)))
            ]
        );
        let (_, rows, more) = skill_list_lines(&skills, Some("a"), 3, &upper);
        assert_eq!(more, 0);
        assert_eq!(
            rows[3..],
            ["", "  [TEAM]", &row("TEAM;GAMMA", &"E".repeat(60))]
        );
        let cut = |text: &str| text.replace(&"d".repeat(61), &format!("{}x", "D".repeat(60)));
        let (_, rows, _) = skill_list_lines(&skills, Some("beta"), 9, &cut);
        assert_eq!(rows[1], row("beta", &format!("{}...", "D".repeat(57))));
    }

    #[test]
    fn bg_list_rows_fit_the_width() {
        let mut idle = agent("rev", 125);
        idle.idle = Some(Duration::from_secs(20));
        let views = vec![
            idle,
            view(BgViewKind::Monitor, "watch [REDACTED:K]", 61),
            agent(&"漢字".repeat(40), 3_700),
        ];
        for cols in [40, 60, 79, 80, 81, 100, 120] {
            let mut r = TextRenderer::with_settings(false, cols);
            r.record_lines();
            let v = views.clone();
            r.set_background_handle(Arc::new(move || v.clone()));
            r.render_bg_list();
            let rows = r.recorded_lines();
            assert_eq!(rows.len(), 4, "{rows:?}");
            for row in rows {
                assert!(
                    row.width() <= cols,
                    "{cols}: {} cells: {row:?}",
                    row.width()
                );
            }
            if cols == 120 {
                let head = format!("  agent    {:<16} {:<40} 2m  idle 20s", "id-rev", "rev");
                assert_eq!(rows[1], head, "the 40-column label field at 120");
            }
        }
    }

    /// Review R1: one re-pin with `label` in the tray adds exactly one row at `cols`, and
    /// the tray text has no more `char`s than columns (rows written == `status_height`).
    fn assert_one_tray_row(label: &str) {
        for cols in [20, 80] {
            let mut r = TextRenderer::with_settings(false, cols);
            r.is_tty = true;
            let views = Arc::new(Mutex::new(vec![view(BgViewKind::Monitor, label, 60)]));
            r.set_background_handle(handle_from(&views));
            let base = r.block_rows(&r.build_task_status_lines(&status()));
            r.render_task_status(status());
            assert_eq!(r.status_height, base + 1, "{cols} cols");
            let tray = tray_line(&views.lock().expect("lock"), cols).expect("tray");
            assert!(tray.chars().count() <= cols, "{cols}: {tray:?}");
        }
    }

    /// T20d: 1000 combining marks (U+0301) cannot inflate `status_height`.
    #[test]
    fn tray_combining_marks_keep_one_row() {
        assert_one_tray_row(&format!("a{}", "\u{301}".repeat(1000)));
    }

    /// T20e: zero-width space and joiner cannot inflate `status_height` either.
    #[test]
    fn tray_zero_width_characters_keep_one_row() {
        assert_one_tray_row(&format!("a{}", "\u{200B}".repeat(1000)));
        assert_one_tray_row("a\u{200D}b");
        assert_eq!(bg_label("a\u{200D}b", TRAY_LABEL_COLS), "ab");
    }

    /// T20f: a label made only of zero-width characters shows as `?`.
    #[test]
    fn tray_label_of_only_zero_width_characters_is_a_question_mark() {
        assert_eq!(
            bg_label("\u{200B}\u{200D}\u{301}\u{FE0F}", TRAY_LABEL_COLS),
            "?"
        );
        let tray = tray_line(&[view(BgViewKind::Agent, "\u{200B}\u{200B}", 60)], 80);
        assert_eq!(tray.as_deref(), Some("⧗ 1 agent (? 1m) · /bg"));
        assert_eq!(bg_label("⚠\u{FE0F} ci", TRAY_LABEL_COLS), "⚠\u{FE0F} ci");
    }
}

/// chela#1078 F1 / chela#1345: stdin-thread notes against a pinned block, on a fake
/// terminal that applies the cursor-up, clear and carriage-return escapes.
#[cfg(test)]
mod note_tests {
    use super::*;

    /// The visible screen after `bytes`: `\x1b[NF` / `\x1b[NA` go up, `\x1b[J` clears to
    /// the end, `\x1b[2K` clears the row, `\x1b[NC` goes right, colours are dropped.
    pub(super) fn screen(bytes: &[u8]) -> Vec<String> {
        let text = String::from_utf8_lossy(bytes);
        let mut rows: Vec<Vec<char>> = vec![Vec::new()];
        let (mut row, mut col) = (0usize, 0usize);
        let mut chars = text.chars().peekable();
        while let Some(c) = chars.next() {
            match c {
                '\x1b' if chars.peek() == Some(&'[') => {
                    chars.next();
                    let mut arg = String::new();
                    let fin = loop {
                        match chars.next() {
                            Some(c) if c.is_ascii_digit() || c == ';' => arg.push(c),
                            other => break other,
                        }
                    };
                    let n = arg.parse::<usize>().unwrap_or(1);
                    match fin {
                        Some('F') => (row, col) = (row.saturating_sub(n), 0),
                        Some('A') => row = row.saturating_sub(n),
                        Some('C') => col += n,
                        Some('J') => {
                            rows.truncate(row + 1);
                            rows[row].truncate(col);
                        }
                        Some('K') => rows[row].clear(),
                        _ => {}
                    }
                }
                '\r' => col = 0,
                '\n' => (row, col) = (row + 1, 0),
                c => {
                    let line = &mut rows[row];
                    line.resize(line.len().max(col), ' ');
                    if col < line.len() {
                        line[col] = c;
                    } else {
                        line.push(c);
                    }
                    col += 1;
                }
            }
            if rows.len() <= row {
                rows.resize(row + 1, Vec::new());
            }
        }
        rows.iter()
            .map(|r| r.iter().collect::<String>().trim_end().to_string())
            .collect()
    }

    fn status() -> TaskStatus {
        TaskStatus {
            label: "F1 queue".to_string(),
            phase: "planning".to_string(),
            phase_step: None,
            phase_total: None,
            acs: vec![("ac1".to_string(), "drain".to_string(), AcMark::Pending)],
        }
    }

    /// A pinned TTY block with the busy hint row, its depth set through the result.
    type Pinned = (TextRenderer, Arc<Mutex<Vec<u8>>>, Arc<Mutex<Option<usize>>>);

    fn pinned() -> Pinned {
        let tty = Arc::new(Mutex::new(Vec::new()));
        let depth = Arc::new(Mutex::new(Some(0usize)));
        let mut r = TextRenderer::with_settings(false, 80);
        r.is_tty = true;
        r.tty = Some(Arc::clone(&tty));
        let d = Arc::clone(&depth);
        r.set_input_hint_handle(Arc::new(move || *d.lock().expect("depth")));
        r.render_task_status(status());
        (r, tty, depth)
    }

    fn headers(rows: &[String]) -> usize {
        rows.iter().filter(|r| r.starts_with("► F1 queue")).count()
    }

    /// The stdin thread echoes `text` and its Enter at the idle prompt and marks it left,
    /// lock-free, through the real hook path ([`note_shared`] with `None`).
    fn typed(r: &TextRenderer, tty: &Arc<Mutex<Vec<u8>>>, text: &str) {
        tty.lock()
            .expect("tty")
            .extend_from_slice(format!("{text}\n").as_bytes());
        let unused = Mutex::new(TextRenderer::with_settings(false, 80));
        assert!(note_shared(&unused, &r.prompt_left_handle(), None));
    }

    /// No header pinned twice in a row, and the last row below the block is the cursor's.
    fn assert_one_pinned_block(rows: &[String]) {
        let pin = |r: &String| r.starts_with("► F1 queue");
        assert!(
            !rows.windows(2).any(|w| pin(&w[0]) && pin(&w[1])),
            "{rows:#?}"
        );
        let last = rows.iter().rposition(pin).expect("a header");
        assert!(rows[last..].iter().skip(1).all(|r| !pin(r)), "{rows:#?}");
    }

    /// The rows between the last `from` row and the first later `to` row.
    fn between<'a>(rows: &'a [String], from: &str, to: &str) -> &'a [String] {
        let a = rows.iter().rposition(|r| r.starts_with(from)).expect(from);
        let b = a + rows[a..].iter().position(|r| r.starts_with(to)).expect(to);
        &rows[a + 1..b]
    }

    /// An idle prompt below the pinned block.
    fn idle() -> Pinned {
        let (mut r, tty, depth) = pinned();
        r.render_turn_start(1);
        r.render_prompt_block();
        (r, tty, depth)
    }

    /// chela#1345 r4: a line typed while the renderer is busy (its lock held, as by a
    /// redraw) is not dropped: the mark needs no lock, and the next write pins the block
    /// below the line instead of lifting the line away.
    #[test]
    fn line_typed_while_the_renderer_is_busy_is_repinned_below_it() {
        let (r, tty, _) = idle();
        let left = r.prompt_left_handle();
        let shared = Mutex::new(r);
        {
            let _busy = shared.lock().expect("renderer");
            tty.lock().expect("tty").extend_from_slice(b"a\n");
            let started = Instant::now();
            assert!(note_shared(&shared, &left, None), "marked though busy");
            assert!(
                started.elapsed() < Duration::from_millis(50),
                "no lock wait"
            );
        }
        let mut r = shared.into_inner().expect("renderer");
        r.render_turn_start(2);
        r.write_line("● reply");
        let rows = screen(&tty.lock().expect("tty"));
        assert!(rows.iter().any(|r| r == "❯ a"), "{rows:#?}");
        assert!(between(&rows, "❯ a", "● reply").is_empty(), "{rows:#?}");
        assert_eq!(
            headers(&rows),
            2,
            "history above the prompt + pinned: {rows:#?}"
        );
        assert_one_pinned_block(&rows);
    }

    /// chela#1345 r4: two lines pasted at the idle prompt (two marks before the renderer
    /// runs) pin the block once, below both — no header copy between them.
    #[test]
    fn two_lines_pasted_at_the_idle_prompt_pin_once_below_both() {
        let (mut r, tty, depth) = idle();
        typed(&r, &tty, "a");
        typed(&r, &tty, "b");
        *depth.lock().expect("depth") = Some(1);
        r.render_turn_start(2);
        r.write_note("chela: queued (1): b");
        r.write_line("● reply");
        let rows = screen(&tty.lock().expect("tty"));
        assert_eq!(between(&rows, "❯ a", "chela: queued"), ["b"], "{rows:#?}");
        assert_eq!(
            headers(&rows),
            2,
            "history above the prompt + pinned: {rows:#?}"
        );
        assert_one_pinned_block(&rows);
    }

    /// chela#1345 r4: a mark is taken once — a second write with no new echo does not pin
    /// the block anew (it lifts it), and a mark with no block pinned is dropped, not
    /// carried into the next block.
    #[test]
    fn prompt_left_is_taken_once_and_only_for_a_pinned_block() {
        let (mut r, tty, _) = idle();
        typed(&r, &tty, "a");
        r.write_line("● one");
        r.write_line("● two");
        let rows = screen(&tty.lock().expect("tty"));
        assert_eq!(
            between(&rows, "❯ a", "► F1 queue"),
            ["● one", "● two"],
            "{rows:#?}"
        );
        assert_eq!(headers(&rows), 2, "{rows:#?}");
        r.clear_task_status();
        r.prompt_left_handle().store(true, Ordering::SeqCst);
        r.write_line("● three");
        r.render_task_status(status());
        let rows = screen(&tty.lock().expect("tty"));
        assert_eq!(
            between(&rows, "● three", "► F1 queue"),
            [] as [&str; 0],
            "{rows:#?}"
        );
        r.write_line("● four");
        let rows = screen(&tty.lock().expect("tty"));
        assert_eq!(
            between(&rows, "● three", "► F1 queue"),
            ["● four"],
            "{rows:#?}"
        );
    }

    /// chela#1345 r4: the race with the turn start — the turn's block is already re-pinned
    /// below `a` when `b` is echoed; the next note pins below `b`, nothing is lifted away.
    #[test]
    fn line_echoed_as_the_turn_starts_is_not_lifted_away() {
        let (mut r, tty, depth) = idle();
        typed(&r, &tty, "a");
        r.render_turn_start(2);
        let mut next = status();
        next.phase = "executing".to_string();
        r.render_task_status(next);
        typed(&r, &tty, "b");
        *depth.lock().expect("depth") = Some(1);
        r.write_note("chela: queued (1): b");
        r.write_line("● reply");
        let rows = screen(&tty.lock().expect("tty"));
        let at = |t: &str| rows.iter().position(|r| r == t);
        assert!(at("❯ a") < at("b") && at("b").is_some(), "{rows:#?}");
        assert!(between(&rows, "b", "chela: queued").is_empty(), "{rows:#?}");
        assert!(
            between(&rows, "chela: queued", "● reply").is_empty(),
            "{rows:#?}"
        );
        assert_one_pinned_block(&rows);
    }

    /// The renderer-busy fallback: a note refused by a held lock returns `false` (the
    /// caller prints it), after a bounded wait.
    #[test]
    fn note_on_a_busy_renderer_is_refused_in_bounded_time() {
        let (r, _tty, _) = pinned();
        let left = r.prompt_left_handle();
        let shared = Mutex::new(r);
        let _busy = shared.lock().expect("renderer");
        let started = Instant::now();
        assert!(!note_shared(&shared, &left, Some("chela: queued (1): x")));
        assert!(started.elapsed() < Duration::from_secs(1), "bounded");
    }

    /// F1: `second` then `third` queued (hook re-pin, then the ack) leave one header.
    #[test]
    fn queued_notes_keep_one_pinned_header() {
        let (mut r, tty, depth) = pinned();
        for (n, text) in [(1, "second"), (2, "third")] {
            *depth.lock().expect("depth") = Some(n);
            r.refresh_status_block();
            r.write_note(&format!("chela: queued ({n}): {text}"));
        }
        let rows = screen(&tty.lock().expect("tty"));
        assert_eq!(headers(&rows), 1, "{rows:#?}");
        assert!(rows.iter().any(|r| r.ends_with("⧗ 2 queued")), "{rows:#?}");
        for ack in ["chela: queued (1): second", "chela: queued (2): third"] {
            assert!(rows.iter().any(|r| r == ack), "{ack}: {rows:#?}");
        }
    }

    /// F4: a note written while the block is pinned stays visible, above the block,
    /// after the next re-pins (hint refresh, an output line, a new snapshot).
    #[test]
    fn note_stays_visible_after_the_next_repin() {
        let (mut r, tty, depth) = pinned();
        r.write_note("chela: STOP received — cancelling turn");
        *depth.lock().expect("depth") = Some(1);
        r.refresh_status_block();
        r.write_line("⎿ interrupted");
        let mut next = status();
        next.phase = "executing".to_string();
        r.render_task_status(next);
        let rows = screen(&tty.lock().expect("tty"));
        let note = rows
            .iter()
            .position(|r| r.starts_with("chela: STOP received"));
        let header = rows.iter().position(|r| r.starts_with("► F1 queue"));
        assert_eq!(headers(&rows), 1, "{rows:#?}");
        assert!(note.is_some() && note < header, "{rows:#?}");
        assert_eq!(rows.last().map(String::as_str), Some(""), "{rows:#?}");
    }

    /// chela#1345: a paste-warning note routed through the real hook (`note_shared`)
    /// stays visible above the block after the next re-pin and is never on the spinner row.
    #[test]
    fn routed_paste_warning_stays_visible_after_the_next_repin() {
        let (mut r, tty, depth) = pinned();
        r.start_spinner("Thinking");
        let left = r.prompt_left_handle();
        let shared = Mutex::new(r);
        assert!(note_shared(
            &shared,
            &left,
            Some("chela: paste end marker not seen after 2s; press Enter to resume (input until then is discarded)")
        ));
        let mut r = shared.into_inner().expect("renderer");
        *depth.lock().expect("depth") = Some(1);
        r.refresh_status_block();
        let rows = screen(&tty.lock().expect("tty"));
        let note = rows
            .iter()
            .position(|row| row.starts_with("chela: paste end marker not seen"));
        let header = rows.iter().position(|row| row.starts_with("► F1 queue"));
        assert_eq!(headers(&rows), 1, "{rows:#?}");
        assert!(note.is_some() && note < header, "{rows:#?}");
        assert!(
            !rows
                .iter()
                .any(|row| { row.contains("paste end marker") && row.contains("Thinking") }),
            "the note shared the spinner row: {rows:#?}"
        );
    }

    /// F4: a block pinned above the idle prompt; the user's line (it leaves the prompt),
    /// then the next turn's
    /// queued and STOP notes. Nothing typed or printed at the prompt is lifted away.
    #[test]
    fn next_turn_pins_below_the_prompt_and_the_typed_line() {
        let (mut r, tty, depth) = pinned();
        r.render_turn_start(1);
        r.render_prompt_block();
        for (text, note) in [("/queue", Some("chela: queue empty")), ("a", None)] {
            typed(&r, &tty, text);
            if let Some(note) = note {
                r.write_note(note);
            }
        }
        *depth.lock().expect("depth") = Some(1);
        r.render_turn_start(2);
        r.refresh_status_block();
        r.write_note("chela: queued (1): b");
        r.write_note("chela: STOP received — cancelling turn");
        r.write_line("! Turn 2");
        r.stop_spinner();
        let rows = screen(&tty.lock().expect("tty"));
        let at = |t: &str| rows.iter().position(|r| r.starts_with(t));
        let order = [
            "❯ /queue",
            "chela: queue empty",
            "a",
            "chela: queued (1): b",
        ];
        let order = [&order[..], &["chela: STOP", "! Turn 2", "► F1 queue"]].concat();
        let seen: Vec<_> = order
            .iter()
            .map(|t| rows.iter().rposition(|r| r.starts_with(t)))
            .collect();
        assert!(seen.iter().all(Option::is_some), "{order:?}: {rows:#?}");
        assert!(seen.windows(2).all(|w| w[0] < w[1]), "{order:?}: {rows:#?}");
        assert!(at("a").is_some(), "{rows:#?}");
        let pin = |r: &String| r.starts_with("► F1 queue");
        assert!(
            !rows.windows(2).any(|w| pin(&w[0]) && pin(&w[1])),
            "{rows:#?}"
        );
    }

    /// Off a TTY a note is a plain stderr line and the printed block is untouched.
    #[test]
    fn note_off_a_tty_is_one_plain_line() {
        let (mut r, tty, _) = pinned();
        r.is_tty = false;
        let height = r.status_height;
        tty.lock().expect("tty").clear();
        r.write_note("chela: queued (1): x");
        assert_eq!(&*tty.lock().expect("tty"), b"chela: queued (1): x\n");
        assert_eq!(r.status_height, height);
    }
}

/// BUX-1 §5: golden screens of the plain text renderer at 80 and 120 columns. Each
/// golden is the exact text a terminal shows (rows right-trimmed); the files are the
/// spec, reviewed by eye. `CHELA_UPDATE_GOLDEN=1` rewrites them.
#[cfg(test)]
mod bux_goldens {
    use super::*;

    /// Byte-exact compare against `tests/golden/bux/<name>`, rows right-trimmed.
    fn assert_golden(name: &str, actual: &str) {
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("tests/golden/bux")
            .join(name);
        let mut rows: Vec<&str> = actual.lines().map(str::trim_end).collect();
        rows.push("");
        let actual = rows.join("\n");
        if std::env::var_os("CHELA_UPDATE_GOLDEN").is_some_and(|v| v == "1") {
            std::fs::create_dir_all(path.parent().expect("dir")).expect("golden dir");
            std::fs::write(&path, &actual).expect("write golden");
            return;
        }
        let expected = std::fs::read_to_string(&path).unwrap_or_else(|e| {
            panic!(
                "golden {}: {e} (CHELA_UPDATE_GOLDEN=1 writes it)",
                path.display()
            )
        });
        if expected != actual {
            let (e, a): (Vec<&str>, Vec<&str>) =
                (expected.lines().collect(), actual.lines().collect());
            let at = (0..e.len().max(a.len()))
                .find(|&i| e.get(i) != a.get(i))
                .unwrap_or(0);
            panic!(
                "golden {name} differs at line {}:\n  expected: {:?}\n  actual:   {:?}\n(CHELA_UPDATE_GOLDEN=1 rewrites it)",
                at + 1,
                e.get(at),
                a.get(at)
            );
        }
    }

    const SIZES: [(usize, usize); 2] = [(80, 24), (120, 40)];

    /// BUX-1 P1: every row of every BUX golden in the workspace (`crates/*/tests/golden/
    /// bux/<screen>.<W>x<H>.txt`) is at most W display cells, so no golden can lock in
    /// an overflowing row.
    #[test]
    fn every_golden_row_fits_its_width() {
        let crates = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("..");
        let mut files = 0;
        let mut dirs = std::collections::BTreeSet::new();
        let mut wide = Vec::new();
        for krate in std::fs::read_dir(&crates).expect("crates dir").flatten() {
            let dir = krate.path().join("tests/golden/bux");
            let Ok(entries) = std::fs::read_dir(&dir) else {
                continue;
            };
            for path in entries.flatten().map(|e| e.path()) {
                let name = path.file_name().and_then(|n| n.to_str()).unwrap_or("");
                let Some(cols) = name
                    .strip_suffix(".txt")
                    .and_then(|n| n.rsplit_once('.'))
                    .and_then(|(_, size)| size.split_once('x'))
                    .and_then(|(w, _)| w.parse::<usize>().ok())
                else {
                    continue;
                };
                files += 1;
                dirs.insert(dir.clone());
                let text = std::fs::read_to_string(&path).expect("golden");
                for (n, row) in text.lines().enumerate() {
                    if row.width() > cols {
                        wide.push(format!("{name}:{}: {} cells > {cols}", n + 1, row.width()));
                    }
                }
            }
        }
        assert!(
            dirs.len() >= 3 && files >= 70,
            "found {files} goldens in {dirs:?}"
        );
        assert!(
            wide.is_empty(),
            "rows wider than their golden's W:\n{}",
            wide.join("\n")
        );
    }

    /// Status timers pinned: the turn started 90 s ago (`1m` for the next 30 s) and the
    /// step clock is frozen, so the header never depends on how fast the test runs.
    fn renderer(cols: usize) -> TextRenderer {
        let mut r = TextRenderer::with_settings(false, cols);
        // Raw `io::stdout()` bypasses libtest's capture and floods the CI log (the run-summary
        // sweep alone wrote ~77k lines); the fake tty swallows the bytes, goldens use
        // `record_lines`.
        r.tty = Some(Arc::new(Mutex::new(Vec::new())));
        r.record_lines();
        r.render_turn_start(1);
        r.turn_start = Instant::now().checked_sub(Duration::from_secs(90));
        r.status_clock = Some(Instant::now());
        r
    }

    fn status() -> TaskStatus {
        TaskStatus {
            label: "Fix parser".to_string(),
            phase: "executing".to_string(),
            phase_step: Some(3),
            phase_total: Some(7),
            acs: vec![("ac1".to_string(), "desc".to_string(), AcMark::Pending)],
        }
    }

    /// G-T1: a collapsed tool run, closed by assistant text.
    #[test]
    fn g_t1_collapsed_tool_run() {
        for (w, h) in SIZES {
            let mut r = renderer(w);
            for i in 1..=4 {
                r.call_t("bash", &format!(r#"{{"command":"ls dir{i}"}}"#));
                r.result_t(
                    &"x".repeat(300 * i),
                    false,
                    Duration::from_millis(100 * i as u64),
                );
            }
            r.render_message("Listed the four directories.");
            assert_golden(
                &format!("tool-run.{w}x{h}.txt"),
                &r.recorded_lines().join("\n"),
            );
        }
    }

    /// G-T2 (chela#1045): a hidden call's error after its run closed gets its own line;
    /// the reason is the first line of `shown`.
    #[test]
    fn g_t2_collapsed_call_late_error() {
        for (w, h) in SIZES {
            let mut r = renderer(w);
            for i in 1..=4 {
                r.call_t("bash", &format!(r#"{{"command":"ls d{i}"}}"#));
            }
            r.result_t("ok", false, Duration::from_millis(100));
            r.render_message("Reading the files.");
            r.result_t("ok", false, Duration::from_millis(100));
            r.result_t("ok", false, Duration::from_millis(100));
            let output = "raw output must not be the reason";
            r.render_tool_result_shown(
                "c4",
                output,
                "No such file or directory\nmore",
                true,
                Duration::from_millis(100),
            );
            let text = r.recorded_lines().join("\n");
            assert!(text.contains("\"No such file or directory\""), "{text}");
            assert!(
                !text.contains("raw output"),
                "the reason comes from shown: {text}"
            );
            assert_golden(&format!("late-error.{w}x{h}.txt"), &text);
        }
    }

    /// G-T4 (chela#1053 M1/M2): tray and `/bg` with a redacted monitor label, then the
    /// same with a panicking handle. The block height always matches its rows.
    #[test]
    fn g_t4_tray_and_bg_list() {
        for (w, h) in SIZES {
            let views = vec![
                BgView {
                    kind: BgViewKind::Agent,
                    id: "call_7".into(),
                    label: "rev".into(),
                    age: Duration::from_secs(125),
                    idle: Some(Duration::from_secs(20)),
                },
                BgView {
                    kind: BgViewKind::Monitor,
                    id: "mon-1".into(),
                    label: "watch [REDACTED:K]".into(),
                    age: Duration::from_secs(61),
                    idle: None,
                },
            ];
            let mut r = renderer(w);
            r.is_tty = true;
            r.set_background_handle(Arc::new(move || views.clone()));
            r.render_task_status(status());
            assert_eq!(r.status_height, r.block_rows(&r.last_block));
            let mut screen = r.last_block.clone();
            r.render_bg_list();
            screen.extend(r.recorded_lines().iter().cloned());
            r.set_background_handle(Arc::new(|| panic!("poisoned")));
            r.refresh_status_block();
            assert_eq!(r.status_height, r.block_rows(&r.last_block));
            screen.extend(r.last_block.iter().cloned());
            r.render_bg_list();
            screen.push(r.recorded_lines().last().cloned().unwrap_or_default());
            let text = screen.join("\n");
            assert!(!text.contains("sekrit"), "{text}");
            assert_golden(&format!("tray-bg.{w}x{h}.txt"), &text);
        }
    }

    fn lines(lines: &[&str], more: usize) -> Preview {
        Preview::Lines {
            lines: lines.iter().map(|l| (*l).to_string()).collect(),
            more,
        }
    }

    fn shown(status: ResultStatus, preview: Preview) -> ToolDisplay {
        ToolDisplay {
            status,
            preview,
            milestone: None,
        }
    }

    /// One printed call and its result with a display.
    fn printed(
        r: &mut TextRenderer,
        id: &str,
        name: &str,
        input: &str,
        out: &str,
        d: &ToolDisplay,
    ) {
        r.render_tool_call(id, name, input);
        r.render_tool_result_display(id, out, "", false, Duration::from_millis(100), Some(d));
    }

    /// The G3-T1 screen: bash `cat five.txt` with 5 lines, read_file, a 300-char MCP line.
    fn preview_ok_screen(w: usize) -> TextRenderer {
        let mut r = renderer(w);
        let five = "line-1\nline-2\nline-3\nline-4\nline-5\n";
        let bash = shown(
            ResultStatus::Clean,
            lines(&["line-1", "line-2", "line-3"], 2),
        );
        printed(
            &mut r,
            "c1",
            "bash",
            r#"{"command":"cat five.txt"}"#,
            five,
            &bash,
        );
        let notes = shown(ResultStatus::Clean, lines(&["notes"], 0));
        printed(
            &mut r,
            "c2",
            "read_file",
            r#"{"path":"notes.txt"}"#,
            "notes\n",
            &notes,
        );
        let long = "m".repeat(300);
        let mcp = shown(ResultStatus::Clean, lines(&[&long], 0));
        printed(&mut r, "c3", "mcp__srv__get", "{}", &long, &mcp);
        r
    }

    /// chela#394: a time limit has its own fixed label and counts as a failure.
    #[test]
    fn result_status_timeout_label_and_failure() {
        assert_eq!(ResultStatus::Timeout.label().as_deref(), Some("timed out"));
        assert!(ResultStatus::Timeout.failed());
        assert!(!ResultStatus::Timeout.unknown());
        assert_eq!(
            fit_run_reason("timed out: some long reason", 12).as_deref(),
            Some("timed out:…")
        );
    }

    /// The G3-T2 screen: exit 3 (stderr first; the text says `exit 99`), signal 9, interrupted.
    fn preview_failed_screen(w: usize) -> TextRenderer {
        let mut r = renderer(w);
        let exit = shown(ResultStatus::Exit(3), lines(&["boom", "out", "exit 99"], 0));
        let cmd = r#"{"command":"echo out; echo boom >&2; exit 3"}"#;
        printed(&mut r, "c1", "bash", cmd, "out\nboom\nexit 99\n", &exit);
        let signal = shown(ResultStatus::Signal(9), lines(&[], 0));
        printed(&mut r, "c2", "read_file", r#"{"path":"a"}"#, "", &signal);
        let stop = shown(ResultStatus::Interrupted, lines(&["partial"], 0));
        printed(
            &mut r,
            "c3",
            "bash",
            r#"{"command":"sleep 9"}"#,
            "partial",
            &stop,
        );
        r
    }

    /// The G3-T3 screen: an incomplete capture, then a clean source over the preview cap.
    fn preview_unavailable_screen(w: usize) -> TextRenderer {
        let mut r = renderer(w);
        let limit = shown(ResultStatus::OutputLimit, Preview::Unavailable);
        printed(
            &mut r,
            "c1",
            "bash",
            r#"{"command":"yes"}"#,
            "y\ny\n",
            &limit,
        );
        let big = shown(ResultStatus::Clean, Preview::Unavailable);
        printed(
            &mut r,
            "c2",
            "read_file",
            r#"{"path":"big.txt"}"#,
            "b",
            &big,
        );
        r
    }

    /// The G3-T5 screens: a hidden bash that exits 2, after its run closed and inside it.
    fn late_error_exit_screen(w: usize) -> TextRenderer {
        let failed = shown(ResultStatus::Exit(2), lines(&["boom"], 0));
        let ok = shown(ResultStatus::Clean, lines(&[], 0));
        let ms = Duration::from_millis(100);
        let mut r = renderer(w);
        for i in 1..=5 {
            r.render_tool_call(
                &format!("c{i}"),
                "bash",
                &format!(r#"{{"command":"ls d{i}"}}"#),
            );
        }
        r.render_tool_result_display("c1", "", "", false, ms, Some(&ok));
        r.render_message("Reading the files.");
        for i in 2..=5 {
            let d = if i == 5 { &failed } else { &ok };
            r.render_tool_result_display(&format!("c{i}"), "", "", false, ms, Some(d));
        }
        for i in 6..=10 {
            r.render_tool_call(
                &format!("c{i}"),
                "bash",
                &format!(r#"{{"command":"ls e{i}"}}"#),
            );
        }
        for i in 6..=10 {
            let d = if i == 10 { &failed } else { &ok };
            r.render_tool_result_display(&format!("c{i}"), "", "", false, ms, Some(d));
        }
        r.render_message("Done.");
        r
    }

    /// G3-T1 (chela#1142): preview rows under bash, read_file and an MCP result; a long
    /// line is cut with `…`; every row fits.
    #[test]
    fn g3_t1_preview_ok() {
        for (w, h) in SIZES {
            let r = preview_ok_screen(w);
            let text = r.recorded_lines().join("\n");
            for row in [
                "│     line-1",
                "│     line-3",
                "│     +2 lines",
                "│     notes",
            ] {
                assert!(text.lines().any(|l| l == row), "{row}: {text}");
            }
            assert!(text.contains("│  └─ ✓ five.txt (35 chars) 0.1s"), "{text}");
            assert!(!text.contains("line-4"), "{text}");
            assert!(text
                .lines()
                .any(|l| l.starts_with("│     mmm") && l.ends_with('…')));
            assert!(text.lines().all(|l| l.width() <= w), "{text}");
            assert_golden(&format!("preview-ok.{w}x{h}.txt"), &text);
        }
    }

    /// G3-T2 (chela#1142, #1114 item 3): the failed label comes from the typed status, not
    /// the text; stderr is the first preview row.
    #[test]
    fn g3_t2_preview_failed() {
        for (w, h) in SIZES {
            let r = preview_failed_screen(w);
            let text = r.recorded_lines().join("\n");
            let rows: Vec<&str> = text.lines().collect();
            let at = rows
                .iter()
                .position(|l| l.starts_with("│  └─ ✗ exit 3 ("))
                .expect(&text);
            assert_eq!(&rows[at + 1..at + 3], ["│     boom", "│     out"]);
            assert!(!text.contains("✗ exit 99"), "{text}");
            assert!(text.contains("│  └─ ✗ signal 9 (0 chars) 0.1s"), "{text}");
            assert!(
                text.contains("│  └─ ✗ interrupted (7 chars) 0.1s"),
                "{text}"
            );
            assert_golden(&format!("preview-failed.{w}x{h}.txt"), &text);
        }
    }

    /// G3-T3 (chela#1142): an unknown outcome is `!` plus its label; an unknown source
    /// shows the fixed `(details unavailable)` row.
    #[test]
    fn g3_t3_preview_unavailable() {
        for (w, h) in SIZES {
            let r = preview_unavailable_screen(w);
            let text = r.recorded_lines().join("\n");
            assert!(
                text.contains("│  └─ ! output limit (4 chars) 0.1s"),
                "{text}"
            );
            assert!(text.contains("│  └─ ✓ (1 chars) 0.1s"), "{text}");
            let unavailable = text
                .lines()
                .filter(|l| *l == "│     (details unavailable)")
                .count();
            assert_eq!(unavailable, 2, "{text}");
            assert_golden(&format!("preview-unavailable.{w}x{h}.txt"), &text);
        }
    }

    /// G3-T5 (#1114 item 3): a hidden bash exiting 2 after its run closed gets a late row
    /// (one row at 80); inside an open run it counts as an error with its reason.
    #[test]
    fn g3_t5_late_error_exit() {
        for (w, h) in SIZES {
            let r = late_error_exit_screen(w);
            let text = r.recorded_lines().join("\n");
            assert!(
                text.lines()
                    .any(|l| l == "├─ bash: a collapsed call failed ✗ exit 2 \"boom\""),
                "{text}"
            );
            assert!(
                text.lines().any(
                    |l| l == "├─ bash: +3 more calls (0.0KB, 0.3s, 1 error) ✗ \"exit 2: boom\""
                ),
                "{text}"
            );
            assert_golden(&format!("late-error-exit.{w}x{h}.txt"), &text);
        }
    }

    /// PR #1353 r5 (#1114 item 3): a hidden bash whose outcome is unknown (`!`: output
    /// limit, read error, reap failed, status unknown) is not counted as a success in its
    /// run's summary; it is marked `!`, as its uncollapsed row is.
    #[test]
    fn collapsed_unknown_outcome_is_not_ok() {
        let ms = Duration::from_millis(100);
        let ok = shown(ResultStatus::Clean, lines(&[], 0));
        for status in [
            ResultStatus::OutputLimit,
            ResultStatus::ReadError,
            ResultStatus::ReapFailed,
            ResultStatus::Unknown,
        ] {
            let odd = shown(status, Preview::Unavailable);
            let mut r = renderer(120);
            for i in 1..=4 {
                r.render_tool_call(
                    &format!("c{i}"),
                    "bash",
                    &format!(r#"{{"command":"ls {i}"}}"#),
                );
            }
            for i in 1..=4 {
                let d = if i == 4 { &odd } else { &ok };
                r.render_tool_result_display(&format!("c{i}"), "", "", false, ms, Some(d));
            }
            r.render_message("Done.");
            let text = r.recorded_lines().join("\n");
            assert!(
                text.lines()
                    .any(|l| l == "├─ bash: +2 more calls (0.0KB, 0.2s, 1 unknown) !"),
                "{status:?}: {text}"
            );
            // The same calls, identical, close as `[×N, no change] · 1 unknown !`.
            let mut r = renderer(120);
            for i in 1..=3 {
                r.render_tool_call(&format!("c{i}"), "bash", r#"{"command":"ls"}"#);
            }
            for i in 1..=3 {
                let d = if i == 3 { &odd } else { &ok };
                r.render_tool_result_display(&format!("c{i}"), "", "", false, ms, Some(d));
            }
            r.render_message("Done.");
            let text = r.recorded_lines().join("\n");
            assert!(
                text.contains("no change] · 1 unknown !"),
                "{status:?}: {text}"
            );
            // Round-6 review S1: with an error too, both counts show, the error first.
            let failed = shown(ResultStatus::Exit(2), lines(&["boom"], 0));
            let r = run_screen(120, "bash", true, [&failed, &odd]);
            let text = r.recorded_lines().join("\n");
            assert!(
                text.contains("[×3, no change] · 1 error ✗ · 1 unknown !"),
                "{status:?}: {text}"
            );
            // B3: a late unknown result for a run already closed gets its own `!` line.
            let mut r = renderer(80);
            for i in 1..=4 {
                let input = format!(r#"{{"command":"ls {i}"}}"#);
                r.render_tool_call(&format!("c{i}"), "bash", &input);
            }
            for i in 1..=3 {
                r.render_tool_result_display(&format!("c{i}"), "", "", false, ms, Some(&ok));
            }
            r.render_tool_call("c5", "read_file", r#"{"path":"notes.txt"}"#);
            r.render_tool_result_display("c4", "", "", false, ms, Some(&odd));
            let label = status.label().unwrap_or_default();
            let want = format!("├─ bash: a collapsed call ! {label}");
            assert!(
                r.recorded_lines().contains(&want),
                "{status:?}: {:?}",
                r.recorded_lines()
            );
        }
    }

    /// A run of `bash`-like calls closed by text: three identical calls (two hidden), or
    /// four differing ones (two hidden). The last two results are `odd`; the rest are ok.
    /// The command is the tester's B2 fixture.
    fn run_screen(w: usize, name: &str, identical: bool, odd: [&ToolDisplay; 2]) -> TextRenderer {
        let ms = Duration::from_millis(100);
        let ok = shown(ResultStatus::Clean, lines(&[], 0));
        let cmd = "if test -e flag; then yes aaaaaaaaaaaaaaaaaaaa | head -c 11000000; else touch flag; fi";
        let n = if identical { 3 } else { 4 };
        let mut r = renderer(w);
        for i in 1..=n {
            let cmd = if identical {
                cmd.to_string()
            } else {
                format!("{i}{cmd}")
            };
            let input = serde_json::json!({ "command": cmd }).to_string();
            r.render_tool_call(&format!("c{i}"), name, &input);
        }
        for i in 1..=n {
            let d = if i > n - 2 { odd[i + 1 - n] } else { &ok };
            r.render_tool_result_display(&format!("c{i}"), "", "", false, ms, Some(d));
        }
        r.render_message("Done.");
        r
    }

    /// chela#366: a renderer with the fake terminal installed starts no spinner thread, at
    /// any call. The thread draws on the process's real stdout and ticks every 100 ms, so
    /// the width sweeps, which build thousands of renderers, flooded the shared stdout and
    /// waited on a tick at every call under the threaded runner.
    #[test]
    fn fake_terminal_renderers_start_no_spinner_thread() {
        let mut r = renderer(80);
        assert!(r.spinner_handle.is_none(), "turn start");
        r.render_tool_call("c1", "bash", r#"{"command":"ls"}"#);
        assert!(r.spinner_handle.is_none(), "tool call");
        let ok = shown(ResultStatus::Clean, lines(&[], 0));
        r.render_tool_result_display("c1", "", "", false, Duration::from_millis(5), Some(&ok));
        assert!(r.spinner_handle.is_none(), "tool result");
    }

    /// G3-T6 (PR #1353 r6, tester r5 B2): the run summary rows, every form, from the
    /// tester's fixture, pinned as goldens (so the golden width guard checks them too).
    #[test]
    fn g3_t6_run_summary_forms() {
        let ok = shown(ResultStatus::Clean, lines(&[], 0));
        let failed = shown(ResultStatus::Exit(2), lines(&["boom"], 0));
        let cap = shown(ResultStatus::OutputLimit, Preview::Unavailable);
        let cases = [[&ok, &ok], [&ok, &failed], [&cap, &cap], [&failed, &cap]];
        for (w, h) in SIZES {
            let mut rows = Vec::new();
            for identical in [true, false] {
                for odd in cases {
                    let r = run_screen(w, "bash", identical, odd);
                    rows.extend(
                        r.recorded_lines()
                            .iter()
                            .filter(|l| l.contains("[×") || l.contains(" more"))
                            .cloned(),
                    );
                }
            }
            assert_golden(&format!("run-summary.{w}x{h}.txt"), &rows.join("\n"));
        }
    }

    /// Tool names for the width sweeps: short, long MCP names (PR #1353 r8 I1), and long
    /// ones with CJK, combining marks, a VS16 emoji and a crab.
    const RUN_NAMES: [&str; 6] = [
        "bash",
        "mcp__srv__get",
        "mcp__github__get_file_contents",
        "mcp__github__create_pull_request_review",
        "mcp__資料庫__クエリを実行する__get_rows_now",
        "mcp__se\u{301}rvice__\u{2699}\u{FE0F}_🦀_get_everything_at_once",
    ];

    /// The run row of a [`run_screen`]: the last non-blank row before `Done.`.
    fn run_row(r: &TextRenderer) -> String {
        let rows = r.recorded_lines();
        let done = rows.iter().position(|l| l == "Done.").unwrap_or(rows.len());
        let row = rows[..done].iter().rev().find(|l| !l.trim().is_empty());
        row.cloned().unwrap_or_default()
    }

    /// PR #1353 r8 I1: the counts and marks of a run row, all after its last `…` (so never
    /// cut): `errors` as `N ✗`/`N error`, `unknown` as `N !`/`N unknown`.
    fn assert_run_counts(row: &str, errors: usize, unknown: usize, ctx: &str) {
        let counts = row.split(" \"").next().unwrap_or("");
        let after = counts.rsplit('…').next().unwrap_or("");
        let has = |n: usize, mark: &str, word: &str| {
            after.contains(&format!("{n} {mark}")) || after.contains(&format!("{n} {word}"))
        };
        assert_eq!(after.contains('✗'), errors > 0, "{ctx}");
        assert!(errors == 0 || has(errors, "✗", "error"), "{ctx}");
        assert!(unknown == 0 || has(unknown, "!", "unknown"), "{ctx}");
        assert_eq!(after.contains('!'), unknown > 0, "{ctx}");
        if errors > 0 && unknown > 0 {
            let marked = |n: usize, mark: &str, word: &str| {
                let plural = if n == 1 || word == "unknown" { "" } else { "s" };
                after.contains(&format!("{n} {mark}"))
                    || after.contains(&format!("{n} {word}{plural} {mark}"))
            };
            assert!(marked(errors, "✗", "error"), "{ctx}");
            assert!(marked(unknown, "!", "unknown"), "{ctx}");
        }
    }

    /// PR #1353 r6 (tester r5 B2), r8 (I1, S3): every run summary form (ok, error, unknown,
    /// error and unknown; identical and not), with long MCP names too, is at most W cells at
    /// every width from 1 to 200. From 21 up every count and `✗`/`!` mark is whole: only the
    /// call summary and the `├─ {name}: +N more` head (the name first) are ever cut.
    #[test]
    fn run_summary_fits_every_width() {
        let ok = shown(ResultStatus::Clean, lines(&[], 0));
        let failed = shown(ResultStatus::Exit(2), lines(&["boom"], 0));
        let cap = shown(ResultStatus::OutputLimit, Preview::Unavailable);
        let cases = [[&ok, &ok], [&ok, &failed], [&ok, &cap], [&failed, &cap]];
        for cols in 1..=200 {
            for name in RUN_NAMES {
                for identical in [true, false] {
                    for odd in cases {
                        let row = run_row(&run_screen(cols, name, identical, odd));
                        let ctx = format!("{cols} {name} {identical} {odd:?}: {row:?}");
                        assert!(row.width() <= cols, "{ctx}");
                        if cols < 21 {
                            continue;
                        }
                        let errs = odd.iter().filter(|d| d.status.failed()).count();
                        let unknown = odd.iter().filter(|d| d.status.unknown()).count();
                        assert_run_counts(&row, errs, unknown, &ctx);
                        if errs > 0 && unknown > 0 && row.contains(" · ") {
                            assert!(row.find('✗') < row.find('!'), "{ctx}");
                        }
                    }
                }
            }
        }
        // The tester's 80-column row keeps every count and bracket word.
        let r = run_screen(80, "bash", true, [&cap, &cap]);
        let want =
            "├─ bash: command=\"if test -e flag; then yes aaaaa… [×3, no change] · 2 unknown !";
        assert!(
            r.recorded_lines().iter().any(|l| l == want),
            "{:?}",
            r.recorded_lines()
        );
    }

    /// PR #1353 r8 I1, S2, S3: a run line built straight from a [`ToolRun`], so both forms
    /// show at every width whatever the call summaries: at most W cells from 1 to 200, and
    /// from 21 up every count and mark whole. The reviewer's rows keep `1 !`.
    #[test]
    fn run_line_keeps_counts_with_long_names() {
        let row = |cols: usize, name: &str, identical: bool, errors: usize, unknown: usize| {
            let mut r = renderer(cols);
            r.stop_spinner();
            let before = r.recorded_lines().len();
            r.run = Some(ToolRun {
                gen: 1,
                name: name.to_string(),
                key: 0,
                summary: "command=\"ls -la\"".into(),
                calls: 5,
                identical,
                hidden: 2,
                results: 2,
                bytes: 2048,
                secs: 1.5,
                errors,
                unknown,
                first_error: (errors > 0).then(|| "exit 2: boom".into()),
            });
            r.flush_run();
            r.recorded_lines()[before].clone()
        };
        let counts = [(0, 0), (1, 0), (0, 1), (1, 1), (2, 3)];
        for cols in 1..=200 {
            for name in RUN_NAMES {
                for identical in [true, false] {
                    for (errors, unknown) in counts {
                        let row = row(cols, name, identical, errors, unknown);
                        let ctx = format!("{cols} {name} {identical} {errors} {unknown}: {row:?}");
                        assert!(row.width() <= cols, "{ctx}");
                        if cols >= 21 {
                            assert_run_counts(&row, errors, unknown, &ctx);
                            let ok = errors + unknown > 0 || identical || row.ends_with('✓');
                            assert!(ok, "{ctx}");
                        }
                    }
                }
            }
        }
        for (name, cols) in [
            ("mcp__github__get_file_contents", 48..=54),
            ("mcp__github__create_pull_request_review", 57..=63),
        ] {
            for cols in cols {
                let r = row(cols, name, false, 1, 1);
                assert!(r.contains("(1 ✗, 1 !) ✗"), "{cols}: {r:?}");
                assert!(r.contains(": +2 more"), "{cols}: {r:?}");
            }
        }
    }

    /// PR #1353 r8 S2: a cut reason keeps its `exit N` label whole when it fits; only a
    /// cut stub with no label is left out; an uncut reason is always kept.
    #[test]
    fn run_reason_keeps_the_exit_label() {
        assert_eq!(
            fit_run_reason("exit 2: boom", 7).as_deref(),
            Some("exit 2…")
        );
        assert_eq!(fit_run_reason("exit 2: boom", 6).as_deref(), Some("exit 2"));
        assert_eq!(fit_run_reason("exit 2: boom", 5), None);
        assert_eq!(
            fit_run_reason("exit 23: boom", 7).as_deref(),
            Some("exit 23")
        );
        assert_eq!(
            fit_run_reason("signal 9: killed", 9).as_deref(),
            Some("signal 9…")
        );
        assert_eq!(
            fit_run_reason("exit 2: boom", 12).as_deref(),
            Some("exit 2: boom")
        );
        assert_eq!(fit_run_reason("no such file here", 6), None);
        assert_eq!(fit_run_reason("abc…", 4).as_deref(), Some("abc…"));
        assert_eq!(fit_run_reason("", 4), None);
    }

    /// PR #1353 r8 S4: the late failed, unknown and error lines of a closed run are at
    /// most W cells at every width from 1 to 120, and always keep their `✗`/`!` icon.
    #[test]
    fn late_lines_fit_every_width() {
        let ms = Duration::from_millis(100);
        let ok = shown(ResultStatus::Clean, lines(&[], 0));
        let failed = shown(ResultStatus::Exit(2), lines(&["boom"], 0));
        let cap = shown(ResultStatus::OutputLimit, Preview::Unavailable);
        for cols in 1..=120 {
            for name in RUN_NAMES {
                for (late, icon) in [(Some(&failed), '✗'), (Some(&cap), '!'), (None, '✗')] {
                    let mut r = renderer(cols);
                    for i in 1..=4 {
                        r.render_tool_call(&format!("c{i}"), name, r#"{"command":"ls"}"#);
                    }
                    for i in 1..=3 {
                        r.render_tool_result_display(
                            &format!("c{i}"),
                            "",
                            "",
                            false,
                            ms,
                            Some(&ok),
                        );
                    }
                    r.render_tool_call("c5", "read_file", r#"{"path":"notes.txt"}"#);
                    let before = r.recorded_lines().len();
                    let error = late.is_none();
                    r.render_tool_result_display("c4", "boom", "boom", error, ms, late);
                    let rows = &r.recorded_lines()[before..];
                    let ctx = format!("{cols} {name} {late:?}: {rows:?}");
                    assert_eq!(rows.len(), 1, "{ctx}");
                    assert!(rows[0].width() <= cols && rows[0].contains(icon), "{ctx}");
                }
            }
        }
    }

    fn narrow_views() -> Vec<BgView> {
        vec![
            BgView {
                kind: BgViewKind::Monitor,
                id: "00000001".into(),
                label: "vs watch the build".into(),
                age: Duration::from_secs(12),
                idle: Some(Duration::from_secs(5)),
            },
            BgView {
                kind: BgViewKind::Agent,
                id: "call_0123456789abcdef".into(),
                label: "vs reviewer".into(),
                age: Duration::from_secs(12),
                idle: None,
            },
        ]
    }

    /// G3-B2 (#1347 L3): `/bg` at 30, 40 and 44 columns keeps a label cell on every row.
    #[test]
    fn g3_b2_bg_narrow() {
        for w in [30, 40, 44] {
            let rows = bg_list_lines(&narrow_views(), w);
            for row in &rows[1..] {
                assert!(row.width() <= w && row.contains("vs"), "{w}: {row:?}");
            }
            assert_golden(&format!("bg-narrow.{w}x24.txt"), &rows.join("\n"));
        }
    }

    /// BUX-3 width guard: every row of the G3 screens fits from 12 to 200 columns; from 30
    /// up every `/bg` row keeps a label prefix. No panic.
    #[test]
    fn bux3_rows_fit_every_width() {
        for cols in 12..=200 {
            for r in [
                preview_ok_screen(cols),
                preview_failed_screen(cols),
                preview_unavailable_screen(cols),
                late_error_exit_screen(cols),
            ] {
                for line in r.recorded_lines() {
                    let new_row =
                        line.starts_with("│     ") || line.contains("collapsed call failed");
                    if new_row {
                        assert!(line.width() <= cols, "{cols}: {line:?}");
                    }
                }
            }
            let rows = bg_list_lines(&narrow_views(), cols);
            let _ = tray_line(&narrow_views(), cols);
            // The entry rows (the `Background (N)` header is not cut, as on main).
            for row in &rows[1..] {
                assert!(row.width() <= cols, "{cols}: {row:?}");
            }
            if cols >= 30 {
                assert!(
                    rows[1..].iter().all(|r| r.contains("vs")),
                    "{cols}: {rows:?}"
                );
            }
        }
    }

    /// T-P6: with no display, every path is byte-identical to `render_tool_result_shown`.
    #[test]
    fn no_display_is_byte_identical() {
        let outputs = ["", "ok", "a\nb", "No such file\nmore", &"x".repeat(500)];
        for (i, output) in outputs.iter().enumerate() {
            for is_error in [false, true] {
                for hidden in [false, true] {
                    let run = |with_display: bool| {
                        let mut r = renderer(80);
                        for k in 1..=4 {
                            r.render_tool_call(
                                &format!("c{k}"),
                                "bash",
                                &format!(r#"{{"command":"cat f{k}"}}"#),
                            );
                        }
                        if !hidden {
                            r.render_message("closed");
                        }
                        let ms = Duration::from_millis(100 * i as u64);
                        if with_display {
                            r.render_tool_result_display("c4", output, output, is_error, ms, None);
                        } else {
                            r.render_tool_result_shown("c4", output, output, is_error, ms);
                        }
                        r.render_message("end");
                        r.recorded_lines().to_vec()
                    };
                    assert_eq!(run(true), run(false), "{i} {is_error} {hidden}");
                }
            }
        }
    }

    /// G-T5 (chela#1078 M2): the busy hint row, then its refresh to the new depth.
    #[test]
    fn g_t5_busy_hint_refresh() {
        for (w, h) in SIZES {
            let depth = Arc::new(Mutex::new(Some(3usize)));
            let d = Arc::clone(&depth);
            let mut r = renderer(w);
            r.is_tty = true;
            r.set_input_hint_handle(Arc::new(move || *d.lock().expect("lock")));
            r.render_task_status(status());
            let mut screen = r.last_block.clone();
            *depth.lock().unwrap() = Some(2);
            r.refresh_status_block();
            screen.push(String::new());
            screen.extend(r.last_block.iter().cloned());
            assert_golden(&format!("busy-hint.{w}x{h}.txt"), &screen.join("\n"));
        }
    }

    // --- BUX-4 goldens (chela#567 milestones, chela#759 agent rows) ---

    use super::bux4_tests::{done, task, view, views3};

    /// The G4 task block: `Ship #525`, executing, four ACs, on a TTY.
    fn g4_renderer(w: usize, milestones: bool) -> TextRenderer {
        let mut r = renderer(w);
        r.is_tty = true;
        r.set_milestones(milestones);
        r
    }

    fn g4_m1_frames(w: usize, on: bool) -> String {
        let mut r = g4_renderer(w, on);
        r.note_milestone(Milestone::Pr);
        r.note_milestone(Milestone::Tests);
        r.render_task_status(task("Ship #525", 4));
        assert_eq!(r.status_height, r.block_rows(&r.last_block));
        let mut screen = r.last_block.clone();
        r.note_milestone(Milestone::Lint);
        r.note_milestone(Milestone::Ci);
        r.render_message("Checks passed.");
        assert_eq!(r.status_height, r.block_rows(&r.last_block));
        screen.push(String::new());
        screen.extend(r.last_block.iter().cloned());
        screen.join("\n")
    }

    /// G4-M1: the milestone row directly under the header, then all four ticked.
    #[test]
    fn g4_m1_milestones() {
        for (w, h) in SIZES {
            let text = g4_m1_frames(w, true);
            let rows: Vec<&str> = text.lines().collect();
            assert!(
                rows[0].starts_with("► Ship #525") && rows[1] == "  ✓ PR  ✓ test  ○ lint  ○ CI"
            );
            assert!(text.contains("  ✓ PR  ✓ test  ✓ lint  ✓ CI"), "{text}");
            assert_golden(&format!("milestones.{w}x{h}.txt"), &text);
        }
    }

    /// G4-M2: the narrow forms; the four marks are always whole.
    #[test]
    fn g4_m2_milestones_narrow() {
        for w in [12, 21, 27] {
            let rows: Vec<String> = [[true, false, false, false], [true, true, true, true]]
                .iter()
                .filter_map(|fired| milestone_row(fired, w))
                .collect();
            for row in &rows {
                assert!(row.width() <= w);
                assert_eq!(row.chars().filter(|c| *c == '✓' || *c == '○').count(), 4);
            }
            assert_golden(&format!("milestones-narrow.{w}x24.txt"), &rows.join("\n"));
        }
    }

    /// G4-M3: milestones off is byte-identical to a block with none fired.
    #[test]
    fn g4_m3_milestones_off() {
        for (w, h) in SIZES {
            let off = g4_m1_frames(w, false);
            let mut r = g4_renderer(w, false);
            r.render_task_status(task("Ship #525", 4));
            let mut plain = r.last_block.clone();
            r.render_message("Checks passed.");
            plain.push(String::new());
            plain.extend(r.last_block.iter().cloned());
            assert_eq!(off, plain.join("\n"));
            assert!(!off.contains("PR"), "{off}");
            assert_golden(&format!("milestones-off.{w}x{h}.txt"), &off);
        }
    }

    /// A TTY renderer at `w` whose agent handle reads `views`, writing into a fake terminal.
    fn g4_agents(
        w: usize,
        views: &Arc<Mutex<Vec<AgentView>>>,
    ) -> (TextRenderer, Arc<Mutex<Vec<u8>>>) {
        let tty = Arc::new(Mutex::new(Vec::new()));
        let mut r = renderer(w);
        r.is_tty = true;
        r.tty = Some(Arc::clone(&tty));
        let v = Arc::clone(views);
        r.set_agent_handle(Arc::new(move || v.lock().expect("views").clone()));
        (r, tty)
    }

    /// G4-A1: no task: three live rows pin; a finish note lands above the rows left; then
    /// a timed-out child's note.
    #[test]
    fn g4_a1_agent_rows_without_a_task() {
        for (w, h) in SIZES {
            let views = Arc::new(Mutex::new(views3()));
            let (mut r, tty) = g4_agents(w, &views);
            r.refresh_status_block();
            assert_eq!((r.status_height, r.last_block.len()), (3, 3));
            let mut text = super::note_tests::screen(&tty.lock().expect("tty")).join("\n");
            views.lock().unwrap().remove(1);
            let inbox = r.agent_done_inbox();
            inbox
                .lock()
                .unwrap()
                .push(done("security-reviewer", 19, 180, Some(0.42), "ok"));
            r.refresh_status_block();
            assert_eq!((r.status_height, r.last_block.len()), (2, 2));
            text.push_str("\n\n");
            text.push_str(&super::note_tests::screen(&tty.lock().expect("tty")).join("\n"));
            views.lock().unwrap().remove(1);
            inbox
                .lock()
                .unwrap()
                .push(done("silent-failure-hunter", 0, 600, None, "timeout"));
            r.refresh_status_block();
            r.stop_spinner();
            assert_eq!(r.status_height, r.block_rows(&r.last_block));
            let rows = super::note_tests::screen(&tty.lock().expect("tty"));
            let note = rows
                .iter()
                .position(|l| l.starts_with("✓ security"))
                .expect("note");
            let pinned = rows
                .iter()
                .rposition(|l| l.contains("⧗ code-reviewer"))
                .expect("row");
            assert!(note < pinned, "{rows:#?}");
            text.push_str("\n\n");
            text.push_str(&rows.join("\n"));
            assert_golden(&format!("agent-rows-notask.{w}x{h}.txt"), &text);
        }
    }

    /// G4-A2: task block with the milestone row, ACs, two agent rows (one `(bg)`), the tray
    /// and the hint, in that order.
    #[test]
    fn g4_a2_agent_rows_with_a_task() {
        for (w, h) in SIZES {
            let views = Arc::new(Mutex::new(vec![
                view("code-reviewer", false, 42, Some("read_file"), 360),
                view("rev-a", true, 2, Some("bash"), 75),
            ]));
            let (mut r, _) = g4_agents(w, &views);
            r.set_milestones(true);
            r.note_milestone(Milestone::Pr);
            r.set_background_handle(Arc::new(|| {
                vec![BgView {
                    id: "call_7".into(),
                    kind: BgViewKind::Agent,
                    label: "rev-a".into(),
                    age: Duration::from_secs(75),
                    idle: None,
                }]
            }));
            r.set_input_hint_handle(Arc::new(|| Some(0)));
            r.render_task_status(task("Ship #525", 2));
            r.stop_spinner();
            assert_eq!(r.status_height, r.block_rows(&r.last_block));
            assert_golden(
                &format!("agent-rows-task.{w}x{h}.txt"),
                &r.last_block.join("\n"),
            );
        }
    }

    /// G4-A3: the narrow forms, and a `budget 2` set with its `more` row.
    #[test]
    fn g4_a3_agent_rows_narrow() {
        let mut all = views3();
        all.push(view("rev-a", true, 2, Some("bash"), 75));
        for w in [10, 20, 30, 44] {
            let mut rows = agent_rows(&all, w, 4);
            rows.push(String::new());
            rows.extend(agent_rows(&views3(), w, 2));
            for row in &rows {
                assert!(row.width() <= w, "{w}: {row:?}");
            }
            assert_golden(&format!("agent-rows-narrow.{w}x24.txt"), &rows.join("\n"));
        }
    }

    /// G4-A4: twelve ACs leave one agent row and the `more` row; the block fits 22 rows.
    #[test]
    fn g4_a4_agent_rows_many_acs() {
        for (w, h) in SIZES {
            let views = Arc::new(Mutex::new(views3()));
            let (mut r, _) = g4_agents(w, &views);
            r.set_milestones(true);
            r.note_milestone(Milestone::Tests);
            r.render_task_status(task("Ship #525", 12));
            r.stop_spinner();
            assert!(r.status_height <= 22, "{}", r.status_height);
            assert_eq!(r.status_height, r.block_rows(&r.last_block));
            assert_golden(
                &format!("agent-rows-many-acs.{w}x{h}.txt"),
                &r.last_block.join("\n"),
            );
        }
    }
}

/// BUX-4 chela#567 (milestone row) and chela#759 (live agent rows, finish lines).
#[cfg(test)]
mod bux4_tests {
    use super::note_tests::screen;
    use super::*;

    pub(super) fn view(
        label: &str,
        background: bool,
        tools: usize,
        last: Option<&str>,
        secs: u64,
    ) -> AgentView {
        AgentView {
            label: label.into(),
            background,
            tools,
            last_tool: last.map(str::to_string),
            age: Duration::from_secs(secs),
        }
    }

    pub(super) fn views3() -> Vec<AgentView> {
        vec![
            view("code-reviewer", false, 42, Some("read_file"), 360),
            view("security-reviewer", false, 19, Some("grep"), 180),
            view("silent-failure-hunter", false, 0, None, 0),
        ]
    }

    pub(super) fn done(
        label: &str,
        tools: usize,
        secs: u64,
        cost: Option<f64>,
        status: &'static str,
    ) -> AgentDoneView {
        AgentDoneView {
            label: label.into(),
            background: false,
            tools,
            took: Duration::from_secs(secs),
            cost,
            status,
        }
    }

    pub(super) fn task(label: &str, acs: usize) -> TaskStatus {
        TaskStatus {
            label: label.to_string(),
            phase: "executing".to_string(),
            phase_step: None,
            phase_total: None,
            acs: (1..=acs)
                .map(|i| (format!("ac{i}"), format!("criterion {i}"), AcMark::Pending))
                .collect(),
        }
    }

    type Tty = Arc<Mutex<Vec<u8>>>;

    /// A TTY renderer writing into a fake terminal, its turn started.
    fn tty_renderer(views: Option<Vec<AgentView>>) -> (TextRenderer, Tty) {
        let tty = Arc::new(Mutex::new(Vec::new()));
        let mut r = TextRenderer::with_settings(false, 80);
        r.is_tty = true;
        r.tty = Some(Arc::clone(&tty));
        if let Some(views) = views {
            r.set_agent_handle(Arc::new(move || views.clone()));
        }
        (r, tty)
    }

    /// chela#512: every renderer write is its final write, and a Square or Docker token
    /// is masked there (stdout lines and the notes on stderr alike).
    #[test]
    fn p51_square_and_docker_tokens_are_masked_on_the_terminal() {
        let square = format!("sq0{}-{}", "csp", "Zq7vK9mP2xT-ab_cdefghijKLMN");
        let docker = format!("dckr_{}_{}", "pat", "Kv9wPq2RtZ7mXa4L_x-yz");
        let (mut r, tty) = tty_renderer(None);
        r.record_lines();
        r.write_line(&format!("[result] {square} ok"));
        r.write_notes(&[format!("note {docker}")]);
        let shown = String::from_utf8(tty.lock().unwrap().clone()).unwrap();
        assert!(
            !shown.contains(&square) && !shown.contains(&docker),
            "{shown}"
        );
        assert!(
            shown.contains("[result] [REDACTED:square-token] ok"),
            "{shown}"
        );
        assert!(shown.contains("note [REDACTED:docker-token]"), "{shown}");
        // The copy kept for an embedder is what reached the pane.
        assert_eq!(r.recorded_lines(), ["[result] [REDACTED:square-token] ok"]);
    }

    #[test]
    fn w3d_blocked_terminal_flush_returns_before_the_write() {
        let (mut r, _) = tty_renderer(None);
        r.block_writes = Some(Duration::from_secs(3));
        r.agent_note_inbox()
            .lock()
            .unwrap()
            .push("blocked note".into());
        let renderer = Arc::new(Mutex::new(r));
        let (done, result) = std::sync::mpsc::channel();
        thread::spawn(move || {
            let started = Instant::now();
            let completed =
                flush_notes_weak_bounded(Arc::downgrade(&renderer), Duration::from_millis(100));
            let _ = done.send((completed, started.elapsed()));
        });
        let (completed, elapsed) = result
            .recv_timeout(Duration::from_secs(2))
            .expect("flush stalled on the terminal write");
        assert!(!completed);
        assert!(
            elapsed < Duration::from_millis(400),
            "flush took {elapsed:?}"
        );
    }

    #[test]
    fn w3d_normal_terminal_flush_reports_completion_and_writes_once() {
        let (r, tty) = tty_renderer(None);
        r.agent_note_inbox()
            .lock()
            .unwrap()
            .push("normal bounded note".into());
        let renderer = Arc::new(Mutex::new(r));
        assert!(flush_notes_weak_bounded(
            Arc::downgrade(&renderer),
            Duration::from_millis(200)
        ));
        assert!(flush_notes_weak_bounded(
            Arc::downgrade(&renderer),
            Duration::from_millis(200)
        ));
        let bytes = tty.lock().unwrap();
        assert_eq!(
            String::from_utf8_lossy(&bytes)
                .matches("normal bounded note")
                .count(),
            1
        );
    }

    /// chela#80 item 3: the forced flush's helper thread writes the queued notes to the writer
    /// the CALLER resolved (the bounded stderr writer, here the test override), not to the
    /// real stderr it used to reach through `term(true)`.
    #[test]
    fn forced_flush_helper_writes_to_the_resolved_writer() {
        #[derive(Clone)]
        struct Recorder(Arc<Mutex<Vec<u8>>>);
        impl Write for Recorder {
            fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
                self.0.lock().unwrap().extend_from_slice(buf);
                Ok(buf.len())
            }
            fn flush(&mut self) -> io::Result<()> {
                Ok(())
            }
        }
        let recorder = Recorder(Arc::default());
        let factory = recorder.clone();
        chela_policy::bounded_stderr::set_stderr_for_tests(Some(std::rc::Rc::new(move || {
            Box::new(factory.clone())
        })));
        let r = TextRenderer::new();
        r.agent_note_inbox()
            .lock()
            .unwrap()
            .push("resolved writer note".into());
        let renderer = Arc::new(Mutex::new(r));
        let completed = flush_notes_weak_bounded(Arc::downgrade(&renderer), Duration::from_secs(2));
        chela_policy::bounded_stderr::set_stderr_for_tests(None);
        assert!(completed);
        let text = String::from_utf8_lossy(&recorder.0.lock().unwrap()).into_owned();
        assert_eq!(
            text.matches("resolved writer note").count(),
            1,
            "the resolved writer saw: {text:?}"
        );
    }

    /// S2 (chela#1360): a forced/idle exit flushes the queued agent notes through the
    /// shared renderer, once, in order.
    #[test]
    fn flush_writes_queued_notes_once() {
        let (r, tty) = tty_renderer(None);
        let inbox = r.agent_note_inbox();
        inbox.lock().unwrap().push("first flush note".into());
        inbox.lock().unwrap().push("second flush note".into());
        let renderer = Mutex::new(r);
        flush_notes_shared(&renderer);
        flush_notes_shared(&renderer); // idempotent: nothing left to write
        let bytes = tty.lock().unwrap();
        let text = String::from_utf8_lossy(&bytes);
        assert_eq!(text.matches("first flush note").count(), 1, "{text}");
        assert_eq!(text.matches("second flush note").count(), 1, "{text}");
        assert!(
            text.find("first flush note") < text.find("second flush note"),
            "in queue order: {text}"
        );
        assert!(inbox.lock().unwrap().is_empty(), "drained");
    }

    /// S2 (chela#1360): the forced-exit flush is bounded — a renderer lock held by another
    /// thread makes it give up (notes stay queued), never block `_exit`.
    #[test]
    fn flush_with_a_held_lock_returns_within_bound() {
        let (r, _tty) = tty_renderer(None);
        let inbox = r.agent_note_inbox();
        inbox.lock().unwrap().push("held lock note".into());
        let renderer = Mutex::new(r);
        let guard = renderer.lock().unwrap();
        let start = Instant::now();
        flush_notes_shared(&renderer);
        assert!(
            start.elapsed() < Duration::from_millis(150),
            "bounded try-lock, took {:?}",
            start.elapsed()
        );
        drop(guard);
        assert_eq!(
            inbox.lock().unwrap().as_slice(),
            ["held lock note".to_string()],
            "the note stays queued when the lock is held"
        );
    }

    #[test]
    fn milestone_row_forms() {
        let fired = [true, true, false, false];
        assert_eq!(milestone_row(&fired, 3), None);
        assert_eq!(milestone_row(&fired, 4).as_deref(), Some("✓✓○○"));
        assert_eq!(milestone_row(&fired, 20).as_deref(), Some("✓✓○○"));
        assert_eq!(
            milestone_row(&fired, 21).as_deref(),
            Some("  ✓PR ✓test ○lint ○CI")
        );
        assert_eq!(
            milestone_row(&fired, 27).as_deref(),
            Some("  ✓PR ✓test ○lint ○CI")
        );
        let full = "  ✓ PR  ✓ test  ○ lint  ○ CI";
        assert_eq!(milestone_row(&fired, 28).as_deref(), Some(full));
        assert_eq!(milestone_row(&fired, 80).as_deref(), Some(full));
    }

    /// §5.4: a milestone row carries no text, only the fixed alphabet.
    #[test]
    fn milestone_row_uses_a_fixed_alphabet() {
        for bits in 0..16u8 {
            let fired = [0, 1, 2, 3].map(|i| bits & (1 << i) != 0);
            for cols in 0..=80 {
                if let Some(row) = milestone_row(&fired, cols) {
                    assert!(row.chars().all(|c| "✓○ PRtestlinCI".contains(c)), "{row:?}");
                }
            }
        }
    }

    /// M-R1: a fired milestone shows under the header, and goes with the task: on
    /// `clear_task_status`, on a new label, and on `reset_session`.
    #[test]
    fn milestones_reset_with_the_task() {
        let (mut r, _) = tty_renderer(None);
        r.set_milestones(true);
        r.note_milestone(Milestone::Tests);
        r.render_task_status(task("A", 1));
        assert_eq!(r.last_block[1], "  ○ PR  ✓ test  ○ lint  ○ CI");
        r.clear_task_status();
        r.render_task_status(task("A", 1));
        assert_eq!(r.last_block.len(), 2, "{:?}", r.last_block);
        r.note_milestone(Milestone::Pr);
        r.render_message("x");
        assert!(r.last_block[1].contains("✓ PR"), "{:?}", r.last_block);
        r.render_task_status(task("B", 1));
        assert_eq!(
            r.last_block.len(),
            2,
            "a new label resets: {:?}",
            r.last_block
        );
        r.note_milestone(Milestone::Ci);
        r.reset_session();
        r.render_task_status(task("B", 1));
        assert_eq!(r.last_block.len(), 2, "{:?}", r.last_block);
    }

    /// Off (the default), or off a TTY, there is no row, so every existing screen is unchanged.
    #[test]
    fn milestones_off_or_piped_add_no_row() {
        let (mut r, _) = tty_renderer(None);
        r.note_milestone(Milestone::Pr);
        r.render_task_status(task("A", 1));
        assert_eq!(r.last_block.len(), 2);
        let mut piped = TextRenderer::with_settings(false, 80);
        piped.set_milestones(true);
        piped.note_milestone(Milestone::Pr);
        assert_eq!(piped.build_task_status_lines(&task("A", 1)).len(), 2);
    }

    #[test]
    fn agent_rows_forms() {
        let one = [view("code-reviewer", false, 42, Some("read_file"), 360)];
        let rows = |cols| agent_rows(&one, cols, 4);
        assert_eq!(rows(80), ["  ⧗ code-reviewer · 42 tools · read_file · 6m"]);
        assert_eq!(rows(45), ["  ⧗ code-reviewer · 42 tools · read_file · 6m"]);
        assert_eq!(rows(44), ["  ⧗ code-reviewer · 42 tools · 6m"]);
        assert_eq!(rows(30), ["  ⧗ code-revi… · 42 tools · 6m"]);
        assert_eq!(rows(20), ["  ⧗ 42 tools · 6m"]);
        assert_eq!(rows(10), ["⧗ 42"]);
        assert_eq!(rows(6), ["⧗ 42"]);
        assert!(rows(3).is_empty());
        let bg = [view("rev", true, 1, None, 5)];
        assert_eq!(agent_rows(&bg, 80, 4), ["  ⧗ rev (bg) · 1 tool · 5s"]);
        let three = agent_rows(&views3(), 80, 2);
        assert_eq!(
            three,
            [
                "  ⧗ code-reviewer · 42 tools · read_file · 6m",
                "  ⧗ security-reviewer · 19 tools · grep · 3m",
                "  … +1 more agents",
            ]
        );
        assert_eq!(
            agent_rows(&views3(), 80, 4)[2],
            "  ⧗ silent-failure-hunter · 0 tools · 0s"
        );
    }

    #[test]
    fn agent_done_line_forms() {
        let ok = done("security-reviewer", 19, 180, Some(0.42), "ok");
        let line = |v: &AgentDoneView, cols| agent_done_line(v, cols);
        assert_eq!(
            line(&ok, 80).as_deref(),
            Some("✓ security-reviewer · 19 tools · 3m · $0.42")
        );
        assert_eq!(
            line(&ok, 30).as_deref(),
            Some("✓ security-re… · 19 tools · 3m")
        );
        assert_eq!(line(&ok, 12).as_deref(), Some("✓ 19 tools"));
        assert_eq!(line(&ok, 6).as_deref(), Some("✓ 19"));
        assert_eq!(line(&ok, 3), None);
        let t = done("rev", 2, 61, None, "timeout");
        assert_eq!(
            line(&t, 80).as_deref(),
            Some("✗ rev · 2 tools · 1m · timeout")
        );
        let odd = done("rev", 1, 1, None, "weird");
        assert_eq!(
            line(&odd, 80).as_deref(),
            Some("✗ rev · 1 tool · 1s · error")
        );
    }

    /// B-R3 (D2): with no task, the agent rows pin while a turn runs and are cleared before
    /// the prompt's rule; the height always matches the rows.
    #[test]
    fn agent_rows_pin_without_a_task() {
        let (mut r, tty) = tty_renderer(Some(views3()));
        r.render_turn_start(1);
        r.refresh_status_block();
        r.stop_spinner();
        assert_eq!(r.last_block.len(), 3, "{:?}", r.last_block);
        assert_eq!(r.status_height, 3);
        assert_eq!(r.status_height, r.block_rows(&r.last_block));
        r.write_line("● reply");
        assert_eq!(r.status_height, 3);
        r.render_prompt_block();
        assert_eq!(r.status_height, 0);
        let rows = screen(&tty.lock().expect("tty"));
        assert!(!rows.iter().any(|row| row.contains('⧗')), "{rows:#?}");
        assert!(rows.iter().any(|row| row == "● reply"), "{rows:#?}");
        // At the idle prompt nothing pins, whatever runs.
        r.refresh_status_block();
        assert_eq!(r.status_height, 0);
    }

    /// R4 I1: a bg agent running at the idle prompt and a manual `/compact` (the binary's
    /// sequence: `render_compact`, the refresh, a multi-line report, the prompt). Nothing
    /// pins at idle, so a raw report line (stream-json's path) and a routed one
    /// (`write_note`, text mode) both stay on screen, with no `⧗` row left.
    #[test]
    fn idle_compact_with_a_bg_agent_pins_nothing() {
        let bg = vec![view("bg-agent", true, 3, Some("grep"), 30)];
        let (mut r, tty) = tty_renderer(Some(bg));
        r.render_turn_start(1);
        r.stop_spinner();
        r.write_line("● reply");
        assert_eq!(r.status_height, 1, "pinned while the turn runs");
        r.render_turn_end("done", None, None, false, 1);
        r.render_prompt_block();
        assert_eq!(r.status_height, 0);
        r.render_compact(100, 50);
        r.stop_spinner();
        r.refresh_status_block();
        assert_eq!(r.status_height, 0, "no agent row at idle");
        tty.lock()
            .unwrap()
            .extend_from_slice(b"[chela] /compact: first line\n");
        r.write_note("[chela] /compact: second line");
        r.render_prompt_block();
        let rows = screen(&tty.lock().expect("tty"));
        assert!(!rows.iter().any(|row| row.contains('⧗')), "{rows:#?}");
        let report = [
            "[chela] /compact: first line",
            "[chela] /compact: second line",
        ];
        for line in ["● reply", "Compact: 100 → 50 tokens"]
            .iter()
            .chain(&report)
        {
            assert!(
                rows.iter().any(|row| row.ends_with(line)),
                "{line}: {rows:#?}"
            );
        }
        // An error turn (no `render_turn_end`) ends at its cost line the same way.
        r.render_turn_start(2);
        r.add_turn_cost(None, None);
        r.write_line("✗ [turn_error] x");
        assert_eq!(r.status_height, 0);
    }

    /// R4 I1: another idle command (`/model`'s info block, then a raw `/goal` line) with
    /// a bg agent running: no row pins, every line stays.
    #[test]
    fn idle_info_block_with_a_bg_agent_pins_nothing() {
        let bg = vec![view("bg-agent", true, 3, Some("grep"), 30)];
        let (mut r, tty) = tty_renderer(Some(bg));
        r.render_turn_start(1);
        r.stop_spinner();
        r.write_line("● reply");
        r.render_turn_end("done", None, None, false, 1);
        r.render_prompt_block();
        r.render_info_block("Model", &["model: m1", "provider: p"]);
        r.refresh_status_block();
        assert_eq!(r.status_height, 0);
        tty.lock().unwrap().extend_from_slice(b"goal: ship it\n");
        r.render_prompt_block();
        let rows = screen(&tty.lock().expect("tty"));
        assert!(!rows.iter().any(|row| row.contains('⧗')), "{rows:#?}");
        for line in ["model: m1", "provider: p", "goal: ship it"] {
            assert!(
                rows.iter().any(|row| row.ends_with(line)),
                "{line}: {rows:#?}"
            );
        }
    }

    /// R1 I1: an agent-only block that empties (last child left, or the hook gave up) is
    /// lifted once and forgotten: the next writes erase no real output, and no row is left.
    #[test]
    fn emptied_agent_block_erases_no_output() {
        let views = Arc::new(Mutex::new(views3()));
        let (mut r, tty) = tty_renderer(None);
        let shared = Arc::clone(&views);
        r.set_agent_handle(Arc::new(move || shared.lock().unwrap().clone()));
        r.render_turn_start(1);
        r.stop_spinner();
        r.write_line("● before");
        assert_eq!(r.status_height, 3);
        views.lock().unwrap().clear();
        r.write_line("● one");
        assert_eq!(r.status_height, 0);
        assert!(r.last_block.is_empty() && r.last_extra.is_empty());
        r.write_line("● two");
        r.refresh_status_block();
        r.write_note("note");
        let rows = screen(&tty.lock().expect("tty"));
        for line in ["● before", "● one", "● two", "note"] {
            assert!(rows.iter().any(|row| row == line), "{line}: {rows:#?}");
        }
        assert!(!rows.iter().any(|row| row.contains('⧗')), "{rows:#?}");
    }

    /// R1 I2: subagent diagnostics (the `ChildEvent::Note` path, `note_shared`) land above
    /// pinned agent rows: each note stays on screen and no old row is left as a ghost.
    #[test]
    fn agent_notes_land_above_pinned_rows() {
        let (mut r, tty) = tty_renderer(Some(views3()));
        r.render_turn_start(1);
        r.stop_spinner();
        r.write_line("● work");
        let left = r.prompt_left_handle();
        let shared = Mutex::new(r);
        let notes = [
            "[agents] timeout_secs 3 raised to floor 97",
            "[agents] child result /x/result.json unreadable: IsADirectory",
            "[chela] child 7 (error): no readable exit reason in result.json and events log missing; stopping parent turn",
            "[chela] WARNING: events log cut line unreadable (boom); credit status unknown",
        ];
        for note in notes {
            assert!(note_shared(&shared, &left, Some(note)));
            shared.lock().unwrap().write_line("● more");
        }
        let r = shared.into_inner().unwrap();
        let rows = screen(&tty.lock().expect("tty"));
        for note in notes {
            let n = rows.iter().filter(|row| row.as_str() == note).count();
            assert_eq!(n, 1, "{note}: {rows:#?}");
        }
        let ghosts = rows
            .iter()
            .filter(|row| row.contains("⧗ code-reviewer"))
            .count();
        assert_eq!(ghosts, 1, "only the pinned row: {rows:#?}");
        assert_eq!(r.status_height, 3);
        let last = rows.iter().rev().find(|row| !row.is_empty());
        assert!(last.is_some_and(|row| row.contains('⧗')), "{rows:#?}");
    }

    /// R2 I2 (a): a note while the renderer is held past the bounded wait (rows pinned)
    /// is queued, not raw stderr (which would land under the rows); the next write and the
    /// next delivery put it above the rows: no ghost row, each note once, in order.
    #[test]
    fn a_note_for_a_busy_renderer_waits_and_leaves_no_ghost() {
        let (mut r, tty) = tty_renderer(Some(views3()));
        r.render_turn_start(1);
        r.stop_spinner();
        r.write_line("● work");
        let inbox = r.agent_note_inbox();
        let shared = Arc::new(Mutex::new(r));
        let (held, (locked, wait)) = (Arc::clone(&shared), std::sync::mpsc::channel());
        let holder = thread::spawn(move || {
            let _guard = held.lock().unwrap();
            locked.send(()).unwrap();
            thread::sleep(Duration::from_millis(500));
        });
        wait.recv().unwrap();
        for note in ["[agents] busy one", "[agents] busy two"] {
            inbox.lock().unwrap().push(note.into());
            deliver_notes(Some(&shared), &inbox);
        }
        assert_eq!(inbox.lock().unwrap().len(), 2, "queued, not written raw");
        holder.join().unwrap();
        shared.lock().unwrap().write_line("● more");
        inbox.lock().unwrap().push("[agents] busy three".into());
        deliver_notes(Some(&shared), &inbox);
        assert!(inbox.lock().unwrap().is_empty());
        let r = Arc::into_inner(shared).unwrap().into_inner().unwrap();
        let rows = screen(&tty.lock().expect("tty"));
        let at = |line: &str| {
            let hits: Vec<usize> = (0..rows.len()).filter(|&i| rows[i] == line).collect();
            assert_eq!(hits.len(), 1, "{line} once: {rows:#?}");
            hits[0]
        };
        let order = ["● work", "[agents] busy one", "[agents] busy two", "● more"];
        let order = order.map(at);
        assert!(order.windows(2).all(|w| w[0] < w[1]), "{rows:#?}");
        assert!(order[3] < at("[agents] busy three"), "{rows:#?}");
        let ghosts = rows.iter().filter(|row| row.contains("⧗ code-reviewer"));
        assert_eq!(ghosts.count(), 1, "only the pinned row: {rows:#?}");
        assert_eq!(r.status_height, 3);
        let last = rows.iter().rev().find(|row| !row.is_empty());
        assert!(last.is_some_and(|row| row.contains('⧗')), "{rows:#?}");
    }

    /// R2 I2: with no renderer nothing can be pinned, so the queued notes go raw (and the
    /// queue empties); a dropped renderer does not lose what it still held.
    #[test]
    fn notes_without_a_renderer_are_not_lost() {
        let inbox = Mutex::new(vec!["[agents] gone".to_string()]);
        deliver_notes(None, &inbox);
        assert!(inbox.lock().unwrap().is_empty());
        let (r, tty) = tty_renderer(None);
        r.agent_note_inbox()
            .lock()
            .unwrap()
            .push("[agents] at drop".into());
        drop(r);
        let rows = screen(&tty.lock().expect("tty"));
        assert_eq!(
            rows.iter().filter(|row| *row == "[agents] at drop").count(),
            1
        );
    }

    /// R2 I2 (b): the display hook failed: the one warning is queued and the agent handle
    /// shows no children; the next refresh writes the warning once above the rows and
    /// unpins them, so a later raw line cannot leave a ghost row.
    #[test]
    fn a_failed_agent_display_warns_once_then_unpins() {
        let dead = Arc::new(AtomicBool::new(false));
        let (mut r, tty) = tty_renderer(None);
        let d = Arc::clone(&dead);
        r.set_agent_handle(Arc::new(move || {
            if d.load(Ordering::SeqCst) {
                Vec::new()
            } else {
                views3()
            }
        }));
        r.render_turn_start(1);
        r.stop_spinner();
        r.write_line("● work");
        assert_eq!(r.status_height, 3);
        let warning = "[agents] live agent progress failed and is off for this session";
        dead.store(true, Ordering::SeqCst);
        r.agent_note_inbox().lock().unwrap().push(warning.into());
        r.refresh_status_block();
        assert_eq!(r.status_height, 0);
        r.refresh_status_block();
        r.write_line("● after");
        let rows = screen(&tty.lock().expect("tty"));
        assert_eq!(rows.iter().filter(|row| *row == warning).count(), 1);
        assert!(!rows.iter().any(|row| row.contains('⧗')), "{rows:#?}");
        assert!(rows.iter().any(|row| row == "● after"), "{rows:#?}");
    }

    /// No handle (`-p`, piped, display off): nothing pins and nothing is written.
    #[test]
    fn no_agent_handle_pins_nothing() {
        let (mut r, tty) = tty_renderer(None);
        r.render_turn_start(1);
        r.refresh_status_block();
        r.stop_spinner();
        assert_eq!(r.status_height, 0);
        assert!(tty.lock().expect("tty").is_empty());
    }

    #[test]
    fn agent_rows_follow_the_tray_order_with_a_task() {
        let (mut r, _) = tty_renderer(Some(views3()[..2].to_vec()));
        r.set_milestones(true);
        r.note_milestone(Milestone::Pr);
        r.set_background_handle(Arc::new(|| {
            vec![BgView {
                id: "c1".into(),
                kind: BgViewKind::Agent,
                label: "rev".into(),
                age: Duration::from_secs(5),
                idle: None,
            }]
        }));
        r.set_input_hint_handle(Arc::new(|| Some(0)));
        r.render_task_status(task("Ship", 2));
        let b = &r.last_block;
        assert!(b[0].starts_with("► Ship"), "{b:?}");
        assert!(b[1].contains("✓ PR"), "{b:?}");
        assert!(b[2].contains("ac1") && b[3].contains("ac2"), "{b:?}");
        assert!(
            b[4].contains("⧗ code-reviewer") && b[5].contains("⧗ security"),
            "{b:?}"
        );
        assert!(b[6].starts_with("⧗ 1 agent (rev"), "{b:?}");
        assert!(b[7].starts_with("↵ type to queue"), "{b:?}");
        assert_eq!(r.status_height, r.block_rows(b));
    }

    /// R11: more than 10 AC rows leave one agent row and the `more` row; ≤ 22 rows at 80x24.
    #[test]
    fn budget_collapses_with_many_acs() {
        let (mut r, _) = tty_renderer(Some(views3()));
        r.set_milestones(true);
        r.note_milestone(Milestone::Tests);
        r.set_background_handle(Arc::new(|| {
            vec![BgView {
                id: "c1".into(),
                kind: BgViewKind::Agent,
                label: "rev".into(),
                age: Duration::from_secs(5),
                idle: None,
            }]
        }));
        r.set_input_hint_handle(Arc::new(|| Some(0)));
        r.render_task_status(task("Ship", 20));
        let agents: Vec<_> = r
            .last_block
            .iter()
            .filter(|l| l.contains("⧗ code") || l.contains("more agents"))
            .collect();
        assert_eq!(agents.len(), 2, "{:?}", r.last_block);
        assert!(agents[1].contains("… +2 more agents"));
        assert!(r.status_height <= 22, "{}", r.status_height);
        assert_eq!(r.status_height, r.block_rows(&r.last_block));
    }

    /// B-R4: a finish line waits at the idle prompt and is written once, above the block,
    /// at the next turn; off a TTY it is dropped.
    #[test]
    fn agent_done_waits_at_the_idle_prompt() {
        let (mut r, tty) = tty_renderer(Some(Vec::new()));
        r.render_task_status(task("Ship", 1));
        r.render_turn_start(1);
        r.render_prompt_block();
        let inbox = r.agent_done_inbox();
        inbox.lock().unwrap().push(done("rev", 3, 12, None, "ok"));
        r.refresh_status_block();
        assert_eq!(inbox.lock().unwrap().len(), 1, "kept at the idle prompt");
        r.render_turn_start(2);
        r.stop_spinner();
        assert!(inbox.lock().unwrap().is_empty());
        r.refresh_status_block();
        let rows = screen(&tty.lock().expect("tty"));
        let notes: Vec<_> = rows.iter().filter(|row| row.starts_with("✓ rev")).collect();
        assert_eq!(notes, ["✓ rev · 3 tools · 12s"], "{rows:#?}");
        let note = rows
            .iter()
            .position(|row| row.starts_with("✓ rev"))
            .unwrap();
        let header = rows
            .iter()
            .rposition(|row| row.starts_with("► Ship"))
            .unwrap();
        assert!(note < header, "the note sits above the block: {rows:#?}");
        let mut piped = TextRenderer::with_settings(false, 80);
        piped
            .agent_done_inbox()
            .lock()
            .unwrap()
            .push(done("rev", 1, 1, None, "ok"));
        piped.render_turn_start(1);
        piped.stop_spinner();
        assert!(piped.agent_done_inbox().lock().unwrap().is_empty());
    }

    /// A panicking agent handle never takes the renderer down; one fixed row says so.
    #[test]
    fn panicking_agent_handle_shows_a_fixed_row() {
        let (mut r, _) = tty_renderer(None);
        r.set_agent_handle(Arc::new(|| panic!("poisoned")));
        r.render_task_status(task("Ship", 1));
        assert_eq!(r.last_block[2], "⧗ agent progress unavailable");
    }

    fn has_count(row: &str, n: usize) -> bool {
        row.split(|c: char| !c.is_ascii_digit())
            .any(|t| t == n.to_string())
    }

    /// §5.2 width and count guard, 1..=200 columns: every new row fits (cells and chars);
    /// a count, its mark and ` (bg)` are whole or the row is absent. No panic.
    #[test]
    fn bux4_rows_fit_every_width() {
        let long = "a".repeat(256);
        let labels = [
            "code-reviewer",
            "ผู้ตรวจสอบโค้ดที่ละเอียดมาก",
            "代码审查员代码审查员代码审查员",
            "❤\u{FE0F}rev❤\u{FE0F}rev❤\u{FE0F}",
            long.as_str(),
            "x",
        ];
        let sets: Vec<Vec<AgentView>> = labels
            .iter()
            .enumerate()
            .map(|(i, l)| {
                vec![
                    view(l, i % 2 == 0, [0, 1, 42, 123_456][i % 4], Some(l), 4000),
                    view(l, i % 2 == 1, 7, None, 59),
                    view(l, true, 1, Some("read_file"), 61),
                ]
            })
            .collect();
        let fits = |row: &str, cols: usize| row.width() <= cols && row.chars().count() <= cols;
        for cols in 1..=200 {
            for bits in 0..16u8 {
                let fired = [0, 1, 2, 3].map(|i| bits & (1 << i) != 0);
                if let Some(row) = milestone_row(&fired, cols) {
                    assert!(fits(&row, cols), "{cols}: {row:?}");
                    assert_eq!(row.chars().filter(|c| *c == '✓' || *c == '○').count(), 4);
                } else {
                    assert!(cols < 4);
                }
            }
            for set in &sets {
                for v in set {
                    let rows = agent_rows(std::slice::from_ref(v), cols, 4);
                    assert!(!rows.is_empty() || cols < 2 + v.tools.to_string().len());
                    for row in rows {
                        assert!(fits(&row, cols), "{cols}: {row:?}");
                        assert!(
                            row.contains('⧗') && has_count(&row, v.tools),
                            "{cols}: {row:?}"
                        );
                        let labelled = !row.trim_start().starts_with(&format!("⧗ {}", v.tools));
                        if v.background && labelled {
                            assert!(row.contains(" (bg) · "), "{cols}: {row:?}");
                        }
                        assert!(!row.contains("(b") || row.contains("(bg)"), "{row:?}");
                    }
                }
                for budget in [1, 4] {
                    for row in agent_rows(set, cols, budget) {
                        assert!(fits(&row, cols), "{cols}: {row:?}");
                        if !row.contains('⧗') {
                            assert!(has_count(&row, set.len() - budget), "{cols}: {row:?}");
                        }
                    }
                }
                for status in ["ok", "error", "timeout", "interrupted"] {
                    for cost in [None, Some(12.345)] {
                        let mut d = done(&set[0].label, set[0].tools, 3725, cost, status);
                        d.background = set[0].background;
                        let Some(row) = agent_done_line(&d, cols) else {
                            assert!(cols < 2 + d.tools.to_string().len(), "{cols}");
                            continue;
                        };
                        assert!(fits(&row, cols), "{cols}: {row:?}");
                        let mark = if status == "ok" { '✓' } else { '✗' };
                        assert!(row.starts_with(mark) && has_count(&row, d.tools), "{row:?}");
                        assert!(!row.contains("(b") || row.contains("(bg)"), "{row:?}");
                    }
                }
            }
        }
    }

    /// §5.4: the finish line shows only fixed status words: an error text never reaches it.
    #[test]
    fn done_line_status_is_a_fixed_word() {
        for status in ["ok", "error", "timeout", "interrupted", "sekritvalue123456"] {
            let line = agent_done_line(&done("rev", 1, 1, None, status), 200).unwrap();
            assert!(!line.contains("sekrit"), "{line}");
        }
    }
}
