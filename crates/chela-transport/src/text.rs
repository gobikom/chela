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
use std::fmt::Write as FmtWrite;
use std::io::{self, Write};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};
use unicode_width::UnicodeWidthStr;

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
    // chela#517 B4: collapse state for consecutive identical tool calls.
    /// The last rendered (name, summary) pair — set on the FIRST call of a run,
    /// compared on every later one.
    prev_tool_call: Option<(String, String)>,
    /// How many CONSECUTIVE calls matched `prev_tool_call` without being
    /// rendered (reset when the run is flushed by a different call, a result,
    /// a turn end, or assistant text).
    repeat_tool_count: usize,
    // chela#517 B7: double-prompt guard. `render_prompt_block` does raw
    // cursor positioning; a second render without an intervening turn would
    // corrupt the cursor position.
    prompt_rendered: bool,
    // chela#936: when set, every `write_line` is also kept here, so a caller
    // (tests, embedders) can see what reached the pane without a pty.
    recorded: Option<Vec<String>>,
    // chela#533 B13: cat/grep filename for the next render_tool_result.
    last_bash_filename: Option<String>,
    // chela#533 B14: same-tool-name run tracking (vs B4's identical-only).
    batch_run_name: Option<String>,
    batch_run_count: usize,
    batch_suppressing: bool,
    batch_bytes: usize,
    batch_secs: f64,
    batch_errors: usize,
}

/// chela#533 B14: consecutive same-name calls before batching kicks in.
const BATCH_THRESHOLD: usize = 3;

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
            prev_tool_call: None,
            repeat_tool_count: 0,
            prompt_rendered: false,
            recorded: None,
            last_bash_filename: None,
            batch_run_name: None,
            batch_run_count: 0,
            batch_suppressing: false,
            batch_bytes: 0,
            batch_secs: 0.0,
            batch_errors: 0,
        }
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
            prev_tool_call: None,
            repeat_tool_count: 0,
            prompt_rendered: false,
            recorded: None,
            last_bash_filename: None,
            batch_run_name: None,
            batch_run_count: 0,
            batch_suppressing: false,
            batch_bytes: 0,
            batch_secs: 0.0,
            batch_errors: 0,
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
        if turn != self.turn {
            self.turn = turn;
            self.tool_count = 0;
            self.turn_start = Some(Instant::now());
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
        self.start_spinner(if turn <= 1 {
            "Initializing"
        } else {
            "Thinking"
        });
    }

    pub fn render_tool_call(&mut self, name: &str, input: &str) {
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
        // chela#517 B4: an identical repeat is counted, not rendered (see flush_repeated_tool).
        if let Some((prev_name, prev_summary)) = &self.prev_tool_call {
            if *prev_name == name && *prev_summary == body {
                self.repeat_tool_count += 1;
                self.start_spinner("Running tool");
                return;
            }
            self.flush_repeated_tool();
        }
        // chela#533 B14: same-name run (differing summaries) batches after BATCH_THRESHOLD.
        // chela#551: task-state tools are exempt — each call is a distinct state
        // transition that updates the pinned status block; batching hides the
        // incremental AC progress the user expects to see.
        let batch_exempt = matches!(
            name,
            "set_task_goal"
                | "update_task_ac"
                | "task_phase"
                | "get_goal"
                | "set_goal"
                | "goal_status"
        );
        if !batch_exempt {
            if self.batch_run_name.as_deref() == Some(name) {
                self.batch_run_count += 1;
            } else {
                self.flush_tool_batch();
                self.batch_run_name = Some(name.to_string());
                self.batch_run_count = 1;
            }
            if self.batch_run_count >= BATCH_THRESHOLD {
                self.batch_suppressing = true;
                self.prev_tool_call = None;
                self.start_spinner("Running tool");
                return;
            }
        } else {
            self.flush_tool_batch();
        }
        self.prev_tool_call = Some((name.to_string(), body.clone()));
        self.write_line(&self.fmt_color("2", &format!("{prefix}{body}")));
        self.start_spinner("Running tool");
    }

    /// chela#533 B14: render (if suppressing) and reset the same-name batch run.
    fn flush_tool_batch(&mut self) {
        if let (true, Some(name)) = (self.batch_suppressing, self.batch_run_name.take()) {
            let kb = self.batch_bytes as f64 / 1024.0;
            let icon = if self.batch_errors > 0 {
                self.fmt_color("31", "✗")
            } else {
                self.fmt_color("32", "✓")
            };
            self.write_line(&self.fmt_color(
                "2",
                &format!("├─ {name}: {} calls...", self.batch_run_count),
            ));
            self.write_line(&format!(
                "{} {icon} {}",
                self.fmt_color("2", "│  └─"),
                self.fmt_color("2", &format!("({kb:.1}KB total, {:.1}s)", self.batch_secs)),
            ));
        }
        (
            self.batch_run_name,
            self.batch_run_count,
            self.batch_suppressing,
        ) = (None, 0, false);
        (self.batch_bytes, self.batch_secs, self.batch_errors) = (0, 0.0, 0);
    }

    /// chela#517 B4: render the collapse marker for a run of identical calls
    /// just ended, e.g. `├─ bash: "poll reply" [×14, no change]`. No-op when
    /// the run had no suppressed repeats. Called by a DIFFERENT tool call, by
    /// `render_tool_result` (result of the LAST of the run), turn end, and
    /// assistant text — every boundary where the visual run breaks.
    fn flush_repeated_tool(&mut self) {
        if self.repeat_tool_count == 0 {
            return;
        }
        if let Some((name, summary)) = self.prev_tool_call.take() {
            let n = self.repeat_tool_count + 1;
            self.write_line(
                &self.fmt_color("2", &format!("├─ {name}: {summary} [×{n}, no change]")),
            );
        }
        self.repeat_tool_count = 0;
    }

    pub fn render_tool_result(&mut self, output: &str, is_error: bool, elapsed: Duration) {
        self.render_tool_result_shown(output, output, is_error, elapsed);
    }

    /// chela#1012 addendum F: [`Self::render_tool_result`] where the error preview shows
    /// `shown` (the redacted, control-free text) while every size — the batch aggregate and
    /// the success `(N chars)` — still counts the ORIGINAL `output`.
    pub fn render_tool_result_shown(
        &mut self,
        output: &str,
        shown: &str,
        is_error: bool,
        elapsed: Duration,
    ) {
        self.stop_spinner();
        // chela#533 B14: a suppressed call's result accumulates into the batch stats.
        if self.batch_suppressing {
            self.batch_bytes += output.chars().count();
            self.batch_secs += elapsed.as_secs_f64();
            if is_error {
                self.batch_errors += 1;
            }
            self.start_spinner("Thinking");
            return;
        }
        // chela#517 B4: the result of the last call in a repeated run closes
        // that run — flush the collapse marker ABOVE this result line.
        self.flush_repeated_tool();
        self.prev_tool_call = None;
        let icon = if is_error {
            self.fmt_color("31", "✗")
        } else {
            self.fmt_color("32", "✓")
        };
        let secs = elapsed.as_secs_f64();
        // chela#517 B2: an error result shows WHY it failed — the first line
        // of the error output (up to 60 chars, char-boundary safe) instead of
        // a bare char count. `(N chars)` stays for success results, where the
        // full output is already visible above.
        if is_error {
            let first_line = shown.lines().next().unwrap_or("");
            let reason: String = first_line.chars().take(60).collect();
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
            self.write_line(&format!(
                "{} {icon} {}",
                self.fmt_color("2", "│  └─"),
                self.fmt_color("2", &meta),
            ));
        }
        self.start_spinner("Thinking");
    }

    pub fn render_message(&mut self, text: &str) {
        self.stop_spinner();
        // chela#517 B4: assistant text between tool calls breaks the visual
        // run — flush before the text renders.
        self.flush_repeated_tool();
        self.prev_tool_call = None;
        // chela#533 B14: assistant text also ends any in-progress batch run.
        self.flush_tool_batch();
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
        // chela#517 B4: a turn ending closes any unflushed repeat run.
        self.flush_repeated_tool();
        self.prev_tool_call = None;
        // chela#533 B14: a turn ending also closes any unflushed batch run.
        self.flush_tool_batch();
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
        if self.prompt_rendered {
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
        let rule: String = "─".repeat(self.max_width.min(80));
        self.write_line(&self.fmt_color("2", &rule));
        self.write_line("");
        let is_tty = {
            use std::io::IsTerminal;
            io::stdout().is_terminal()
        };
        let mut out = io::stdout();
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
                eprintln!("chela: text render write failed: {error}");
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
        // Review S1 (round 1): the ctx threshold color (red ≥80 / yellow
        // ≥50) and the Model/Cost cyan were deliberate #517 B8-B10
        // features — restore them as inner spans; render_info_block's dim
        // wrapper sits outside them, matching the old label-dim/value-cyan
        // look.
        let (ctx_label, ctx_color) = match self.last_context_pct {
            Some(pct) => (format!("{pct}%"), ctx_threshold_color(pct)),
            None => ("?".to_string(), "2"),
        };
        vec![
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
        ]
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
        self.clear_status_block();
        self.task_status = None;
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
        self.stop_spinner();
        let line = format!(
            "✗ [{}] {}",
            crate::scrub::scrub_one_line(code),
            crate::scrub::scrub_one_line(message)
        );
        self.write_line(&self.fmt_color("31", &line));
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
            self.render_info_block("Skills", &[&msg]);
            return;
        }

        let title = if let Some(prefix) = filter {
            format!("Skills matching \"{prefix}\" ({}):", filtered.len())
        } else {
            format!("Available skills ({}):", filtered.len())
        };

        let mut lines: Vec<String> = Vec::new();
        let mut current_ns = String::new();
        for (name, desc) in &filtered {
            let ns = name.split(':').next().unwrap_or("core");
            let ns = if name.contains(':') { ns } else { "core" };
            if ns != current_ns {
                if !current_ns.is_empty() {
                    lines.push(String::new());
                }
                current_ns = ns.to_string();
                lines.push(format!("  [{ns}]"));
            }
            let desc_truncated = if desc.chars().count() > 60 {
                let s: String = desc.chars().take(57).collect();
                format!("{s}...")
            } else {
                desc.clone()
            };
            lines.push(format!("    /{name:<40} {desc_truncated}"));
        }
        let refs: Vec<&str> = lines.iter().map(String::as_str).collect();
        self.render_info_block(&title, &refs);
        self.write_line(&self.fmt_color("2", "Type /skills <prefix> to filter."));
    }

    /// Update last known context usage percentage. The spinner shows it if running.
    pub fn render_context_usage(&mut self, pct: u8) {
        self.last_context_pct = Some(pct);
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
        if self.task_status.as_ref() == Some(&status) && self.status_height > 0 {
            return; // unchanged snapshot — nothing to re-render (review M1)
        }
        self.stop_spinner();
        self.task_status = Some(status);
        self.repin_status_block();
    }

    /// Clear the block (if shown) and re-render it from the stored snapshot.
    /// Splits clear+render so `write_line` can reuse the same pair.
    fn repin_status_block(&mut self) {
        self.clear_status_block();
        if let Some(status) = self.task_status.clone() {
            let lines = self.build_task_status_lines(&status);
            // chela#554 Item 4 / AC7: the cursor-up escape (`\x1b[NF`) moves
            // by VISUAL rows. A header wider than the terminal wraps and
            // occupies more rows than `lines.len()` — count wrapped rows or
            // the clear leaves the first wrapped row pinned forever (the
            // repeated-status-bar bug on <=86-col panes).
            self.status_height = lines
                .iter()
                .map(|line| visual_rows(strip_ansi_display_width(line), self.max_width))
                .sum();
            for line in lines {
                self.write_raw(&line);
            }
        }
    }

    /// chela#348 review M3: task-boundary clear — drop the completed task's
    /// block so it cannot leak into the next task. Narrower than
    /// `reset_session` (which also resets session-cumulative counters).
    /// Called by the binary after each `render_task_separator`.
    pub fn clear_task_status(&mut self) {
        self.stop_spinner();
        self.clear_status_block();
        self.task_status = None;
    }

    /// Remove the rendered block from the terminal/screen position. TTY: move
    /// the cursor to the block's first line and clear to end of screen; the
    /// caller then re-renders (or not). Non-TTY: nothing to undo — printed
    /// lines are history.
    fn clear_status_block(&mut self) {
        if self.status_height > 0 && self.is_tty {
            let mut out = io::stdout();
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
        for (id, description, mark) in rows {
            let (icon, color) = match mark {
                AcMark::Passed => ("✓", "32"),
                AcMark::Failed => ("✗", "31"),
                AcMark::Pending => ("·", "2"),
            };
            // Review M2/L3: model-controlled text (desc AND id — both come
            // from set_task_goal) must be single-line and control-char-free —
            // embedded \n breaks the height geometry the lift/re-pin math
            // depends on; ANSI ESC could rewrite the screen.
            let id_sanitized = sanitize_line(id);
            let id = id_sanitized.lines().next().unwrap_or("");
            let desc_sanitized = sanitize_line(description);
            let description = desc_sanitized.lines().next().unwrap_or("");
            let desc_short = truncate_at_word(description, 40);
            let prefix = "  ";
            lines.push(format!(
                "{prefix}{} {} {}",
                self.fmt_color(color, icon),
                self.fmt_color("2", id),
                self.fmt_color("2", &desc_short),
            ));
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
        let mut out = io::stdout();
        if let Err((kind, e)) = Self::write_and_flush(&mut out, format_args!("{line}\n")) {
            // chela#832 review (Important, security-reviewer): BrokenPipe is
            // not a delivery failure — see the comment on `render_prompt_block`'s
            // write above.
            self.record_text_failure(kind, &e);
            if e.kind() != io::ErrorKind::BrokenPipe {
                eprintln!("chela: text render write failed: {e}");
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
            rec.push(line.to_string());
        }
        let mut out = io::stdout();
        let lifted = self.status_height > 0 && self.is_tty;
        let mut failed = None;
        if lifted {
            if let Err(e) = write!(out, "\x1b[{}F\x1b[J", self.status_height) {
                failed = Some((DeliveryFailure::Write, e));
            }
        }
        if failed.is_none() {
            failed = Self::write_and_flush(&mut out, format_args!("{line}\n")).err();
        }
        if failed.is_none() && lifted {
            if let Some(status) = &self.task_status {
                for block_line in self.build_task_status_lines(status) {
                    // Review L5: re-pin writes count — a run whose last write
                    // is a re-pin must still record a dead stdout.
                    if let Err(failure) =
                        Self::write_and_flush(&mut out, format_args!("{block_line}\n"))
                    {
                        failed = Some(failure);
                        break;
                    }
                }
            }
        }
        if let Some((kind, e)) = failed {
            // chela#832 review (Important, security-reviewer): BrokenPipe is
            // not a delivery failure — see the comment on `render_prompt_block`'s
            // write above.
            self.record_text_failure(kind, &e);
            if e.kind() != io::ErrorKind::BrokenPipe {
                eprintln!("chela: text render write failed: {e}");
            }
        }
    }

    /// Start a background spinner thread with cyan gradient wave animation.
    /// chela#517 B6: carries a context snapshot — context % is shown here
    /// because it does not appear in the status block header.
    ///
    /// chela#551: cost removed from spinner — it is already shown in the
    /// pinned status block header which refreshes on every write_line.
    fn start_spinner(&mut self, label: &str) {
        self.stop_spinner();
        let stop = Arc::new(AtomicBool::new(false));
        self.spinner_stop = stop.clone();
        let label = label.to_string();
        let use_color = self.use_color;
        let delivery_failed = self.delivery_failed.clone();
        let strict = self.strict.clone();
        let started = Instant::now();
        let ctx_snapshot = self.last_context_pct;
        let pending_handle = self.pending_tool_handle.clone();
        self.spinner_handle = Some(thread::spawn(move || {
            let mut tick: u32 = 0;
            let mut out = io::stdout();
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
                let text = spinner_label_text(&label, secs, &time_str, pending, ctx_snapshot);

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
                    buf
                } else {
                    format!("\r{frame} {text}")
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
                        eprintln!("chela: text render write failed: {e}");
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
            let clear = if use_color { "\r\x1b[2K" } else { "\r" };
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
                let _ = writeln!(io::stderr(), "chela: spinner thread panicked");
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

fn ctx_threshold_color(pct: u8) -> &'static str {
    if pct >= 80 {
        "31"
    } else if pct >= 50 {
        "33"
    } else {
        "2"
    }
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
    ctx_pct: Option<u8>,
) -> String {
    let mut text = if let Some(tool) = pending {
        format!("Waiting on {} ({time_str})", sanitize_line(&tool))
    } else {
        let phrase = if secs < 15 {
            label
        } else if secs < 45 {
            "Working"
        } else {
            "Still working"
        };
        format!("{phrase}... ({time_str})")
    };
    if let Some(pct) = ctx_pct {
        text.push_str(&format!(" · {pct}% ctx"));
    }
    text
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

    #[test]
    fn ctx_percentage_appends_regardless_of_pending_state() {
        assert_eq!(
            spinner_label_text("Running tool", 2, "2s", None, Some(42)),
            "Running tool... (2s) · 42% ctx"
        );
        assert_eq!(
            spinner_label_text(
                "Running tool",
                2,
                "2s",
                Some("await_reply".to_string()),
                Some(42)
            ),
            "Waiting on await_reply (2s) · 42% ctx"
        );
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
    let truncated = &text[..text.floor_char_boundary(max)];
    match truncated.rfind(' ') {
        Some(pos) if pos > max / 2 => format!("{}…", &truncated[..pos]),
        _ => format!("{truncated}…"),
    }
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
        "compact_interrupted" => ("33", with("⚠ /compact: interrupted — history untouched")),
        other => ("33", with(&format!("⚠ /compact: {other}"))),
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
        .map(|&c| char::from_u32(c as u32 - 0xE0000).unwrap_or('?'))
        .collect();
    RGI.contains(&payload.as_str()).then_some(end + 1)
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
        renderer.render_tool_call("bash", r#"{"command":"x"}"#);
        renderer.render_tool_result(
            "unknown param: ref
second line",
            true,
            Duration::from_secs_f64(0.1),
        );
        renderer.render_tool_call("bash", r#"{"command":"y"}"#);
        renderer.render_tool_result("", true, Duration::from_secs_f64(0.0));
        let long: String = "e".repeat(200);
        renderer.render_tool_call("bash", r#"{"command":"z"}"#);
        renderer.render_tool_result(&long, true, Duration::from_secs_f64(0.0));
    }

    #[test]
    fn consecutive_identical_calls_collapse_b4() {
        let mut renderer = TextRenderer::with_settings(false, 120);
        renderer.render_turn_start(1);
        let input = r#"{"command":"sleep 75; cat /reply","description":"poll"}"#;
        renderer.render_tool_call("bash", input);
        for _ in 0..14 {
            renderer.render_tool_call("bash", input);
        }
        // 1 rendered + 14 suppressed.
        assert_eq!(renderer.repeat_tool_count, 14);
        // A different call flushes the run and starts a new one.
        renderer.render_tool_call("bash", r#"{"command":"echo other"}"#);
        assert_eq!(renderer.repeat_tool_count, 0);
        assert!(renderer.prev_tool_call.is_some());
        // Result flushes again.
        renderer.render_tool_result("ok", false, Duration::from_secs_f64(1.0));
        assert_eq!(renderer.repeat_tool_count, 0);
        assert!(renderer.prev_tool_call.is_none());
        // Turn end with an open run flushes too.
        renderer.render_tool_call("bash", input);
        renderer.render_tool_call("bash", input);
        renderer.render_turn_end("done", Some(0.01), None, false, 2);
        assert_eq!(renderer.repeat_tool_count, 0);
        assert!(renderer.prev_tool_call.is_none());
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
        renderer.render_tool_call("Bash", r#"{"command":"ls -la"}"#);
        assert_eq!(renderer.tool_count, 1);
    }

    #[test]
    fn render_tool_result_ok() {
        let mut renderer = TextRenderer::with_settings(false, 120);
        renderer.render_turn_start(1);
        renderer.render_tool_call("Bash", r#"{"command":"ls"}"#);
        renderer.render_tool_result("output text here", false, Duration::from_secs_f64(2.3));
        assert_eq!(renderer.tool_count, 1);
    }

    #[test]
    fn render_tool_result_error() {
        let mut renderer = TextRenderer::with_settings(false, 120);
        renderer.render_turn_start(1);
        renderer.render_tool_call("Bash", r#"{"command":"false"}"#);
        renderer.render_tool_result("command failed", true, Duration::from_secs_f64(0.1));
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
        renderer.render_tool_call("bash", r#"{"command":"cat crates/x/src/text.rs"}"#);
        assert_eq!(
            renderer.last_bash_filename,
            Some("text.rs".to_string()),
            "filename tracked after a cat call"
        );
        renderer.render_tool_result("contents", false, Duration::from_secs_f64(0.1));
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
        renderer.render_tool_call(
            "bash",
            r#"{"command":"cat /tmp/\u001b[2Jsk-ant-abcdefghijklmnopqrstuvwx\u202e.txt"}"#,
        );
        assert_eq!(
            renderer.last_bash_filename.as_deref(),
            Some("[2J[REDACTED:api-key].txt")
        );
        renderer.render_tool_result("contents", false, Duration::from_secs_f64(0.1));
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
        renderer.render_tool_call("bash", r#"{"command":"cat \"\u200b\u202e\""}"#);
        assert_eq!(renderer.last_bash_filename, None);
        renderer.render_tool_result("contents", false, Duration::from_secs_f64(0.1));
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
            renderer.render_tool_call("bash", command);
            assert_eq!(renderer.last_bash_filename, None, "{command}");
            renderer.render_tool_result("contents", false, Duration::from_secs_f64(0.1));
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
        renderer.render_tool_call(
            "bash",
            r#"{"command":"ls","description":"a\u001b[2Jb\u202Ec\u0007d"}"#,
        );
        renderer.render_tool_call("bash", r#"{"command":"echo \u001b]0;x\u0007 hi"}"#);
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

    // --- chela#533 B14: batch summary for consecutive same-tool calls -

    #[test]
    fn batch_mode_engages_after_threshold_same_name_calls() {
        let mut renderer = TextRenderer::with_settings(false, 120);
        renderer.render_turn_start(1);
        for i in 0..5 {
            renderer.render_tool_call("bash", &format!(r#"{{"command":"cat file{i}.rs"}}"#));
            renderer.render_tool_result("data", false, Duration::from_millis(100));
        }
        assert_eq!(renderer.tool_count, 5, "every call still counted");
        // First 2 calls render individually; calls 3-5 (3 calls) batch.
        assert!(
            renderer.batch_suppressing,
            "5 consecutive calls reach batch mode"
        );
        assert_eq!(renderer.batch_run_count, 5);
    }

    #[test]
    fn batch_flushes_on_different_tool_call() {
        let mut renderer = TextRenderer::with_settings(false, 120);
        renderer.render_turn_start(1);
        for i in 0..4 {
            renderer.render_tool_call("bash", &format!(r#"{{"command":"cat f{i}.rs"}}"#));
            renderer.render_tool_result("data", false, Duration::from_millis(50));
        }
        assert!(
            renderer.batch_suppressing,
            "batch active after 4 same-name calls"
        );
        renderer.render_tool_call("read_file", r#"{"path":"x"}"#);
        assert!(
            !renderer.batch_suppressing,
            "different tool flushes the batch"
        );
        assert_eq!(renderer.batch_bytes, 0);
    }

    #[test]
    fn batch_flushes_on_turn_end() {
        let mut renderer = TextRenderer::with_settings(false, 120);
        renderer.render_turn_start(1);
        for i in 0..4 {
            renderer.render_tool_call("bash", &format!(r#"{{"command":"cat f{i}.rs"}}"#));
            renderer.render_tool_result("data", false, Duration::from_millis(50));
        }
        assert!(renderer.batch_suppressing);
        renderer.render_turn_end("done", None, None, false, 4);
        assert!(!renderer.batch_suppressing, "turn end flushes the batch");
    }

    #[test]
    fn identical_repeat_run_does_not_enter_batch_mode() {
        // chela#517 B4 identical-collapse takes priority — a run of truly
        // identical calls should keep using repeat_tool_count, not B14.
        let mut renderer = TextRenderer::with_settings(false, 120);
        renderer.render_turn_start(1);
        for _ in 0..5 {
            renderer.render_tool_call("bash", r#"{"command":"poll reply"}"#);
        }
        assert_eq!(
            renderer.repeat_tool_count, 4,
            "B4 collapses the identical run"
        );
        assert!(
            !renderer.batch_suppressing,
            "B14 does not engage for identical calls"
        );
    }

    #[test]
    fn task_state_tools_exempt_from_batching() {
        let mut renderer = TextRenderer::with_settings(false, 120);
        renderer.render_turn_start(1);
        for i in 0..8 {
            renderer.render_tool_call(
                "update_task_ac",
                &format!(r#"{{"id":"ac{i}","status":"passed"}}"#),
            );
            renderer.render_tool_result("ok", false, Duration::from_millis(10));
        }
        assert_eq!(renderer.tool_count, 8, "every call counted");
        assert!(
            !renderer.batch_suppressing,
            "task-state tools never enter batch mode"
        );
    }

    /// chela#1095 (AC-1095-7): each `goal_status` answer is a state transition too.
    #[test]
    fn goal_status_exempt_from_batching() {
        let mut renderer = TextRenderer::with_settings(false, 120);
        renderer.render_turn_start(1);
        for _ in 0..8 {
            renderer.render_tool_call("goal_status", r#"{"status":"continue"}"#);
            renderer.render_tool_result("ok", false, Duration::from_millis(10));
        }
        assert_eq!(renderer.tool_count, 8, "every call counted");
        assert!(!renderer.batch_suppressing, "goal_status never batches");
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
