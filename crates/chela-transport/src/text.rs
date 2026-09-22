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
use std::sync::Arc;
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};
use unicode_width::UnicodeWidthStr;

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
    turn_start: Option<Instant>,
    session_start: Instant,
    cumulative_cost: f64,
    interactive: bool,
    model_name: String,
    auth_type: String,
    policy_name: String,
    skill_count: usize,
    mcp_server_count: usize,
    spinner_stop: Arc<AtomicBool>,
    spinner_handle: Option<JoinHandle<()>>,
    delivery_failed: Arc<AtomicBool>,
    // chela#348: persistent task status block state.
    task_status: Option<TaskStatus>,
    /// Rendered block height (lines), for ANSI in-place clear.
    status_height: usize,
    /// Cursor control is TTY-only; piped output prints one block per change.
    is_tty: bool,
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
            turn_start: None,
            session_start: Instant::now(),
            cumulative_cost: 0.0,
            interactive: false,
            model_name: String::new(),
            auth_type: String::new(),
            policy_name: String::new(),
            skill_count: 0,
            mcp_server_count: 0,
            spinner_stop: Arc::new(AtomicBool::new(true)),
            spinner_handle: None,
            delivery_failed: Arc::new(AtomicBool::new(false)),
            task_status: None,
            status_height: 0,
            is_tty,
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
            turn_start: None,
            session_start: Instant::now(),
            cumulative_cost: 0.0,
            interactive: false,
            model_name: String::new(),
            auth_type: String::new(),
            policy_name: String::new(),
            skill_count: 0,
            mcp_server_count: 0,
            spinner_stop: Arc::new(AtomicBool::new(true)),
            spinner_handle: None,
            delivery_failed: Arc::new(AtomicBool::new(false)),
            task_status: None,
            status_height: 0,
            is_tty: false,
        }
    }

    /// Returns true if any stdout write failed. Mirrors `StreamEmitter::delivery_failed()`
    /// for exit code override to `ExitCode::Internal`.
    #[must_use]
    pub fn delivery_failed(&self) -> bool {
        self.delivery_failed.load(Ordering::Relaxed)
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
        self.model_name = model.to_string();
        self.auth_type = auth_type.to_string();
        self.policy_name = policy.to_string();
        self.skill_count = skill_count;
        self.mcp_server_count = mcp_server_count;
        self.write_line("");
        self.write_line(&format!(
            "{}{}  {}{}",
            self.fmt_color("1;36", "chela"),
            self.fmt_color("2", &format!(" v{}", env!("CARGO_PKG_VERSION"))),
            self.fmt_color("1", model),
            self.fmt_color("2", &format!(" via {auth_type} · {policy}")),
        ));
        self.write_line(&self.fmt_color("2", "/skills  /status  /exit"));
        self.write_line("");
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
        let summary = summarize_tool_input(input);
        let prefix = format!("├─ {name}: ");
        let body = self.truncate(&summary, display_width(&prefix));
        self.write_line(&self.fmt_color("2", &format!("{prefix}{body}")));
        self.start_spinner("Running tool");
    }

    pub fn render_tool_result(&mut self, output: &str, is_error: bool, elapsed: Duration) {
        self.stop_spinner();
        let icon = if is_error {
            self.fmt_color("31", "✗")
        } else {
            self.fmt_color("32", "✓")
        };
        let len = output.chars().count();
        let secs = elapsed.as_secs_f64();
        let meta = format!("({len} chars) {secs:.1}s");
        self.write_line(&format!(
            "{} {icon} {}",
            self.fmt_color("2", "│  └─"),
            self.fmt_color("2", &meta),
        ));
        self.start_spinner("Thinking");
    }

    pub fn render_message(&mut self, text: &str) {
        self.stop_spinner();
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
        context_exhausted: bool,
        iterations: usize,
    ) {
        self.stop_spinner();
        if let Some(c) = cost {
            self.cumulative_cost += c;
        }
        let cost_str = cost
            .map(|c| format!("${c:.2}"))
            .unwrap_or_else(|| "n/a".to_string());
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

    pub fn render_prompt_block(&mut self) {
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
        if let Err(e) = write!(out, "{seq}").and_then(|()| out.flush()) {
            if e.kind() != io::ErrorKind::BrokenPipe {
                eprintln!("chela: text render write failed: {e}");
            }
            self.delivery_failed.store(true, Ordering::Relaxed);
        }
        let _ = out.flush();
    }

    pub fn render_status(&self) {
        let elapsed = format_elapsed(self.session_start.elapsed());
        let cost_str = if self.cumulative_cost > 0.0 {
            format!("${:.2}", self.cumulative_cost)
        } else {
            "n/a".to_string()
        };
        let (ctx_label, ctx_color) = match self.last_context_pct {
            Some(pct) => (format!("{pct}%"), ctx_threshold_color(pct)),
            None => ("?".to_string(), "2"),
        };
        self.write_line("");
        self.write_line(&format!(
            "{}{}",
            self.fmt_color("2", "  Model      "),
            self.fmt_color("36", &self.model_name),
        ));
        self.write_line(&format!(
            "{}{}",
            self.fmt_color("2", "  Auth       "),
            self.auth_type,
        ));
        self.write_line(&format!(
            "{}{}",
            self.fmt_color("2", "  Policy     "),
            self.policy_name,
        ));
        self.write_line(&format!(
            "{}{} turns · {elapsed}",
            self.fmt_color("2", "  Session    "),
            self.turn,
        ));
        self.write_line(&format!(
            "{}{}",
            self.fmt_color("2", "  Cost       "),
            self.fmt_color("36", &cost_str),
        ));
        self.write_line(&format!(
            "{}{}{}",
            self.fmt_color("2", "  Context    "),
            self.fmt_color(ctx_color, &ctx_label),
            self.fmt_color("2", " used"),
        ));
        self.write_line(&format!(
            "{}{} discovered",
            self.fmt_color("2", "  Skills     "),
            self.skill_count,
        ));
        self.write_line(&format!(
            "{}{} servers {}",
            self.fmt_color("2", "  MCP        "),
            self.mcp_server_count,
            self.fmt_color("32", "✓"),
        ));
        self.write_line("");
    }

    pub fn render_session_end(&mut self) {
        let elapsed = format_elapsed(self.session_start.elapsed());
        let turns = self.turn;
        let cost = if self.cumulative_cost > 0.0 {
            format!("${:.2}", self.cumulative_cost)
        } else {
            "n/a".to_string()
        };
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
        cost_usd: f64,
        outcome: &str,
    ) {
        let cost = if cost_usd > 0.0 {
            format!("${cost_usd:.2}")
        } else {
            "$0.00".to_string()
        };
        // chela#348 review M3: the separator IS the interactive task boundary —
        // drop the completed task's block so it cannot pin into the next task.
        self.clear_task_status();
        self.write_line(&format!(
            "── Task {task_number} complete ── {turns} turns · {cost} · {outcome} ──"
        ));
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
        self.cumulative_cost = 0.0;
    }

    pub fn render_skill_loaded(&mut self, skill_name: &str) {
        self.write_line(&self.fmt_color("36", &format!("Loaded skill: {skill_name}")));
    }

    pub fn render_error(&mut self, code: &str, message: &str, _fatal: bool) {
        self.stop_spinner();
        let line = format!("✗ [{code}] {message}");
        self.write_line(&self.fmt_color("31", &line));
    }

    pub fn render_compact(&mut self, before: usize, after: usize) {
        self.stop_spinner();
        let line = format!("Compact: {before} → {after} tokens");
        self.write_line(&self.fmt_color("2;33", &line));
        self.start_spinner("Thinking");
    }

    pub fn render_policy_block(&mut self, policy_id: &str, reason: &str) {
        self.stop_spinner();
        let line = format!("⚠ [{policy_id}] {reason}");
        self.write_line(&self.fmt_color("33", &line));
        self.start_spinner("Thinking");
    }

    /// Render the /skills listing, optionally filtered by prefix.
    pub fn render_skill_list(&mut self, skills: &[(String, String)], filter: Option<&str>) {
        let filtered: Vec<&(String, String)> = if let Some(prefix) = filter {
            skills.iter().filter(|(n, _)| n.contains(prefix)).collect()
        } else {
            skills.iter().collect()
        };

        if filtered.is_empty() {
            if let Some(prefix) = filter {
                self.write_line(&format!("No skills matching \"{prefix}\"."));
            } else {
                self.write_line("No skills discovered.");
            }
            self.write_line(&self.fmt_color("2", "❯"));
            return;
        }

        self.write_line("");
        let header = if let Some(prefix) = filter {
            format!("Skills matching \"{}\" ({}):", prefix, filtered.len())
        } else {
            format!("Available skills ({}):", filtered.len())
        };
        self.write_line(&self.fmt_color("1", &header));
        self.write_line("");

        let mut current_ns = String::new();
        for (name, desc) in &filtered {
            let ns = name.split(':').next().unwrap_or("core");
            let ns = if name.contains(':') { ns } else { "core" };
            if ns != current_ns {
                if !current_ns.is_empty() {
                    self.write_line("");
                }
                current_ns = ns.to_string();
                self.write_line(&self.fmt_color("1", &format!("  [{ns}]")));
            }
            let desc_truncated = if desc.chars().count() > 60 {
                let s: String = desc.chars().take(57).collect();
                format!("{s}...")
            } else {
                desc.clone()
            };
            let line = format!("    /{name}");
            let padded = format!("{line:<40} {}", self.fmt_color("2", &desc_truncated));
            self.write_line(&padded);
        }
        self.write_line("");
        self.write_line(&self.fmt_color("2", "Type /skills <prefix> to filter."));
        self.write_line(&self.fmt_color("2", "❯"));
    }

    /// Update last known context usage percentage. The spinner shows it if running.
    pub fn render_context_usage(&mut self, pct: u8) {
        self.last_context_pct = Some(pct);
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
            self.status_height = lines.len();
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
            let _ = write!(out, "\x1b[{}F\x1b[J", self.status_height);
            let _ = out.flush();
        }
        self.status_height = 0;
    }

    /// Build the block's lines (separator, header, one per AC). Pure — no I/O,
    /// no state mutation — so tests assert on strings without capturing stdout.
    fn build_task_status_lines(&self, status: &TaskStatus) -> Vec<String> {
        let width = self.max_width.min(80);
        let rule = self.fmt_color("2", &"─".repeat(width));
        let passed = status.passed_count();
        let total = status.acs.len();
        // Review M2: label is model-controlled (goal text) — same single-line,
        // control-stripped treatment as AC descriptions.
        let label_sanitized = sanitize_line(&status.label);
        let label = label_sanitized.lines().next().unwrap_or("");
        let goal_display = truncate_at_word(label, 50);
        let ac_color = if passed == total { "32" } else { "33" };
        let header = format!(
            "{} {}  {}  {}  {}",
            self.fmt_color("1", "►"),
            self.fmt_color("1", &goal_display),
            self.fmt_color("2", "·"),
            self.fmt_color("36", &status.phase),
            self.fmt_color(ac_color, &format!("{passed}/{total}")),
        );
        // Review L4: cap rendered rows so the block can never exceed the
        // terminal's height — [{h}F clamps at the top row and a taller
        // block would corrupt geometry for the rest of the session.
        const MAX_AC_ROWS: usize = 15;
        let hidden = status.acs.len().saturating_sub(MAX_AC_ROWS);
        let rows: Vec<&(String, String, AcMark)> = status.acs.iter().take(MAX_AC_ROWS).collect();
        let mut lines = vec![rule, header];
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
        if let Err(e) = writeln!(out, "{line}").and_then(|()| out.flush()) {
            self.delivery_failed.store(true, Ordering::Relaxed);
            if e.kind() != io::ErrorKind::BrokenPipe {
                eprintln!("chela: text render write failed: {e}");
            }
        }
    }

    // --- Private helpers ---

    /// Write a line to stdout, tracking delivery failures. chela#348: when a
    /// task-status block is shown, lift it first and re-pin after, so every
    /// rendered line lands ABOVE the block and the block stays at the bottom.
    /// `&self` (unchanged signature) — the block position is carried in
    /// `status_height`, and the TTY-only clear/repin writes are best-effort.
    fn write_line(&self, line: &str) {
        let mut out = io::stdout();
        let lifted = self.status_height > 0 && self.is_tty;
        let mut failed: Option<io::Error> = None;
        if lifted {
            if let Err(e) = write!(out, "\x1b[{}F\x1b[J", self.status_height) {
                failed = Some(e);
            }
        }
        if failed.is_none() {
            failed = writeln!(out, "{line}").and_then(|()| out.flush()).err();
        }
        if failed.is_none() && lifted {
            if let Some(status) = &self.task_status {
                for block_line in self.build_task_status_lines(status) {
                    // Review L5: re-pin writes count — a run whose last write
                    // is a re-pin must still record a dead stdout.
                    if let Err(e) = writeln!(out, "{block_line}").and_then(|()| out.flush()) {
                        failed = Some(e);
                        break;
                    }
                }
            }
        }
        if let Some(e) = failed {
            self.delivery_failed.store(true, Ordering::Relaxed);
            if e.kind() != io::ErrorKind::BrokenPipe {
                eprintln!("chela: text render write failed: {e}");
            }
        }
    }

    /// Start a background spinner thread with cyan gradient wave animation.
    fn start_spinner(&mut self, label: &str) {
        self.stop_spinner();
        let stop = Arc::new(AtomicBool::new(false));
        self.spinner_stop = stop.clone();
        let label = label.to_string();
        let use_color = self.use_color;
        let delivery_failed = self.delivery_failed.clone();
        let started = Instant::now();
        self.spinner_handle = Some(thread::spawn(move || {
            let mut tick: u32 = 0;
            let mut out = io::stdout();
            while !stop.load(Ordering::Relaxed) {
                let frame = FRAMES[(tick as usize) % FRAMES.len()];
                let secs = started.elapsed().as_secs();
                let phrase = if secs < 15 {
                    &label
                } else if secs < 45 {
                    "Working"
                } else {
                    "Still working"
                };
                let time_str = format_elapsed(started.elapsed());
                let text = format!("{phrase}... ({time_str})");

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
                    delivery_failed.store(true, Ordering::Relaxed);
                    if e.kind() != io::ErrorKind::BrokenPipe {
                        eprintln!("chela: text render write failed: {e}");
                    }
                    break;
                }
                let _ = out.flush();
                tick += 1;
                thread::sleep(Duration::from_millis(100));
            }
            if use_color {
                let _ = write!(out, "\r\x1b[2K");
            } else {
                let _ = write!(out, "\r");
            }
            let _ = out.flush();
        }));
    }

    /// Stop the spinner thread and clear the line. Synchronous join ensures no
    /// interleaving with subsequent writes.
    fn stop_spinner(&mut self) {
        self.spinner_stop.store(true, Ordering::Relaxed);
        if let Some(handle) = self.spinner_handle.take() {
            if handle.join().is_err() {
                eprintln!("chela: spinner thread panicked");
                self.delivery_failed.store(true, Ordering::Relaxed);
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

/// Strips control characters (ANSI escapes, bell, null, ...) except
/// \n / \r / \t — same semantics as the old char-by-char filter.
fn sanitize_line(line: &str) -> String {
    line.chars()
        .filter(|c| !c.is_control() || *c == '\n' || *c == '\r' || *c == '\t')
        .collect()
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
    fn block_lines_shape_rule_header_acs() {
        let r = renderer();
        let lines = r.build_task_status_lines(&sample());
        assert_eq!(lines.len(), 2 + 4, "rule + header + one per AC");
        assert!(lines[0].contains("─"), "top separator: {}", lines[0]);
        assert!(lines[1].contains("#348 status line"), "label: {}", lines[1]);
        assert!(lines[1].contains("executing"), "phase: {}", lines[1]);
        assert!(lines[1].contains("2/4"), "count: {}", lines[1]);
        assert!(lines[2].contains("✓"), "passed icon: {}", lines[2]);
        assert!(lines[2].contains("AC1"), "ac1 id: {}", lines[2]);
        assert!(lines[3].contains("✓"), "passed icon: {}", lines[3]);
        assert!(lines[3].contains("AC2"), "ac2 id: {}", lines[3]);
        assert!(lines[4].contains("·"), "pending icon: {}", lines[4]);
        assert!(lines[4].contains("AC3"), "ac3 id: {}", lines[4]);
        assert!(lines[5].contains("·"), "pending icon: {}", lines[5]);
        assert!(lines[5].contains("AC4"), "ac4 id: {}", lines[5]);
    }

    #[test]
    fn failed_ac_gets_cross_icon() {
        let mut s = sample();
        s.acs[3].2 = AcMark::Failed;
        let r = renderer();
        let lines = r.build_task_status_lines(&s);
        assert!(lines[5].contains("✗"), "failed icon: {}", lines[5]);
    }

    #[test]
    fn render_task_status_sets_height_and_clears() {
        let mut r = renderer();
        assert_eq!(r.status_height, 0);
        r.render_task_status(sample());
        assert_eq!(r.status_height, 6, "2 meta + 4 AC lines");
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
            acs: vec![("AC9".to_string(), "x".repeat(300), AcMark::Pending)],
        };
        let r = renderer();
        let lines = r.build_task_status_lines(&s);
        assert!(
            lines[2].chars().count() <= 122,
            "truncated: {}",
            lines[2].chars().count()
        );
        assert!(
            lines[2].contains("…") || lines[2].len() < 300,
            "truncated: {}",
            lines[2]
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
            acs: vec![(
                "AC1".to_string(),
                "desc\nsecond\x1b[31mred".to_string(),
                AcMark::Pending,
            )],
        };
        let r = renderer();
        let lines = r.build_task_status_lines(&s);
        assert_eq!(lines.len(), 3, "one line per block row — no wrapping");
        assert!(!lines[1].contains("line2"), "label keeps first line only");
        assert!(!lines[1].contains("\x1b"), "no raw ESC in label");
        assert!(!lines[2].contains("second"), "desc keeps first line only");
        assert!(!lines[2].contains("\x1b"), "no raw ESC in desc");
    }

    #[test]
    fn ac_rows_capped_with_more_line() {
        let acs = (0..20)
            .map(|i| (format!("AC{i}"), format!("d{i}"), AcMark::Pending))
            .collect();
        let s = TaskStatus {
            label: "big".to_string(),
            phase: "planning".to_string(),
            acs,
        };
        let r = renderer();
        let lines = r.build_task_status_lines(&s);
        assert_eq!(lines.len(), 2 + 15 + 1, "15 rows + … +5 more line");
        assert!(lines.last().unwrap().contains("+5 more"));
    }

    #[test]
    fn task_separator_clears_block_for_next_task() {
        let mut r = renderer();
        r.render_task_status(sample());
        assert!(r.status_height > 0);
        // The separator is the real interactive task boundary (review M3):
        // the completed task's checklist must not leak into the next task.
        r.render_task_separator(1, 3, 0.5, "done");
        assert!(r.task_status.is_none(), "boundary clears block");
        assert_eq!(r.status_height, 0);
    }

    #[test]
    fn empty_ac_list_still_renders_header() {
        let s = TaskStatus {
            label: "goal only".to_string(),
            phase: "planning".to_string(),
            acs: vec![],
        };
        let r = renderer();
        let lines = r.build_task_status_lines(&s);
        assert_eq!(lines.len(), 2);
        assert!(lines[1].contains("0/0"), "count: {}", lines[1]);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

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
        renderer.render_turn_end("done", Some(1.67), false, 3);
        // Verify state — no panic, turn tracked
        assert_eq!(renderer.turn, 1);
    }

    #[test]
    fn render_turn_end_zero_cost() {
        let mut renderer = TextRenderer::with_settings(false, 120);
        renderer.render_turn_start(1);
        renderer.render_turn_end("done", None, false, 1);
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

    #[test]
    fn reset_session_clears_task_state_preserves_metadata() {
        let mut r = TextRenderer::with_settings(false, 80);
        r.set_interactive(true);
        r.cumulative_cost = 1.5;
        r.turn = 3;
        r.tool_count = 10;
        r.last_context_pct = Some(45);

        r.reset_session();

        assert_eq!(r.turn, 0);
        assert_eq!(r.tool_count, 0);
        assert_eq!(r.cumulative_cost, 0.0);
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
