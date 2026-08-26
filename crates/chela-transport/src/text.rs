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

/// Braille spinner frames for the init/thinking animation.
const FRAMES: &[char] = &['⠋', '⠙', '⠹', '⠸', '⠼', '⠴', '⠦', '⠧', '⠇', '⠏'];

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
}

impl TextRenderer {
    /// Create a new renderer. Detects TTY and `NO_COLOR` for color support,
    /// and queries terminal width.
    #[must_use]
    pub fn new() -> Self {
        use std::io::IsTerminal;
        let use_color = std::io::stdout().is_terminal() && std::env::var_os("NO_COLOR").is_none();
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
        let mut out = io::stdout();
        for ch in trimmed.chars() {
            if ch != '\n' && ch != '\r' && ch != '\t' && ch.is_control() {
                continue;
            }
            if let Err(e) = write!(out, "{ch}").and_then(|()| out.flush()) {
                if e.kind() != io::ErrorKind::BrokenPipe {
                    eprintln!("chela: text render write failed: {e}");
                }
                self.delivery_failed.store(true, Ordering::Relaxed);
                break;
            }
            thread::sleep(Duration::from_millis(5));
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
        self.write_line(&format!(
            "── Task {task_number} complete ── {turns} turns · {cost} · {outcome} ──"
        ));
    }

    pub fn reset_session(&mut self) {
        self.stop_spinner();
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

    // --- Private helpers ---

    /// Write a line to stdout, tracking delivery failures.
    fn write_line(&self, line: &str) {
        let mut out = io::stdout();
        let result = writeln!(out, "{line}").and_then(|()| out.flush());
        if let Err(e) = result {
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
