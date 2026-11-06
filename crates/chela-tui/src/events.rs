//! stream-json event → transcript lines + live-strip state.
//! Event shapes follow DESIGN.md §7 and a real capture from chela 1.39.3.

use std::time::Instant;

use ratatui::style::{Color, Modifier, Style};
use ratatui::text::Span;
use serde_json::Value;

pub type Logical = Vec<Span<'static>>;

#[derive(Default)]
pub struct Live {
    pub model: String,
    pub busy: bool,
    pub tool: Option<(String, Instant)>,
    pub turn: u64,
    pub cost: f64,
    pub events: u64,
    pub last_event: Option<Instant>,
}

pub fn dim() -> Style {
    Style::new().fg(Color::DarkGray)
}
fn fg(c: Color) -> Style {
    Style::new().fg(c)
}
fn bold() -> Style {
    Style::new().add_modifier(Modifier::BOLD)
}
fn s(text: impl Into<String>, style: Style) -> Span<'static> {
    Span::styled(text.into(), style)
}
fn str_of(v: &Value, key: &str) -> String {
    match v.get(key) {
        Some(Value::String(x)) => x.clone(),
        Some(other) if !other.is_null() => other.to_string(),
        _ => String::new(),
    }
}

/// One-line summary of a tool's input (chela sends it as a JSON *string*).
fn tool_summary(input: Option<&Value>) -> String {
    let parsed = match input {
        Some(Value::String(raw)) => serde_json::from_str(raw).unwrap_or(Value::Null),
        Some(v) => v.clone(),
        None => Value::Null,
    };
    for key in ["command", "file_path", "path", "pattern", "url", "query"] {
        if let Some(Value::String(x)) = parsed.get(key) {
            return x.lines().next().unwrap_or("").to_string();
        }
    }
    String::new()
}

pub fn apply(line: &str, live: &mut Live) -> Vec<Logical> {
    let v: Value = match serde_json::from_str(line) {
        Ok(v) => v,
        Err(_) => return vec![vec![s(format!("[non-json] {line}"), fg(Color::Red))]],
    };
    live.events += 1;
    live.last_event = Some(Instant::now());
    let kind = str_of(&v, "type");
    match kind.as_str() {
        "process_start" => {
            live.model = str_of(&v, "model");
            vec![vec![
                s("❯ chela ", fg(Color::Cyan).add_modifier(Modifier::BOLD)),
                s(
                    format!(
                        "{} · {} · {}",
                        str_of(&v, "version"),
                        live.model,
                        str_of(&v, "cwd")
                    ),
                    dim(),
                ),
            ]]
        }
        "turn_start" => {
            live.busy = true;
            live.turn = v
                .get("turn")
                .and_then(Value::as_u64)
                .unwrap_or(live.turn + 1);
            vec![]
        }
        "heartbeat" | "task_start" => vec![],
        "thinking" => vec![vec![s("∴ thinking …", fg(Color::Magenta))]],
        "message" => {
            let mut out = vec![vec![s(str_of(&v, "text"), Style::new())]];
            out.push(vec![]);
            out
        }
        "tool_call" => {
            let name = str_of(&v, "name");
            live.tool = Some((name.clone(), Instant::now()));
            vec![vec![
                s("● ", fg(Color::Green)),
                s(name, bold()),
                s(format!(" {}", tool_summary(v.get("input"))), dim()),
            ]]
        }
        "tool_result" => {
            live.tool = None;
            let out = str_of(&v, "output");
            let first = out.lines().next().unwrap_or("").to_string();
            let n = out.lines().count();
            let style = if v.get("is_error").and_then(Value::as_bool) == Some(true) {
                fg(Color::Red)
            } else {
                dim()
            };
            let more = if n > 1 {
                format!("  (+{} lines)", n - 1)
            } else {
                String::new()
            };
            vec![vec![s(format!("  ⎿  {first}{more}"), style)]]
        }
        "policy_block" => vec![vec![
            s("■ blocked ", fg(Color::Red).add_modifier(Modifier::BOLD)),
            s(
                format!(
                    "policy {} · {}",
                    str_of(&v, "policy_id"),
                    str_of(&v, "reason")
                ),
                dim(),
            ),
        ]],
        "approval_request" => vec![vec![
            s(
                "◆ approval needed ",
                fg(Color::Yellow).add_modifier(Modifier::BOLD),
            ),
            s(
                format!("{} · tier {}", str_of(&v, "action"), str_of(&v, "tier")),
                dim(),
            ),
            s("  (chela is waiting; this TUI cannot answer yet — ctrl+c, then run chela-tui --plain)", dim()),
        ]],
        "compact" => vec![vec![s(
            format!(
                "──── ⟲ compacted {} → {} ────",
                str_of(&v, "before"),
                str_of(&v, "after")
            ),
            fg(Color::Cyan),
        )]],
        "turn_end" => {
            live.busy = false;
            live.tool = None;
            if let Some(c) = v.get("cost_usd").and_then(Value::as_f64) {
                live.cost += c;
            }
            let reason = str_of(&v, "stop_reason");
            let (glyph, color) = match reason.as_str() {
                "done" | "assistant_stopped" => ("✓", Color::Green),
                "context_exhausted" | "interrupted" => ("▲", Color::Yellow),
                _ => ("✗", Color::Red),
            };
            vec![vec![
                s(
                    format!("{glyph} {reason}"),
                    fg(color).add_modifier(Modifier::BOLD),
                ),
                s(
                    format!("  · turn {} · session ${:.2}", live.turn, live.cost),
                    dim(),
                ),
            ]]
        }
        "error" => vec![vec![s(
            format!("✗ {} · {}", str_of(&v, "code"), str_of(&v, "message")),
            fg(Color::Red),
        )]],
        "process_end" => vec![vec![s(
            format!("process end · exit {}", str_of(&v, "exit_code")),
            dim(),
        )]],
        other => vec![vec![s(format!("[{other}]"), dim())]],
    }
}
