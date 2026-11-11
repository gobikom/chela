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
        // chela#844 W3-2: reads the wire's before_tokens/after_tokens — this
        // arm previously read `before`/`after`, keys the wire never sends, so
        // both numbers rendered empty on every compaction.
        "compact" => vec![vec![s(
            format!(
                "──── ⟲ compacted {} → {} ────",
                str_of(&v, "before_tokens"),
                str_of(&v, "after_tokens")
            ),
            fg(Color::Cyan),
        )]],
        // chela#844 W3-2 round 2 (I2): the manual /compact outcomes that emit no
        // `compact` event. Without this arm they were invisible here — the
        // child's stderr (where the text-mode report line goes) is redirected
        // to tui-stderr-<pid>.log and shown only when the child exits.
        "compact_notice" => {
            let code = str_of(&v, "code");
            let reason = str_of(&v, "reason");
            // chela#849 round 5 (C1): a per-code match arm for the `reason`
            // field is exactly how `compact_hook_failed` lost it — this arm
            // was added for `compact_blocked` only, and any later code
            // without its own arm fell through to the bare code string with
            // no indication of why. Rendering generically — ANY code whose
            // event carries a non-empty `reason` shows it — makes that class
            // of drop impossible: a future code needs no new arm here.
            let base = match code.as_str() {
                "compact_noop" => "nothing to compact yet".to_string(),
                "compact_interrupted" => "interrupted — history untouched".to_string(),
                "compact_blocked" => "blocked".to_string(),
                "compact_hook_failed" => "hook failed (fail-open)".to_string(),
                other => other.to_string(),
            };
            let label = if reason.is_empty() {
                base
            } else {
                format!("{base} — {reason}")
            };
            vec![vec![s(
                format!("──── ⟲ /compact: {label} ────"),
                fg(Color::Cyan),
            )]]
        }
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

#[cfg(test)]
mod tests {
    use super::{apply, Live};

    /// chela#844 W3-2 (B9): the `compact` event renders the rule line with
    /// the wire's `before_tokens`/`after_tokens` — the arm previously read
    /// `before`/`after`, keys the wire never sends, so both numbers rendered
    /// empty on every compaction.
    #[test]
    fn compact_event_renders_the_rule_line() {
        let mut live = Live {
            model: String::new(),
            busy: false,
            tool: None,
            turn: 0,
            cost: 0.0,
            events: 0,
            last_event: None,
        };
        let lines = apply(
            r#"{"type":"compact","before_tokens":900,"after_tokens":300}"#,
            &mut live,
        );
        assert_eq!(lines.len(), 1, "the rule line must be exactly one row");
        let text: String = lines[0].iter().map(|span| span.content.clone()).collect();
        assert!(text.contains("compacted"), "rule line missing: {text}");
        assert!(
            text.contains("900") && text.contains("300"),
            "token numbers missing: {text}"
        );
    }

    /// chela#844 W3-2 round 2 (I2): the manual /compact outcomes that emit no
    /// `compact` event must render — before this arm they were invisible in
    /// the TUI (the child's stderr goes to a log file shown only on exit).
    #[test]
    fn compact_notice_renders_a_rule_line() {
        let mut live = Live {
            model: String::new(),
            busy: false,
            tool: None,
            turn: 0,
            cost: 0.0,
            events: 0,
            last_event: None,
        };
        let lines = apply(
            r#"{"type":"compact_notice","code":"compact_noop"}"#,
            &mut live,
        );
        assert_eq!(lines.len(), 1, "the notice must be exactly one row");
        let text: String = lines[0].iter().map(|span| span.content.clone()).collect();
        assert!(text.contains("/compact"), "notice line missing: {text}");
        assert!(
            text.contains("nothing to compact yet"),
            "noop wording missing: {text}"
        );

        let lines = apply(
            r#"{"type":"compact_notice","code":"compact_interrupted"}"#,
            &mut live,
        );
        let text: String = lines[0].iter().map(|span| span.content.clone()).collect();
        assert!(
            text.contains("interrupted"),
            "interrupted wording missing: {text}"
        );
    }

    /// chela#844 W3-3 round 3 (review E): a `"compact_blocked"` notice must
    /// render its `reason` — chela-tui has no stderr fallback, so without
    /// this arm the viewer saw only the bare code with no indication of why
    /// the compaction was blocked.
    #[test]
    fn compact_blocked_notice_renders_its_reason() {
        let mut live = Live {
            model: String::new(),
            busy: false,
            tool: None,
            turn: 0,
            cost: 0.0,
            events: 0,
            last_event: None,
        };
        let lines = apply(
            r#"{"type":"compact_notice","code":"compact_blocked","reason":"not ready: handoff stale"}"#,
            &mut live,
        );
        assert_eq!(lines.len(), 1, "the notice must be exactly one row");
        let text: String = lines[0].iter().map(|span| span.content.clone()).collect();
        assert!(
            text.contains("not ready: handoff stale"),
            "blocked reason missing: {text}"
        );

        // Boundary: no `reason` field at all must still render, not panic or
        // show an empty gap.
        let lines = apply(
            r#"{"type":"compact_notice","code":"compact_blocked"}"#,
            &mut live,
        );
        let text: String = lines[0].iter().map(|span| span.content.clone()).collect();
        assert!(text.contains("blocked"), "fallback wording missing: {text}");
    }

    /// chela#849 round 5 (C1): `"compact_hook_failed"` had no arm of its own,
    /// so it fell through to the bare code string and silently dropped
    /// `reason` — the exact defect family (a hook outcome lost on its way to
    /// a consumer) the Invariant O re-plan exists to make impossible. The fix
    /// renders `reason` generically for any code, so this is covered without
    /// a dedicated per-code branch.
    #[test]
    fn compact_hook_failed_notice_renders_its_reason() {
        let mut live = Live {
            model: String::new(),
            busy: false,
            tool: None,
            turn: 0,
            cost: 0.0,
            events: 0,
            last_event: None,
        };
        let lines = apply(
            r#"{"type":"compact_notice","code":"compact_hook_failed","reason":"hook timed out"}"#,
            &mut live,
        );
        assert_eq!(lines.len(), 1, "the notice must be exactly one row");
        let text: String = lines[0].iter().map(|span| span.content.clone()).collect();
        assert!(
            text.contains("hook timed out"),
            "hook-failed reason missing: {text}"
        );

        // Boundary: no `reason` field at all must still render, not panic or
        // show an empty gap.
        let lines = apply(
            r#"{"type":"compact_notice","code":"compact_hook_failed"}"#,
            &mut live,
        );
        let text: String = lines[0].iter().map(|span| span.content.clone()).collect();
        assert!(
            text.contains("hook failed"),
            "fallback wording missing: {text}"
        );
    }

    /// chela#849 round 5 (I3): every `test_outcome_*` matrix cell in
    /// chela-kernel asserts only the observer callback, not the actual bytes
    /// that reach chela-tui — the matrix cannot literally extend into this
    /// crate (`chela-kernel` has no dependency path to `chela-tui`, nor the
    /// reverse, by design: see `events.rs`'s header). This is the crate-legal
    /// substitute: a real `Event::CompactNotice` through the real
    /// `StreamEmitter`, decoded by this crate's real `apply()` — proving the
    /// serialize-to-render path end-to-end instead of asserting on hand-built
    /// JSON, which is what let C1 (the dropped `compact_hook_failed` reason)
    /// go unnoticed through three prior review rounds.
    ///
    /// unix-only: `chela-transport` (this test's dev-dependency) calls `libc`
    /// unconditionally in `session_spool` and does not compile on Windows —
    /// matches the `[target.'cfg(unix)'.dev-dependencies]` split in this
    /// crate's `Cargo.toml`, so the windows-latest `tui-matrix` job never
    /// tries to build it.
    #[test]
    #[cfg(unix)]
    fn compact_hook_failed_round_trips_through_the_real_wire_format() {
        use std::io::Write;
        use std::sync::{Arc, Mutex};

        #[derive(Clone, Default)]
        struct Recorder(Arc<Mutex<Vec<u8>>>);
        impl Write for Recorder {
            fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
                self.0.lock().expect("lock").extend_from_slice(buf);
                Ok(buf.len())
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }

        let recorder = Recorder::default();
        let emitter = chela_transport::StreamEmitter::new(Box::new(recorder.clone()), "test-agent");
        emitter
            .emit(&chela_transport::Event::CompactNotice {
                code: "compact_hook_failed".to_string(),
                reason: Some("hook timed out".to_string()),
                trigger: "auto".to_string(),
            })
            .expect("emit");

        let wire = String::from_utf8(recorder.0.lock().expect("lock").clone()).expect("utf8");
        let line = wire.lines().next().expect("a line");

        let mut live = Live {
            model: String::new(),
            busy: false,
            tool: None,
            turn: 0,
            cost: 0.0,
            events: 0,
            last_event: None,
        };
        let lines = apply(line, &mut live);
        assert_eq!(lines.len(), 1, "the notice must be exactly one row");
        let text: String = lines[0].iter().map(|span| span.content.clone()).collect();
        assert!(
            text.contains("hook timed out"),
            "reason lost across the real wire format: {text}"
        );
    }
}
