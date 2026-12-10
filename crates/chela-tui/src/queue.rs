//! chela#1013 PR-B: the input queue as chela reports it (`process_start.input_events`).
//! A line is echoed when the REPL takes it (`input_taken`), not when typed; the strip shows
//! what still waits. chela decides what a line is (`input_received` disposition). Pairing:
//! each written line is pushed to `sent`, and chela answers each routed line with one
//! `input_received`, in order (`plain_input.rs` `InputEvents`). Contract (docs/DESIGN.md,
//! chela#1058 items 4 and 6): a `steer` applied mid-turn or dropped by a stop is never
//! taken, so `steers` is cleared by the next user take, not treated as a leak. chela writes
//! these events under its stdin reader's lock, so a client that stops reading stdout stops
//! chela reading stdin; the TUI reads stdout on its own thread. QUEUE-EXIT (docs/DESIGN.md):
//! a line leaves `sent`/`strip` only in `apply`/`closed`, by one exit E1-E8 with a row naming it.

use std::collections::VecDeque;

use ratatui::style::{Color, Modifier, Style};
use ratatui::text::Span;
use serde_json::Value;

use crate::events::{dim, glyph, Logical};

/// One `input_received` / `input_taken` event, parsed by `events::apply`.
#[derive(Debug, Clone, PartialEq)]
pub enum InputFact {
    Received {
        seq: u64,
        disposition: String,
        waiting: usize,
    },
    Taken {
        seq: u64,
        source: String,
        kind: String,
        waiting: usize,
    },
    Unpaired,
}

/// More waiting lines than anyone types: a larger `waiting` is malformed (a hostile
/// replay file must not grow the strip without bound).
const MAX_WAITING: u64 = 10_000;

impl InputFact {
    /// `None` when a field is missing, of the wrong type, `input_seq` is 0 (no known seq)
    /// or `waiting` is out of range: the caller shows it as malformed and the queue is
    /// left untouched.
    pub fn parse(v: &Value) -> Option<Self> {
        let seq = v
            .get("input_seq")
            .and_then(Value::as_u64)
            .filter(|s| *s > 0)?;
        let waiting = v.get("waiting").and_then(Value::as_u64);
        let waiting = waiting.filter(|w| *w <= MAX_WAITING)? as usize;
        let text = |k: &str| v.get(k).and_then(Value::as_str).map(str::to_string);
        match v.get("type").and_then(Value::as_str)? {
            "input_received" => Some(Self::Received {
                seq,
                disposition: text("disposition")?,
                waiting,
            }),
            "input_taken" => Some(Self::Taken {
                seq,
                source: text("source")?,
                kind: text("kind")?,
                waiting,
            }),
            _ => None,
        }
    }
}

/// The text a `/steer` line carries to the model (chela strips the command).
fn steer_text(line: &str) -> String {
    let rest = line.trim_start().strip_prefix("/steer").unwrap_or(line);
    rest.trim().to_string()
}

#[derive(Default)]
pub struct InputQueue {
    /// Written to chela, not yet answered by `input_received`. `None`: a line already
    /// echoed before chela said it reports input (BUX-2 r1), paired count-only.
    sent: VecDeque<Option<String>>,
    /// Queued in chela, oldest first: `(input_seq, text)`. The text is `None` when the
    /// TUI never sent the line (replay, or a resync placeholder): count-only.
    strip: VecDeque<(u64, Option<String>)>,
    /// Steers accepted into the running turn, `(input_seq, text)`.
    steers: Vec<(u64, String)>,
}

/// First 80 chars, `\n`/`\t` flattened, cut on a char boundary (mirrors chela's
/// `ack_preview`).
pub fn preview(text: &str) -> String {
    let flat: String = text
        .trim()
        .chars()
        .map(|c| if c == '\n' || c == '\t' { ' ' } else { c })
        .collect();
    match flat.char_indices().nth(80) {
        Some((at, _)) => format!("{}…", &flat[..at]),
        None => flat,
    }
}

pub fn note(text: String) -> Logical {
    vec![Span::styled(
        format!("  {} {text}", glyph("↳", "->")),
        dim(),
    )]
}

/// The `❯ text` row of a prompt.
pub fn echo_row(text: &str) -> Logical {
    let bold = Style::new().fg(Color::Cyan).add_modifier(Modifier::BOLD);
    vec![Span::styled("❯ ", bold), Span::raw(text.to_string())]
}

/// `❯ text` and a blank row, as the echo at submit was before chela#1013.
fn echo(out: &mut Vec<Logical>, text: &str) {
    out.extend([echo_row(text), vec![]]);
}

impl InputQueue {
    /// A line was written to chela's stdin (only after the write succeeded).
    pub fn sent(&mut self, text: &str) {
        self.sent.push_back(Some(text.replace('\n', " ")));
    }

    /// BUX-2 r1: chela never said it reports input, so the lines written so far are
    /// echoed the old way and leave the pairing; returns how many there were.
    pub fn forget_sent(&mut self) -> usize {
        self.sent.drain(..).count()
    }

    /// BUX-2 r1: chela said it reports input only after `n` lines were already echoed
    /// the old way; their receipts come first and pair count-only, never echoed again.
    pub fn echoed_before_start(&mut self, n: usize) {
        for _ in 0..n {
            self.sent.push_front(None);
        }
    }

    #[cfg(test)]
    pub fn waiting(&self) -> usize {
        self.strip.len()
    }

    /// The strip row: `⧗ queued (N): <oldest preview>`, or `None` when nothing waits.
    pub fn strip_text(&self) -> Option<String> {
        let (_, front) = self.strip.front()?;
        let mut row = format!("{} queued ({})", glyph("⧗", "~"), self.strip.len());
        if let Some(text) = front {
            row.push_str(": ");
            row.push_str(&preview(text));
        }
        Some(row)
    }

    /// Transcript rows for one fact; keeps the strip equal to chela's `waiting`.
    pub fn apply(&mut self, fact: InputFact) -> Vec<Logical> {
        let mut out = Vec::new();
        let mut resynced = false;
        let mut dropped = Vec::new();
        let waiting = match fact {
            InputFact::Unpaired => {
                let row = |t: String| note(format!("unconfirmed (malformed input_received): {t}"));
                return self
                    .sent
                    .pop_front()
                    .flatten()
                    .map(row)
                    .into_iter()
                    .collect();
            }
            InputFact::Received {
                seq,
                disposition,
                waiting,
            } => {
                let text = self.sent.pop_front().flatten();
                let steer = text.as_deref().map(steer_text).unwrap_or_default();
                let t = text
                    .as_ref()
                    .map_or(String::new(), |t| format!(": {}", preview(t)));
                match disposition.as_str() {
                    "queue" => self.strip.push_back((seq, text)),
                    "steer_as_prompt" => self.strip.push_back((seq, text.map(|_| steer))),
                    "stop" if t == ": STOP" => out.push(note("cancel requested".into())),
                    "stop" => out.push(note(format!("cancel requested{t}"))), // a mis-pairing
                    "steer" => {
                        out.push(note(format!("steer: {}", preview(&steer))));
                        self.steers.push((seq, steer));
                    }
                    "steer_rejected" => out.push(note(format!("steer refused (no text){t}"))),
                    // BUX-2 r1 (C1): the wire value is an enum; anything else is never
                    // shown (a replayed or untrusted file could carry a raw token in it).
                    _ => out.push(note(format!("input of an unknown disposition{t}"))),
                }
                waiting
            }
            InputFact::Taken {
                seq,
                source,
                kind,
                waiting,
            } => {
                // Fails open: a kind this TUI does not know is echoed.
                let shown = kind != "skip" && kind != "quit";
                if source == "steer" {
                    let steers = std::mem::take(&mut self.steers);
                    for (_, text) in steers.into_iter().filter(|(s, _)| *s >= seq) {
                        if shown && !text.is_empty() {
                            echo(&mut out, &text);
                        }
                    }
                } else {
                    self.steers.clear();
                    match self.strip.iter().position(|(s, _)| *s == seq) {
                        Some(at) => {
                            resynced = at > 0;
                            dropped.extend(self.strip.drain(..at).filter_map(|(_, t)| t));
                            match self.strip.pop_front() {
                                Some((_, Some(text))) if shown => echo(&mut out, &text),
                                Some((_, Some(t))) if !t.trim().is_empty() => {
                                    out.push(note(format!("not run ({kind}): {t}")))
                                }
                                _ => {}
                            }
                        }
                        // A count-only placeholder from an earlier resync stands for it.
                        None if self.strip.front().is_some_and(|(s, _)| *s == 0) => {
                            self.strip.pop_front();
                        }
                        None => resynced = true,
                    }
                }
                waiting
            }
        };
        if resynced || self.strip.len() != waiting {
            while self.strip.len() > waiting {
                dropped.extend(self.strip.pop_front().and_then(|(_, t)| t));
            }
            while self.strip.len() < waiting {
                self.strip.push_back((0, None));
            }
            out.push(note("input queue resynced".into()));
            for text in dropped {
                out.push(note(format!("not echoed: {}", text.replace('\n', " "))));
            }
        }
        out
    }

    /// E2 chela exit, E3 quit, E8 TUI error: `not run (<reason>)` rows (count-only: if asked).
    pub fn closed(&mut self, reason: &str, count_only: bool) -> Vec<Logical> {
        self.steers.clear();
        let texts = self.strip.drain(..).map(|(_, t)| t);
        let unanswered = self.sent.drain(..);
        texts
            .chain(unanswered)
            .filter(|t| count_only || t.is_some())
            .map(|t| {
                let tail = t.map(|t| format!(": {t}")).unwrap_or_default();
                vec![Span::styled(format!("  not run ({reason}){tail}"), dim())]
            })
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// T15 (B15): Thai is cut on a char boundary at 80 chars; newlines and tabs flatten.
    #[test]
    fn preview_is_char_safe() {
        let thai = "สวัสดี".repeat(20);
        let p = preview(&thai);
        assert_eq!(p.chars().count(), 81);
        assert!(p.ends_with('…'));
        assert_eq!(preview("a\nb\tc"), "a b c");
        assert_eq!(preview("short"), "short");
    }
}
