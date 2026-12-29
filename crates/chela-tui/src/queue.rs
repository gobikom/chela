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

use crate::events::{closing_row, dim, glyph, Logical};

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

/// BUX-3 #1351 tester r1: `STOP` cancels a turn and is never a prompt, so it never waits
/// and is never listed as not run. It stays in the pairing (chela answers it too).
fn is_cancel(text: &str) -> bool {
    text.trim() == "STOP"
}

/// A line written to chela, not yet answered by `input_received`.
struct Sent {
    text: Option<String>,
    /// BUX-3 #1351: already echoed the old way before chela said it reports input
    /// (BUX-2 r1), so taking it never echoes it again.
    echoed: bool,
}

#[derive(Default)]
pub struct InputQueue {
    /// Written to chela, not yet answered by `input_received`, oldest first.
    sent: VecDeque<Sent>,
    /// BUX-3 #1351: lines echoed the old way while no `process_start` has come; listed
    /// as not run on close, paired (echoed) if chela then says it reports input.
    early: Vec<String>,
    /// Queued in chela, oldest first: `(input_seq, text, echoed)`. The text is `None`
    /// when the TUI never sent the line (replay, or a resync placeholder): count-only.
    strip: VecDeque<(u64, Option<String>, bool)>,
    /// Steers accepted into the running turn, `(input_seq, text, echoed)`.
    steers: Vec<(u64, String, bool)>,
}

/// First 80 chars, `\n`/`\t` flattened, cut on a char boundary (mirrors chela's
/// `ack_preview`).
pub fn preview(text: &str) -> String {
    let flat: String = text
        .trim()
        .chars()
        .map(|c| if c == '\n' || c == '\t' { ' ' } else { c })
        .collect();
    shorten(flat)
}

pub(crate) fn shorten(text: String) -> String {
    match text.char_indices().nth(80) {
        Some((at, _)) => format!("{}…", &text[..at]),
        None => text,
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
        let text = Some(text.replace('\n', " "));
        self.sent.push_back(Sent {
            text,
            echoed: false,
        });
    }

    /// BUX-2 r1: chela never said it reports input, so the lines written so far are
    /// echoed the old way and leave the pairing; returns how many there were. BUX-3
    /// #1351: their texts are kept as early lines until chela starts or the TUI closes.
    pub fn forget_sent(&mut self) -> usize {
        let n = self.sent.len();
        self.early
            .extend(self.sent.drain(..).filter_map(|s| s.text));
        n
    }

    /// BUX-3 #1351: a line echoed the old way before any `process_start`.
    pub fn early(&mut self, text: &str) {
        self.early.push(text.replace('\n', " "));
    }

    /// BUX-3 #1351: a `process_start` without input events: which early lines ran is
    /// unknown, so none is listed as not run.
    pub fn forget_early(&mut self) {
        self.early.clear();
    }

    /// BUX-2 r1: chela said it reports input only after the early lines were already
    /// echoed the old way; their receipts come first and pair by text (BUX-3 #1351),
    /// never echoed again.
    pub fn echoed_before_start(&mut self) {
        for text in self.early.drain(..).rev() {
            self.sent.push_front(Sent {
                text: Some(text),
                echoed: true,
            });
        }
    }

    /// BUX-3 #1351: lines written to chela and not yet answered.
    pub fn unanswered(&self) -> usize {
        let cancel = |s: &&Sent| s.text.as_deref().is_some_and(is_cancel);
        self.sent.iter().filter(|s| !cancel(s)).count()
    }

    #[cfg(test)]
    pub fn waiting(&self) -> usize {
        self.strip.len()
    }

    /// The strip row: `⧗ queued (N): <oldest preview>`, or `None` when nothing waits.
    pub fn strip_text(&self) -> Option<String> {
        let (_, front, _) = self.strip.front()?;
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
                    .and_then(|s| s.text)
                    .map(row)
                    .into_iter()
                    .collect();
            }
            InputFact::Received {
                seq,
                disposition,
                waiting,
            } => {
                let (text, echoed) = self
                    .sent
                    .pop_front()
                    .map_or((None, false), |s| (s.text, s.echoed));
                let steer = text.as_deref().map(steer_text).unwrap_or_default();
                let t = text
                    .as_ref()
                    .map_or(String::new(), |t| format!(": {}", preview(t)));
                match disposition.as_str() {
                    "queue" => self.strip.push_back((seq, text, echoed)),
                    "steer_as_prompt" => {
                        self.strip.push_back((seq, text.map(|_| steer), echoed));
                    }
                    "stop" if t == ": STOP" => out.push(note("cancel requested".into())),
                    "stop" => out.push(note(format!("cancel requested{t}"))), // a mis-pairing
                    "steer" => {
                        out.push(note(format!("steer: {}", preview(&steer))));
                        self.steers.push((seq, steer, echoed));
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
                    for (_, text, echoed) in steers.into_iter().filter(|(s, _, _)| *s >= seq) {
                        // PR #1353 r5: a steer echoed during the start wait shows once.
                        if shown && !echoed && !text.is_empty() {
                            echo(&mut out, &text);
                        }
                    }
                } else {
                    self.steers.clear();
                    match self.strip.iter().position(|(s, _, _)| *s == seq) {
                        Some(at) => {
                            resynced = at > 0;
                            // PR #1353 r7 S1: a line echoed during the start wait is
                            // not reported `not echoed` (also below).
                            let drained = self.strip.drain(..at);
                            dropped.extend(drained.filter_map(|(_, t, e)| t.map(|t| (t, e))));
                            match self.strip.pop_front() {
                                Some((_, Some(text), echoed)) if shown => {
                                    if !echoed {
                                        echo(&mut out, &text);
                                    }
                                }
                                Some((_, Some(t), _)) if !t.trim().is_empty() => {
                                    out.push(note(format!("not run ({kind}): {t}")))
                                }
                                _ => {}
                            }
                        }
                        // A count-only placeholder from an earlier resync stands for it.
                        None if self.strip.front().is_some_and(|(s, _, _)| *s == 0) => {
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
                dropped.extend(
                    self.strip
                        .pop_front()
                        .and_then(|(_, t, e)| t.map(|t| (t, e))),
                );
            }
            while self.strip.len() < waiting {
                self.strip.push_back((0, None, false));
            }
            out.push(note("input queue resynced".into()));
            // PR #1353 r8 S1: a line echoed during the start wait says it did not run.
            for (text, echoed) in dropped {
                let what = if echoed {
                    "not run (resync)"
                } else {
                    "not echoed"
                };
                out.push(note(format!("{what}: {}", text.replace('\n', " "))));
            }
        }
        out
    }

    /// E2 chela exit, E3 quit, E8 TUI error: `not run (<reason>)` rows (count-only: if asked).
    pub fn closed(&mut self, reason: &str, count_only: bool) -> Vec<Logical> {
        self.steers.clear();
        // BUX-3 #1351: early lines first (they were typed first), then chela's queue,
        // then the lines it never answered.
        let early = self.early.drain(..).map(Some);
        let texts = self.strip.drain(..).map(|(_, t, _)| t);
        let unanswered = self.sent.drain(..).map(|s| s.text);
        early
            .chain(texts)
            .chain(unanswered)
            .filter(|t| count_only || t.is_some())
            .filter(|t| !t.as_deref().is_some_and(is_cancel))
            .map(|t| {
                let tail = t.map(|t| format!(": {t}")).unwrap_or_default();
                closing_row(format!("not run ({reason}){tail}"))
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
