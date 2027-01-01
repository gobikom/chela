//! Shows chela's input queue when `process_start.input_events` is true.
//! Plain receipts pair by write order; framed receipts name the frame number.

use std::collections::{BTreeMap, BTreeSet, VecDeque};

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
    /// A taken command that opened no turn (a failed `/retry` or `/proposals approve`).
    NoTurn(&'static str),
    Rejected {
        seq: u64,
        not_delivered: bool,
    },
    ModelDone(u64),
    TurnBoundary,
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

#[derive(PartialEq, Eq)]
enum FrameState {
    Sent,
    Model,
    Queued,
    Steering,
    SettledSteer, // can still be promoted, but not reported at quit
    Leftover,
}

impl FrameState {
    fn inbox_steer(&self) -> bool {
        matches!(self, Self::Steering | Self::SettledSteer)
    }
}

struct FramedLine {
    text: String,
    echoed: bool,
    starts_turn: bool,
    steer: bool,
    state: FrameState,
}

#[derive(Default)]
pub struct InputQueue {
    frames: BTreeMap<u64, FramedLine>,
    // A count mismatch cannot tell us which framed lines to remove.
    framed_waiting: Option<usize>,
    /// Framed lines that `closed` listed as not run.
    listed: BTreeMap<u64, String>,
    /// Steers that `closed` listed as not confirmed sent (quit), by `input_seq`.
    listed_steers: BTreeSet<u64>,
    /// Written to chela, not yet answered by `input_received`, oldest first.
    sent: VecDeque<Sent>,
    /// BUX-3 #1351: lines echoed the old way while no `process_start` has come; listed
    /// as not run on close, paired (echoed) if chela then says it reports input.
    early: Vec<String>,
    /// Queued in chela, oldest first: `(input_seq, text, echoed)`. The text is `None`
    /// when the TUI never sent the line (replay, or a resync placeholder): count-only.
    strip: VecDeque<(u64, Option<String>, bool)>,
    /// Steers accepted into the inbox: `(input_seq, text, echoed, settled)`.
    steers: Vec<(u64, String, bool, bool)>,
    /// The line chela took last, `(input_seq, text, starts_turn, steer)`: a `not_delivered` can
    /// still follow, but only before it takes the next one.
    taken: Option<(u64, String, bool, bool)>,
}

/// First 80 chars, `\n`/`\t` flattened, cut on a char boundary (mirrors chela's
/// `ack_preview`).
/// Typed text as a row may show it: cleaned, then masked. Shorten only the result.
pub fn shown(text: &str) -> String {
    crate::scrub::scrub(&crate::events::sanitize(text.to_string()))
}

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
        crate::events::notice_style(dim()),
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

fn not_run(reason: &str, text: &str) -> Logical {
    closing_row(format!("not run ({reason}): {text}"))
}

impl InputQueue {
    pub fn sent_frame(
        &mut self,
        seq: u64,
        text: &str,
        echoed: bool,
        starts_turn: bool,
        steer: bool,
        model: bool,
    ) {
        let text = shown(text);
        self.frames.insert(
            seq,
            FramedLine {
                text,
                echoed,
                starts_turn,
                steer,
                state: if model {
                    FrameState::Model
                } else {
                    FrameState::Sent
                },
            },
        );
    }

    /// Whether the frame `seq` was taken as a new turn.
    pub fn taken_turn(&self, seq: u64) -> bool {
        matches!(self.taken, Some((n, _, true, _)) if n == seq)
    }

    /// The text of the line chela took last as a new turn, before its turn boundary.
    pub fn taken_text(&self) -> Option<&str> {
        let taken = self.taken.as_ref().filter(|(_, _, turn, _)| *turn);
        taken.map(|(_, text, ..)| text.as_str())
    }

    pub fn frames_busy(&self) -> bool {
        self.framed_waiting.unwrap_or(0) > 0
            || self.frames.values().any(|line| {
                matches!(line.state, FrameState::Sent | FrameState::Queued) && line.starts_turn
            })
    }

    pub fn apply_frame(&mut self, fact: InputFact) -> (Vec<Logical>, bool) {
        use FrameState::*;
        let mut rows = Vec::new();
        let mut starts_turn = false;
        match fact {
            InputFact::Received {
                seq,
                disposition,
                waiting,
            } => {
                let Some(line) = self
                    .frames
                    .get_mut(&seq)
                    .filter(|line| matches!(line.state, Sent | Model))
                else {
                    return (rows, false);
                };
                line.state = match disposition.as_str() {
                    "queue" | "steer_as_prompt" => Queued,
                    "steer" => Steering,
                    _ => return (rows, false),
                };
                self.framed_waiting = Some(waiting);
            }
            InputFact::Taken {
                seq,
                source,
                kind,
                waiting,
            } => {
                let merged = source == "steer";
                let Some(line) = self.frames.get(&seq).filter(|line| match source.as_str() {
                    "steer" => line.state.inbox_steer() || line.state == Sent && line.steer,
                    "user" => matches!(line.state, Queued | Sent | Model),
                    _ => false,
                }) else {
                    return (rows, false);
                };
                starts_turn = kind == "turn" || kind == "command" && line.starts_turn;
                let taken_text = starts_turn.then(|| (line.text.clone(), line.steer));
                if merged {
                    // A duplicate merged prompt is refused after the take, before turn_end.
                    self.frames
                        .retain(|n, line| !line.state.inbox_steer() || *n >= seq);
                    for (n, line) in &mut self.frames {
                        if line.state.inbox_steer() || *n == seq {
                            line.state = Leftover;
                        }
                    }
                    self.taken = taken_text.map(|(text, steer)| (seq, text, true, steer));
                } else if let Some(line) = self.frames.remove(&seq) {
                    self.frames.retain(|_, line| !line.state.inbox_steer());
                    match kind.as_str() {
                        "skip" | "quit" => rows.push(not_run(&kind, &line.text)),
                        _ => {
                            if !line.echoed {
                                echo(&mut rows, &line.text);
                            }
                            self.taken = Some((seq, line.text, starts_turn, line.steer));
                        }
                    }
                }
                self.framed_waiting = Some(waiting);
            }
            InputFact::Rejected { seq, not_delivered } => {
                if let Some(line) = self.frames.remove(&seq) {
                    self.taken.take_if(|(n, ..)| *n == seq);
                    self.no_longer_waits(line.state);
                    // A steer's rejection is the notice rows already written by `events`.
                    if !line.steer && (not_delivered || !line.echoed) {
                        rows.push(not_run(
                            if not_delivered {
                                "not_delivered"
                            } else {
                                "rejected"
                            },
                            &line.text,
                        ));
                    }
                } else if let Some((_, text, _, steer)) = self.taken.take_if(|(n, ..)| *n == seq) {
                    // A steer's rejection is the notice `events` already wrote.
                    if not_delivered && !steer {
                        rows.push(not_run("not_delivered", &text));
                    }
                }
            }
            InputFact::ModelDone(seq) => {
                self.taken.take_if(|(n, ..)| *n == seq);
                // Its receipts can be lost, then this is the first news of it.
                if let Some(line) = self.frames.remove(&seq) {
                    // It runs between turns, as at a take: no steer is left by then.
                    self.frames.retain(|_, line| !line.state.inbox_steer());
                    self.no_longer_waits(line.state);
                    if !line.echoed {
                        echo(&mut rows, &line.text);
                    }
                }
            }
            InputFact::TurnBoundary => {
                self.taken = None;
                self.frames.retain(|_, line| line.state != Leftover);
                for line in self
                    .frames
                    .values_mut()
                    .filter(|line| line.state == Steering)
                {
                    line.state = SettledSteer;
                }
            }
            InputFact::NoTurn(command) => self.no_turn(command),
            InputFact::Unpaired => {}
        }
        (rows, starts_turn)
    }

    /// `command` opened no turn. A prompt taken after it stays.
    fn no_turn(&mut self, command: &str) {
        self.taken
            .take_if(|(_, text, ..)| text.split_whitespace().next() == Some(command));
    }

    /// A frame left without a take, so no `waiting` came with it.
    fn no_longer_waits(&mut self, was: FrameState) {
        use FrameState::*;
        // The rest can still wait: a line without a receipt too, and the steers left at
        // the turn's end as one prompt.
        let count = |state| self.frames.values().filter(|l| l.state == state).count();
        let most = count(Queued)
            + count(Sent)
            + count(Model)
            + (count(Steering) + count(SettledSteer)).min(1);
        let left = |n: usize| n.saturating_sub((was == Queued) as usize).min(most);
        self.framed_waiting = self.framed_waiting.map(left);
    }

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
        for line in self.frames.values_mut() {
            line.echoed = true;
        }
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
        self.frames.clear();
        self.taken = None;
        self.framed_waiting = None;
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
        self.frames.len() + self.sent.iter().filter(|s| !cancel(s)).count()
    }

    #[cfg(test)]
    pub fn waiting(&self) -> usize {
        self.framed_waiting.unwrap_or(self.strip.len())
    }

    /// Whether chela may still hold a typed line that it did not start.
    pub fn may_run_more(&self) -> bool {
        let left = |l: &FramedLine| l.state != FrameState::Leftover;
        self.frames.values().any(left)
            || self.framed_waiting.is_some_and(|n| n > 0)
            || !(self.strip.is_empty() && self.sent.is_empty())
            || !(self.early.is_empty() && self.steers.is_empty())
    }

    /// The strip row: `⧗ queued (N): <oldest preview>`, or `None` when nothing waits.
    pub fn strip_text(&self) -> Option<String> {
        let (waiting, front) = if let Some(waiting) = self.framed_waiting {
            use FrameState::*;
            let front = self
                .frames
                .values()
                .find(|line| line.state == Queued)
                .map(|line| {
                    if line.steer {
                        let text = line.text.trim_start();
                        text.strip_prefix("/steer").unwrap_or(text).trim()
                    } else {
                        &line.text
                    }
                });
            (waiting, front)
        } else {
            (self.strip.len(), self.strip.front()?.1.as_deref())
        };
        if waiting == 0 {
            return None;
        }
        let mut row = format!("{} queued ({waiting})", glyph("⧗", "~"));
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
            InputFact::TurnBoundary => {
                // These steers may still be promoted, but no longer get a quit row.
                self.taken = None;
                self.steers
                    .iter_mut()
                    .for_each(|(_, _, _, settled)| *settled = true);
                return out;
            }
            InputFact::NoTurn(command) => {
                self.no_turn(command);
                return out;
            }
            InputFact::Rejected { .. } | InputFact::ModelDone(_) => return out,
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
                        self.steers.push((seq, steer, echoed, false));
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
                    for (_, text, echoed, _) in steers.into_iter().filter(|(s, ..)| *s >= seq) {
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
                                    self.taken = Some((seq, text.clone(), kind == "turn", false));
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
        // Receipt by the inbox is not proof the model read it.
        let steer_row = |text: &str| {
            let text = preview(&shown(text));
            closing_row(format!("steer not confirmed sent (quit): {text}"))
        };
        let mut steers = Vec::new();
        if reason == "quit" {
            for (seq, text, _, settled) in self.steers.drain(..) {
                if !settled {
                    self.listed_steers.insert(seq);
                    steers.push(steer_row(&text));
                }
            }
        }
        let listed_steers = &mut self.listed_steers;
        self.frames.retain(|seq, line| {
            if reason == "quit" && line.state == FrameState::Sent {
                listed_steers.insert(*seq); // its row is `not run`: chela can still take it
            }
            if reason == "quit" && line.state == FrameState::Steering {
                listed_steers.insert(*seq);
                steers.push(steer_row(&steer_text(&line.text)));
            }
            matches!(
                line.state,
                FrameState::Sent | FrameState::Model | FrameState::Queued
            )
        });
        let frames = std::mem::take(&mut self.frames);
        // An error while the quit is drawn closes the queue again.
        let listed = frames.iter().map(|(seq, line)| (*seq, line.text.clone()));
        self.listed.extend(listed);
        let frames = frames.into_values().map(|line| Some(line.text));
        self.framed_waiting = None;
        self.steers.clear();
        self.taken = None;
        // BUX-3 #1351: early lines first (they were typed first), then chela's queue,
        // then the lines it never answered.
        let early = self.early.drain(..).map(Some);
        let texts = self.strip.drain(..).map(|(_, t, _)| t);
        let unanswered = self.sent.drain(..).map(|s| s.text);
        early
            .chain(texts)
            .chain(unanswered)
            .filter(|t| !t.as_deref().is_some_and(is_cancel))
            .chain(frames)
            .filter(|t| count_only || t.is_some())
            .map(|t| {
                let tail = t.map(|t| format!(": {t}")).unwrap_or_default();
                closing_row(format!("not run ({reason}){tail}"))
            })
            .chain(steers)
            .collect()
    }

    /// Whether `closed` listed a line that chela can still say it took.
    pub fn may_be_taken(&self) -> bool {
        !self.listed.is_empty()
    }

    /// Whether `closed` already reported this steer.
    pub fn steer_listed(&self, seq: u64) -> bool {
        self.listed_steers.contains(&seq)
    }

    /// The text of a line listed as not run that chela took all the same, before it ended.
    pub fn taken_late(&mut self, event: &Value) -> Option<String> {
        let InputFact::Taken { seq, kind, .. } = InputFact::parse(event)? else {
            return None;
        };
        let text = self.listed.remove(&seq);
        text.filter(|_| !matches!(&*kind, "skip" | "quit"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn display_715_quit_steer_masks_before_shortening() {
        let secret = format!("ghp_{}", "F".repeat(36));
        let prefix = "a".repeat(55);
        let line = format!("/steer {prefix} {secret} trailing words");
        for framed in [false, true] {
            let mut queue = InputQueue::default();
            receive_steer(&mut queue, framed, 1, &line);
            assert_eq!(
                queue.closed("quit", false),
                [closing_row(format!(
                    "steer not confirmed sent (quit): {prefix} [REDACTED:github-token] …"
                ))],
                "framed={framed}"
            );
        }
    }

    #[test]
    fn display_715_settled_steer_is_not_listed_at_quit() {
        for framed in [false, true] {
            let mut queue = InputQueue::default();
            receive_steer(&mut queue, framed, 1, "/steer settled");
            if framed {
                queue.apply_frame(InputFact::TurnBoundary);
            } else {
                queue.apply(InputFact::TurnBoundary);
            }
            receive_steer(&mut queue, framed, 2, "/steer waiting");
            assert_eq!(
                queue.closed("quit", false),
                [closing_row(
                    "steer not confirmed sent (quit): waiting".into()
                )],
                "framed={framed}"
            );
        }
    }

    #[test]
    fn display_715_a_late_take_corrects_only_a_steer_listed_as_not_run() {
        // `(disposition, source of the late take, listed as not run)`
        for (disposition, source, listed) in [
            (Some("steer"), "steer", false),
            (None, "steer", true),
            (Some("steer_as_prompt"), "user", true),
        ] {
            let mut queue = InputQueue::default();
            queue.sent_frame(1, "/steer waiting", true, false, true, false);
            if let Some(disposition) = disposition {
                queue.apply_frame(InputFact::Received {
                    seq: 1,
                    disposition: disposition.into(),
                    waiting: 1,
                });
            }
            let rows = queue.closed("quit", false);
            assert_eq!(rows.len(), 1, "{disposition:?}");
            let text: String = rows[0].iter().map(|s| s.content.as_ref()).collect();
            assert_eq!(text.contains("not run (quit)"), listed, "{text}");
            let take = serde_json::json!({"type": "input_taken", "input_seq": 1, "source": source, "kind": "turn", "waiting": 0});
            assert_eq!(queue.taken_late(&take).is_some(), listed, "{disposition:?}");
        }
    }

    #[test]
    fn strip_removes_only_one_steer_prefix() {
        let mut queue = InputQueue::default();
        queue.sent_frame(1, "/steer/steer x", true, false, true, false);
        queue.apply_frame(InputFact::Received {
            seq: 1,
            disposition: "queue".into(),
            waiting: 1,
        });
        let strip = queue.strip_text().expect("queued");
        assert!(strip.ends_with(": /steer x"), "{strip}");
    }

    fn receive_steer(queue: &mut InputQueue, framed: bool, seq: u64, text: &str) {
        let fact = InputFact::Received {
            seq,
            disposition: "steer".into(),
            waiting: 0,
        };
        if framed {
            queue.sent_frame(seq, text, true, false, true, false);
            queue.apply_frame(fact);
        } else {
            queue.sent(text);
            queue.apply(fact);
        }
    }

    #[test]
    fn display_715_framed_quit_reports_only_the_unconfirmed_inbox_steer() {
        let mut queue = InputQueue::default();
        for (seq, text) in [(1, "/steer taken"), (2, "/steer waiting")] {
            queue.sent_frame(seq, text, true, false, true, false);
            queue.apply_frame(InputFact::Received {
                seq,
                disposition: "steer".into(),
                waiting: 0,
            });
        }
        queue.apply_frame(InputFact::Taken {
            seq: 1,
            source: "steer".into(),
            kind: "turn".into(),
            waiting: 0,
        });
        assert!(queue.closed("quit", false).is_empty());
        queue.sent_frame(3, "/steer waiting", true, false, true, false);
        queue.apply_frame(InputFact::Received {
            seq: 3,
            disposition: "steer".into(),
            waiting: 0,
        });
        assert_eq!(
            queue.closed("quit", false),
            [closing_row(
                "steer not confirmed sent (quit): waiting".into()
            )]
        );
    }

    #[test]
    fn plain_queue_still_pairs_by_write_order_and_echoes_on_take() {
        let mut queue = InputQueue::default();
        queue.sent("first plain");
        queue.sent("STOP");
        queue.sent("second plain");
        for (seq, disposition, waiting) in [(10, "queue", 1), (11, "stop", 1), (12, "queue", 2)] {
            queue.apply(InputFact::Received {
                seq,
                disposition: disposition.into(),
                waiting,
            });
        }
        let rows = queue.apply(InputFact::Taken {
            seq: 10,
            source: "user".into(),
            kind: "turn".into(),
            waiting: 1,
        });
        assert_eq!(rows, vec![echo_row("first plain"), vec![]]);
        assert!(queue
            .strip_text()
            .unwrap()
            .ends_with("queued (1): second plain"));
        let rows = queue.closed("quit", false);
        assert_eq!(
            rows,
            vec![closing_row("not run (quit): second plain".into())]
        );
    }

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
