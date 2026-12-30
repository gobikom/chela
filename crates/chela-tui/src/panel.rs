//! The work panel (#468): ctrl+t shows it in place of the input box. Its first two tabs
//! come from events the session already sends: the sub-agents with the agent definitions,
//! and the skills. It only reads; Enter on a skill edits the draft (`on_panel_key`).

use ratatui::layout::Rect;
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::Line;
use ratatui::widgets::{Block, Paragraph};
use ratatui::Frame;
use std::rc::Rc;
use std::time::{Duration, Instant};
use unicode_segmentation::UnicodeSegmentation;

use crate::events::{self, AgentRun, Listed, Live};
use crate::thai_words::{self, field_display as shown};
use crate::{cells, fit_spans, ledger, slash, take_graphemes};

pub const TABS: [&str; 4] = ["Agents", "Skills", "Tasks", "MCP"];
/// The index of the Skills tab in `TABS`.
pub const SKILLS: usize = 1;
pub const TASKS: usize = 2; // #469: `ledger` reads this tab and the next, MCP, on a key
/// The widest padded column, in cells; a longer cell pushes the rest of its own row right.
const COL_CELLS: usize = 24;

/// The cells of one row, left to right, before the selection mark and the cut to the width.
type Row = Vec<(String, Style)>;

/// The open panel: the tab shown (an index into `TABS`) and the selected row of it.
#[derive(Default)]
pub struct Panel {
    pub tab: usize,
    pub selected: usize,
    pub told: bool,               // the kept-draft notice was written for the last key
    pub confirm: Option<Confirm>, // #470: the action that waits for `y`
    pub page: usize,              // the list rows of the last frame: what PageUp/PageDown move
    pub ended: Option<&'static str>, // why a question ended by itself; the frame tells it once
    red: bool,                    // the red row was drawn in the last frame
    anchor: Option<(usize, usize, String)>, // tab, index and id of the selected row of a list read
    made: Option<(Made, Rc<Vec<Row>>)>, // #521: the rows of a list read, made once for each read
}

/// #521: what the rows of a Tasks or MCP list are made from: the tab, which answer (how many came,
/// when the last came), how many rows it has, and the display modes (ASCII, the dim style).
type Made = (usize, u64, Option<Instant>, usize, bool, Style);

/// #470: an action that waits for `y`, for `CONFIRM_FOR` from its key (the last part) at most: which of
/// `ledger::ACTIONS`, the row then selected (its last cell: the id passed), since when it is drawn whole.
pub type Confirm = (usize, Vec<String>, Option<Instant>, Instant);
pub const CONFIRM_FOR: Duration = Duration::from_secs(30);

/// #470: the rows of a Tasks or MCP tab as read: the cells drawn, then the id chela may be given.
pub fn read(tab: usize, live: &Live) -> impl Iterator<Item = &Vec<String>> {
    let read = live.work.tabs.get(tab.wrapping_sub(TASKS));
    let rows = read.and_then(|read| read.got.as_ref()?.1.as_ref().ok());
    rows.into_iter().flatten()
}

/// The skills Enter can use: the ones the slash list offers (`slash::items`), so a skill
/// named like a command or like an earlier skill is left out, as it is there.
pub fn skills(live: &Live) -> Vec<&Listed> {
    let offered = slash::items(&live.skills).split_off(slash::COMMANDS.len());
    let def = |item: slash::Item| live.skills.iter().find(|def| def.0 == item.name);
    offered.into_iter().filter_map(def).collect()
}

/// One row from the texts of its cells and their styles.
fn row<const N: usize>(texts: [String; N], styles: [Style; N]) -> Row {
    texts.into_iter().zip(styles).collect()
}

/// Every cell but a row's last padded to the widest of its column (at most `COL_CELLS`), with two
/// blanks after it; with `cut`, a longer cell is cut to the column with an ellipsis, so it cannot
/// push the cells after it off the row. The rows of one table have the same number of cells.
fn table(mut rows: Vec<Row>, cut: bool) -> Vec<Row> {
    let dots = events::glyph("…", "...");
    for column in 0..rows.first().map_or(0, |row| row.len() - 1) {
        for row in &mut rows {
            let text = &mut row[column].0;
            if cut && cells(text) > COL_CELLS {
                *text = take_graphemes(text, COL_CELLS - cells(dots)) + dots;
            }
        }
        let widest = rows.iter().map(|row| cells(&row[column].0).min(COL_CELLS));
        let widest = widest.max().unwrap_or(0);
        for row in &mut rows {
            let pad = widest.saturating_sub(cells(&row[column].0)) + 2;
            row[column].0.push_str(&" ".repeat(pad));
        }
    }
    rows
}

/// Name, source (after `label`, when there is one) and description of each definition.
fn listed<'a>(defs: impl Iterator<Item = &'a Listed>, label: &str) -> Vec<Row> {
    let styles = [Style::new(), events::dim(), events::dim()];
    let def = |(name, line, source): &Listed| {
        let source = format!("{label}{}", shown(source));
        row([shown(name), source, shown(line)], styles)
    };
    table(defs.map(def).collect(), false)
}

/// Type, model, state, tool count with the kind of the last tool, and seconds.
fn run_row(run: &AgentRun) -> Row {
    let dim = events::dim();
    let state = match (run.running, run.state.as_str()) {
        (true, _) => events::fg(Color::Cyan),
        (false, "ok") => dim,
        _ => events::fg(Color::Red),
    };
    // A running row counts from its start, so it shows a time before the first progress and ticks.
    let secs = run
        .since
        .filter(|_| run.running)
        .map(|at| at.elapsed().as_secs());
    // Whole seconds, rounded down: a row reads 0s until a full second has passed.
    let secs = secs
        .map(|s| format!("{s}s"))
        .or_else(|| run.secs.map(|s| format!("{s:.0}s")));
    let secs = secs.unwrap_or_default();
    let [kind, model, at] = [&run.kind, &run.model, &run.state].map(|text| shown(text));
    let styles = [Style::new(), dim, state, dim, dim];
    let work = if run.reason.is_empty() {
        run.work.clone()
    } else {
        run.reason.clone()
    };
    row([kind, model, at, work, secs], styles)
}

/// #469: the rows of a Tasks or MCP answer, the id or the name first, without the last `hidden` cells.
fn work_rows(read: &ledger::Tab, hidden: usize, cut: bool) -> Vec<Row> {
    let cell =
        |(at, text): (usize, &String)| (shown(text), [Style::new(), events::dim()][at.min(1)]);
    let row = |cells: &[String]| cells.iter().enumerate().map(cell).collect();
    // #521: a failed read keeps the rows of the one before it on screen.
    let items = read.got.iter().flat_map(|got| got.1.iter().flatten());
    let items = items.chain(read.kept.iter().flat_map(|kept| &kept.1));
    let items = items.map(|cells| &cells[..cells.len().saturating_sub(hidden)]); // not `ids`
    table(items.map(row).collect(), cut)
}

/// #469: the row over a Tasks or MCP list: what was read and how long ago, since the list
/// is a snapshot that only `r` or choosing the tab reads again. The longest form that fits
/// `width` with the reason of a failed read after it (a longer form gives way, so the reason shows first);
/// the reason comes last, so a cut takes it and not the way to read again.
fn heading(tab: usize, read: &ledger::Tab, width: usize) -> String {
    heading_on(tab, read, width, cfg!(unix))
}

/// `heading` on a system that is `unix` or not: #521 off unix `chela mcp` is refused, so the MCP tab
/// says it is not available there, in place of an error that no `r` can mend.
fn heading_on(tab: usize, read: &ledger::Tab, width: usize, unix: bool) -> String {
    if !unix && tab > TASKS {
        return "configured MCP servers: not available on this system".into();
    }
    let what = ["tasks in the work folder", "configured MCP servers"][tab - TASKS];
    let again = ["r reads", "reading"][usize::from(read.reading.is_some())];
    let Some((at, got)) = &read.got else {
        return format!("{again} the {what}");
    };
    let n = match got.as_ref().map(Vec::len) {
        Err(_) if read.kept.is_some() => "not read, the last list is shown".to_string(),
        Err(_) => "not read".to_string(),
        Ok(0) => "none".to_string(),
        // The read asks for no more than this, so exactly this many cannot be told from more.
        Ok(ledger::MAX_ROWS) => format!("{}, the most shown", ledger::MAX_ROWS),
        Ok(n) => n.to_string(),
    };
    // #521: of a failed read, the age of the rows that are shown, not of the failure.
    let at = read.kept.as_ref().map_or(at, |kept| &kept.0);
    let (dot, age) = (events::glyph("·", "-"), at.elapsed().as_secs());
    let why = got
        .as_ref()
        .err()
        .map_or(String::new(), |why| format!(" {dot} {why}"));
    let short = format!("{n} {dot} {again} again");
    let mid = format!("{what}: {short}");
    let full = format!("{mid} {dot} as of {age}s ago");
    let fits = [full, mid, short.clone()]
        .into_iter()
        .find(|text| cells(text) + cells(&why) <= width);
    fits.unwrap_or(short) + &why
}

/// #547: the escaped char at the start of `s`, as `field_display` writes it in the display mode in
/// use (`⟨U+0007⟩`, `⟨U+FF9E×100⟩`; ASCII `<U+0007>`, `<U+FF9E x100>`): its length. Only text
/// byte for byte the same as such an escape counts; a typed `<U+`, `>` or `⟨` is plain text.
fn escaped(s: &str) -> Option<usize> {
    let (open, times, close) = match events::ascii() {
        true => ("<U+", " x", '>'),
        false => ("⟨U+", "×", '⟩'),
    };
    let body = s.strip_prefix(open)?;
    let body = &body[..body.find(close)?];
    let (code, n) = body
        .split_once(times)
        .map_or((body, None), |(c, n)| (c, Some(n)));
    let code = char::from_u32(u32::from_str_radix(code, 16).ok()?)? as u32;
    let n = n
        .map(str::parse::<usize>)
        .transpose()
        .ok()?
        .filter(|n| *n > 1);
    let n = n.map_or(String::new(), |n| format!("{times}{n}"));
    let made = format!("{open}{code:04X}{n}{close}");
    s.starts_with(&made).then_some(made.len())
}

/// #547: `text` in rows of at most `first` cells, then of `rest`, each filled as `wrap` fills it:
/// a Thai word is one unit, any other char is one, and so is an escaped char (`escaped`), which
/// is never split over two rows. A unit wider than a next row is cut by its chars, the one case
/// where it cannot be kept whole (on a row that has room for it whole, that cuts nothing). The
/// rows hold the whole text, in order.
fn fold(text: &str, first: usize, rest: usize) -> Vec<String> {
    let open = ["⟨U+", "<U+"][usize::from(events::ascii())];
    let (mut units, mut left, mut from) = (Vec::new(), text, 0);
    while let Some(at) = left[from..].find(open).map(|at| from + at) {
        let Some(len) = escaped(&left[at..]) else {
            from = at + open.len();
            continue;
        };
        units.extend(thai_words::segment(&left[..at]));
        units.push(left[at..at + len].to_string());
        (left, from) = (&left[at + len..], 0);
    }
    units.extend(thai_words::segment(left));
    let (mut rows, mut room, mut used, rest) = (vec![String::new()], first.max(2), 0, rest.max(2));
    for unit in units {
        let parts: Vec<String> = match thai_words::width(&unit) > rest {
            true => unit.graphemes(true).map(str::to_string).collect(),
            false => vec![unit],
        };
        for part in parts {
            let w = thai_words::width(&part);
            // A part is at most `rest` wide, so the next row holds it; only a short first row is
            // ever left empty, never a text cut at the edge.
            if used + w > room {
                (room, used) = (rest, 0);
                rows.push(String::new());
            }
            rows.last_mut().expect("a row").push_str(&part);
            used += w;
        }
    }
    rows
}

/// #547: `text` in rows of `width`, the first as it is, each next one led by `lead` (four cells).
/// The command's `lead` is `  ⎿ ` (ASCII `  + `): a wrapped row of it is seen as one, and is no new
/// row nor a row of the request's own text (`    `). Typed in a text, `⎿` is escaped: only the UI draws it.
/// A `command`'s blank at the end or start of a row is named (`⟨U+0020⟩`), or it would not be seen.
fn hang(text: &str, width: usize, lead: &str, command: bool) -> Vec<String> {
    let blank = events::glyph("⟨U+0020⟩", "<U+0020>");
    for slack in [0, 2 * cells(blank)] {
        let room = |at: usize| width.saturating_sub(slack + 4 * usize::from(at > 0));
        let mut rows = fold(text, room(0), room(1));
        for at in 1..rows.len().min(usize::from(command) * rows.len()) {
            if let Some(head) = rows[at - 1].strip_suffix(' ') {
                rows[at - 1] = format!("{head}{blank}");
            }
            if let Some(tail) = rows[at].strip_prefix(' ') {
                rows[at] = format!("{blank}{tail}");
            }
        }
        let fits = rows
            .iter()
            .enumerate()
            .all(|(at, row)| cells(row) <= room(at) + slack);
        if fits || slack > 0 {
            let next = rows.split_off(1);
            return rows
                .into_iter()
                .chain(next.into_iter().map(|row| format!("{lead}{row}")))
                .collect();
        }
    }
    unreachable!()
}

impl Panel {
    /// The rows of the open tab; the selection never passes the last one. Agents: the
    /// running sub-agents, newest first, then the ended ones, then the definitions.
    pub fn rows(&mut self, live: &Live) -> Rc<Vec<Row>> {
        let rows = match self.tab {
            0 => {
                let runs = live.agent_runs.iter().rev();
                let (on, off): (Vec<_>, Vec<_>) = runs.partition(|run| run.running);
                let mut rows = table(on.into_iter().chain(off).map(run_row).collect(), true);
                let label = format!("definition {} ", events::glyph("·", "-"));
                rows.extend(listed(live.agent_defs.iter(), &label));
                Rc::new(rows)
            }
            SKILLS => Rc::new(listed(skills(live).into_iter(), "")),
            tab => {
                // #521: up to 500 rows, made again only when a read came or a display mode changed.
                let read = &live.work.tabs[(tab - TASKS).min(1)];
                let got = read.got.as_ref();
                let n = got.map_or(0, |got| got.1.as_ref().map_or(0, Vec::len));
                let made = (
                    tab,
                    read.reads,
                    got.map(|got| got.0),
                    n,
                    events::ascii(),
                    events::dim(),
                );
                let kept = self.made.take().filter(|kept| kept.0 == made);
                let rows = kept.map_or_else(
                    || Rc::new(work_rows(read, 4 - tab.min(3), tab > TASKS)),
                    |kept| kept.1,
                );
                self.made = Some((made, rows.clone()));
                rows
            }
        };
        let was = self.selected;
        self.selected = self.selected.min(rows.len().saturating_sub(1));
        // #527: the mark stays on the task or server it was on when the list is read again and its
        // rows move; a key that moved the mark (the index is not the one noted) is what counts.
        let tab = self.tab;
        let ids = || read(tab, live).filter_map(|row| row.last());
        if let Some((tab, at, id)) = self.anchor.take() {
            let moved = ids().position(|now| *now == id);
            let moved = moved.filter(|_| (tab, at) == (self.tab, was));
            self.selected = moved.unwrap_or(self.selected);
        }
        self.anchor = ids()
            .nth(self.selected)
            .map(|id| (self.tab, self.selected, id.clone()));
        rows
    }

    /// #470: the action that waits for `y`. It is dropped when its row left the list or changed in
    /// any cell, or its key was pressed `CONFIRM_FOR` ago; any key drops it too (`on_panel_key`).
    pub fn pending(&mut self, live: &Live) -> Option<&mut Confirm> {
        let asked = live.work.asked.as_ref(); // #527: approve's time counts from its request read
        let came = |c: &Confirm| asked.filter(|_| c.0 == 0).map_or(c.3, |a| a.1.max(c.3));
        let (tab, old) = (self.tab, |c: &Confirm| came(c).elapsed() >= CONFIRM_FOR);
        let gone = |c: &mut Confirm| old(c) || read(tab, live).all(|r| *r != c.1);
        if let Some(c) = self.confirm.take_if(gone) {
            self.ended = Some(match old(&c) {
                true => "the question ended after 30 s: y runs nothing",
                false => "the question ended, its row changed: y runs nothing",
            });
        }
        self.confirm.as_mut()
    }
}

/// At most `height` rows with the selected one in view and marked, each through the
/// approval card's painter (`fit_spans`): cut to `width` cells, a cut ends in an ellipsis.
fn lines(rows: &[Row], selected: usize, width: usize, height: usize) -> Vec<Line<'static>> {
    let on = events::fg(Color::Cyan).add_modifier(Modifier::BOLD);
    let first = (selected + 1).saturating_sub(height);
    let window = rows.iter().enumerate().skip(first).take(height);
    let line = |(at, row): (usize, &Row)| {
        let mark = [events::glyph("▸ ", "> "), "  "][usize::from(at != selected)];
        let row = std::iter::once((mark.to_string(), on)).chain(row.iter().cloned());
        fit_spans(row.collect(), width).into()
    };
    window.map(line).collect()
}

/// Draws the panel over `area`: the tabs on the top border, a non-empty draft named on the
/// bottom one, a red row for allow-all or an unconfined override, then the rows. Returns the footer's
/// count (`3 of 14`). #547: approve's question may put that red row on the top border, see there.
pub fn draw(f: &mut Frame, panel: &mut Panel, live: &Live, draft: &str, area: Rect) -> String {
    let dim = events::dim();
    let on = events::fg(Color::Cyan).add_modifier(Modifier::BOLD);
    let width = usize::from(area.width.saturating_sub(2));
    let mut title = vec![(" work ".to_string(), dim)];
    for (at, name) in TABS.iter().enumerate() {
        title.push(match at == panel.tab {
            true => (format!("[{} {name}]", at + 1), on),
            false => (format!(" {} {name} ", at + 1), dim),
        });
    }
    // The last tab, chosen, does not touch the border.
    title.push((" ".repeat(panel.tab / (TABS.len() - 1)), dim));
    let mut block = Block::bordered().border_style(events::fg(Color::Cyan));
    if !draft.is_empty() {
        // Only the head can show on the border: a huge draft is not escaped whole every frame.
        let cut = draft
            .char_indices()
            .nth(4 * width)
            .map_or(draft.len(), |(at, _)| at);
        let more = events::glyph("…", "...").repeat(usize::from(cut < draft.len()));
        let kept = format!(" draft kept: {}{more} ", shown(&draft[..cut]));
        block = block.title_bottom(Line::from(fit_spans(vec![(kept, dim)], width)));
    }
    let mut out: Vec<Line> = Vec::new();
    let mark = format!("{} {}", events::glyph("⚠", "!"), live.unconfined);
    let mark = vec![(mark, events::fg(Color::Red))];
    let red_row = !live.unconfined.is_empty();
    if red_row {
        out.push(fit_spans(mark.clone(), width).into());
    }
    let rows = panel.rows(live);
    let count = format!("{} of {}", rows.len().min(panel.selected + 1), rows.len());
    if let Some(read) = live.work.tabs.get(panel.tab.wrapping_sub(TASKS)) {
        let failed = matches!(read.got, Some((_, Err(_))));
        let style = [dim, events::fg(Color::Red)][usize::from(failed)];
        out.push(fit_spans(vec![(heading(panel.tab, read, width), style)], width).into());
    } else if rows.is_empty() {
        let none = ["no sub-agents and no agent definitions", "no skills"][panel.tab];
        out.push(fit_spans(vec![(format!("{none} in this session"), dim)], width).into());
    }
    // #470: the last row is the action in flight, or the one that waits for `y`: the whole command.
    // It can be confirmed only when drawn whole with the footer's `Y_RUNS` (its row: 10 more) whole.
    let high = usize::from(block.inner(area).height);
    // #556: a red row that came or went is a new frame: a question open over it counts from here.
    let flipped = std::mem::replace(&mut panel.red, red_row) != red_row;
    let running = |act: &(String, _, _)| (format!("running {}", act.0), dim);
    let mut last: Vec<_> = live.work.acting.as_ref().map(running).into_iter().collect();
    if let Some(asks) = panel.pending(live) {
        let id = asks.1.last().map_or("", String::as_str);
        let argv = live.work.words(asks.0, id).unwrap_or_default().join(" ");
        let text = format!("run chela {}?", shown(&argv));
        let (red, narrow) = (events::fg(Color::Red), "too narrow to ask: y runs nothing");
        let (mut ask, mut why, mut tone) = (vec![(text, on)], narrow.to_string(), red);
        // #527: approve asks under the request it names, a long text going on in the next row, never
        // cut; until that request is read, and when it cannot be approved from here, a row says so.
        let asked = live.work.asked.as_ref().filter(|a| a.0 == id);
        match asked.and_then(|a| a.2.as_ref()) {
            _ if asks.0 != 0 => {}
            Some(Ok((rows, _))) if cells(crate::Y_RUNS) + 10 <= width => {
                // No text of the request starts a row: its next rows are set in by four. #547: the
                // next rows of the request's command (its second row) are led
                // by `  ⎿ ` instead, so a wrapped row is seen as one, and is never a new row.
                let mark = format!("  {} ", events::glyph("⎿", "+"));
                let run = fold(&ask.remove(0).0, width, width).into_iter();
                for (at, row) in rows.iter().enumerate() {
                    let mut rows = hang(
                        row,
                        width,
                        ["    ", &mark[..]][usize::from(at == 1)],
                        at == 1,
                    )
                    .into_iter();
                    ask.push((rows.next().unwrap_or_default(), Style::new()));
                    ask.extend(rows.map(|r| (r, Style::new())));
                }
                ask.extend(run.map(|r| (r, on)));
                why = format!("too long to show here: read it with chela tasks show {id}");
            }
            Some(Ok(_)) => ask = vec![],
            Some(Err(no)) => (ask, why) = (vec![], no.clone()),
            None => (ask, why, tone) = (vec![], format!("reading the request of #{id}"), dim),
        }
        let wide = |row: &(String, _)| cells(&row.0).max(cells(crate::Y_RUNS) + 10) <= width;
        let fits = |used| !ask.is_empty() && ask.iter().all(wide) && used + ask.len() <= high;
        // #547: a question one row too long under the red row (`out[0]`) is asked with that row,
        // whole, on the top border in place of the tabs.
        if red_row && !fits(out.len()) && cells(&mark[0].0) <= width && fits(out.len() - 1) {
            (title, _) = (mark, out.remove(0));
        }
        let whole = fits(out.len());
        asks.2 = asks
            .2
            .filter(|_| whole && !flipped)
            .or(whole.then(Instant::now));
        last = if whole { ask } else { vec![(why, tone)] };
    }
    // #547: a question that takes every row leaves the selected one in place of the row over the list.
    let heading_row = live.work.tabs.get(panel.tab.wrapping_sub(TASKS)).is_some();
    if high == out.len() + last.len() && heading_row && !last.is_empty() && !rows.is_empty() {
        out.pop();
    }
    let room = high.saturating_sub(out.len() + last.len());
    panel.page = room;
    out.extend(lines(&rows, panel.selected, width, room));
    let fit = |row| Line::from(fit_spans(vec![row], width));
    out.extend(last.into_iter().map(fit));
    let block = block.title(Line::from(fit_spans(title, width)));
    f.render_widget(Paragraph::new(out).block(block), area);
    count
}

#[cfg(test)]
mod tests {
    use super::*;

    fn text(line: &Line<'_>) -> String {
        line.spans.iter().map(|s| s.content.as_ref()).collect()
    }

    fn listed3(list: &[(&str, &str, &str)]) -> Vec<Listed> {
        let own = |(n, d, s): &(&str, &str, &str)| (n.to_string(), d.to_string(), s.to_string());
        list.iter().map(own).collect()
    }

    fn run(id: &str, kind: &str, state: &str, work: &str, secs: Option<f64>) -> AgentRun {
        AgentRun {
            call_id: id.into(),
            kind: kind.into(),
            model: "some/model".into(),
            state: state.into(),
            running: state == "running",
            work: work.into(),
            reason: String::new(),
            secs,
            since: None,
        }
    }

    fn shown_rows(panel: &mut Panel, live: &Live, width: usize, height: usize) -> Vec<String> {
        let rows = panel.rows(live);
        let lines = lines(&rows, panel.selected, width, height);
        lines.iter().map(text).collect()
    }

    fn live() -> Live {
        let mut live = Live::default();
        live.skills = listed3(&[
            ("hello", "say hello in a fixed format", "project_commands"),
            ("help", "never listed: the command wins", "project_commands"),
            ("code-review", "review the current change", "user_skills"),
            ("hello", "a second one of that name", "user_skills"),
            ("bare", "", ""),
        ]);
        live.agent_defs = listed3(&[
            ("Explore", "Search agent, intended read-only", "built-in"),
            ("code-reviewer", "Reviews a change", "project"),
        ]);
        live.agent_runs = vec![
            run("c1", "Explore", "ok", "", Some(4.2)),
            run("c2", "Explore", "running", "7 tools · command", Some(12.4)),
            run(
                "c3",
                "code-reviewer",
                "timeout",
                "2 tools · read",
                Some(30.0),
            ),
            run("c4", "code-reviewer", "running", "", None),
        ];
        live
    }

    /// The Agents tab lists the running sub-agents, newest first, then the ended ones,
    /// newest first, then the definitions; the columns of each part line up.
    #[test]
    fn agents_tab_lists_running_then_ended_then_definitions() {
        let _g = events::display_test_lock();
        let mut panel = Panel::default();
        let rows = shown_rows(&mut panel, &live(), 100, 10);
        let rows: Vec<&str> = rows.iter().map(|row| row.trim_end()).collect();
        assert_eq!(
            rows,
            [
                "▸ code-reviewer  some/model  running",
                "  Explore        some/model  running  7 tools · command  12s",
                "  code-reviewer  some/model  timeout  2 tools · read     30s",
                "  Explore        some/model  ok                          4s",
                "  Explore        definition · built-in  Search agent, intended read-only",
                "  code-reviewer  definition · project   Reviews a change",
            ]
        );
    }

    /// Review r1 M4: a running state is cyan, `ok` is dim, any other end is red; the
    /// selection mark is cyan and bold.
    #[test]
    fn run_states_and_the_selection_mark_have_their_styles() {
        let _g = events::display_test_lock();
        let state = |s: &str| run_row(&run("c", "k", s, "", None))[2].1;
        assert_eq!(state("running"), events::fg(Color::Cyan));
        assert_eq!(state("ok"), events::dim());
        for bad in ["error", "timeout", "cancelled", ""] {
            assert_eq!(state(bad), events::fg(Color::Red), "{bad:?}");
        }
        let mut panel = Panel::default();
        let rows = panel.rows(&live());
        let on = events::fg(Color::Cyan).add_modifier(Modifier::BOLD);
        for line in lines(&rows, 1, 80, 3) {
            assert_eq!(line.spans[0].style, on, "{line:?}");
        }
    }

    /// A text from chela cannot pass for the panel's own glyphs: a selection mark, an
    /// escape bracket or a line break in it is shown as a code point, in every cell.
    #[test]
    fn text_from_chela_is_shown_in_the_escaped_form() {
        let _g = events::display_test_lock();
        let fake = "▸ a ⟨U+0041⟩\nb";
        let mut live = Live::default();
        live.agent_runs = vec![run("c1", fake, fake, "", None)];
        live.agent_runs[0].model = fake.into();
        live.agent_defs = listed3(&[("plain", fake, fake)]);
        live.skills = listed3(&[("plain", fake, fake)]);
        let e = "⟨U+25B8⟩ a ⟨U+27E8⟩U+0041⟨U+27E9⟩⟨U+000A⟩b";
        // The type, model and state of a run are cut to the column, whole escapes up to the cut.
        let c = "⟨U+25B8⟩ a ⟨U+27E8⟩U+00…";
        let rows = shown_rows(&mut Panel::default(), &live, 400, 6);
        assert_eq!(rows[0].trim_end(), format!("▸ {c}  {c}  {c}"));
        assert_eq!(rows[1], format!("  plain  definition · {e}  {e}"));
        let mut panel = Panel {
            tab: SKILLS,
            selected: 0,
            ..Default::default()
        };
        let rows = shown_rows(&mut panel, &live, 400, 6);
        assert_eq!(rows, [format!("▸ plain  {e}  {e}")]);
    }

    /// The Skills tab lists what the slash list offers, with its source: a skill named
    /// like a command, or like an earlier skill, is not there.
    #[test]
    fn skills_tab_lists_what_the_slash_list_offers() {
        let _g = events::display_test_lock();
        let live = live();
        let names: Vec<&str> = skills(&live).iter().map(|s| s.0.as_str()).collect();
        assert_eq!(names, ["hello", "code-review", "bare"]);
        assert_eq!(skills(&live)[0].1, "say hello in a fixed format");
        let mut panel = Panel {
            tab: SKILLS,
            selected: 1,
            ..Default::default()
        };
        let rows = shown_rows(&mut panel, &live, 100, 10);
        assert_eq!(
            rows[0],
            "  hello        project_commands  say hello in a fixed format"
        );
        assert_eq!(
            rows[1],
            "▸ code-review  user_skills       review the current change"
        );
        assert_eq!(rows[2].trim_end(), "  bare");
        assert_eq!(rows.len(), 3);
    }

    /// The selection is clamped to the rows of the tab, and stays in view in a window.
    #[test]
    fn selection_is_clamped_and_kept_in_view() {
        let _g = events::display_test_lock();
        let many: Vec<(String, String, String)> = (0..200)
            .map(|i| (format!("s{i:03}"), String::new(), "src".to_string()))
            .collect();
        let mut live = Live::default();
        live.skills = many;
        let mut panel = Panel {
            tab: SKILLS,
            selected: 999,
            ..Default::default()
        };
        let rows = shown_rows(&mut panel, &live, 80, 6);
        assert_eq!(panel.selected, 199);
        assert_eq!(rows.len(), 6);
        assert!(
            rows[0].starts_with("  s194") && rows[5].starts_with("▸ s199"),
            "{rows:?}"
        );
        panel.selected = 3;
        let rows = shown_rows(&mut panel, &live, 80, 6);
        assert!(
            rows[0].starts_with("  s000") && rows[3].starts_with("▸ s003"),
            "{rows:?}"
        );
        panel.selected = 6;
        let rows = shown_rows(&mut panel, &live, 80, 6);
        assert!(
            rows[0].starts_with("  s001") && rows[5].starts_with("▸ s006"),
            "{rows:?}"
        );
        for tab in [2, 3] {
            let mut panel = Panel {
                tab,
                selected: 5,
                ..Default::default()
            };
            assert!(panel.rows(&live).is_empty());
            assert_eq!(panel.selected, 0);
        }
        let mut empty = Panel::default();
        assert!(empty.rows(&Live::default()).is_empty());
        events::set_ascii(true);
        let rows = shown_rows(&mut panel, &live, 80, 6);
        events::set_ascii(false);
        assert!(rows[5].starts_with("> s006"), "{rows:?}");
    }

    /// V10: no row is wider than the area at any width, in both glyph modes, whatever the
    /// text: Thai with sara am, emoji with U+FE0F, wide and combining clusters, long names.
    #[test]
    fn rows_fit_every_width() {
        let _g = events::display_test_lock();
        let hard = "ทำความสะอาด น้ำ ⚠️ production ❤️ 1️⃣ 日本語 தமிழ் ｶﾞ";
        let long = "n".repeat(64);
        let mut live = live();
        live.skills.extend(listed3(&[
            ("th", hard, hard),
            (&long, &"long description ".repeat(20), "user_skills"),
        ]));
        live.agent_defs
            .extend(listed3(&[(hard, hard, hard), (&long, hard, "user")]));
        live.agent_runs
            .push(run("c9", hard, hard, hard, Some(999_999.0)));
        let hards = |n: usize| vec![hard.to_string(); n];
        answer(
            &mut live,
            0,
            Ok(vec![hards(6), hards(6), vec![long.clone(); 6]]),
        );
        answer(&mut live, 1, Ok(vec![hards(4), vec![long.clone(); 4]]));
        for ascii in [false, true] {
            events::set_ascii(ascii);
            for tab in [0, SKILLS, TASKS, TASKS + 1] {
                for width in 0..140 {
                    for selected in [0, 3, 99] {
                        let mut panel = Panel {
                            tab,
                            selected,
                            ..Default::default()
                        };
                        let rows = panel.rows(&live);
                        for row in lines(&rows, panel.selected, width, 6) {
                            let row = text(&row);
                            assert!(cells(&row) <= width, "{width}: {row:?}");
                            assert!(!row.contains('\u{E33}') && !row.contains('\u{FE0F}'));
                        }
                    }
                }
            }
        }
        events::set_ascii(false);
        let mut panel = Panel {
            tab: SKILLS,
            selected: 3,
            ..Default::default()
        };
        let rows = shown_rows(&mut panel, &live, 60, 6);
        assert!(rows[3].starts_with("▸ th"), "{rows:?}");
        assert!(
            rows[3].contains("ทําความสะอาด น้ํา ⟨U+26A0⟩⟨U+FE0F⟩"),
            "{rows:?}"
        );
        assert!(rows[3].ends_with('…') && cells(&rows[3]) == 60, "{rows:?}");
        // A name longer than the column cap pushes only its own row to the right.
        let rows = shown_rows(&mut panel, &live, 120, 6);
        assert!(
            rows[4].starts_with(&format!("  {long}  user_skills")),
            "{rows:?}"
        );
        assert!(
            rows[0].starts_with("  hello                     project_commands          say hello"),
            "{rows:?}"
        );
    }

    fn answer(live: &mut Live, at_tab: usize, got: ledger::Answer) {
        // An hour ahead: the age on the row is `0s` however slowly the test runs.
        let at = std::time::Instant::now() + std::time::Duration::from_secs(3600);
        live.work.tabs[at_tab].got = Some((at, got));
    }

    fn work_live() -> Live {
        let mut live = Live::default();
        answer(&mut live, 0, ledger::parse(0, ledger::tests::TASKS));
        answer(&mut live, 1, ledger::parse(1, ledger::tests::SERVERS));
        live
    }

    /// V15 on the panel: the Tasks tab lists id, state, attempt, batch, key and reason, the
    /// tasks of a batch together; the MCP tab lists name, transport, enabled and valid. The
    /// id or name is plain and the rest dim; the columns line up; the selection is clamped.
    #[test]
    fn tasks_and_mcp_tabs_list_what_was_read() {
        let _g = events::display_test_lock();
        let live = work_live();
        let mut panel = Panel {
            tab: TASKS,
            selected: 9,
            ..Default::default()
        };
        let rows = shown_rows(&mut panel, &live, 100, 10);
        let rows: Vec<&str> = rows.iter().map(|row| row.trim_end()).collect();
        assert_eq!(
            rows,
            [
                "  #6  failed   try 3/3  docs-pass  api-notes  startup: no credential for the model",
                "  #4  blocked  try 1/3  docs-pass  readme     gate: needs approval",
                "▸ #5  queued   try 0/3  no batch",
            ]
        );
        assert_eq!(panel.selected, 2);
        panel.tab = TASKS + 1;
        let rows = shown_rows(&mut panel, &live, 100, 10);
        assert_eq!(
            rows,
            [
                "  (invalid name)  stdio  enabled   invalid",
                "  docs            http   disabled  valid",
                "▸ files           stdio  enabled   valid",
            ]
        );
        for tab in [TASKS, TASKS + 1] {
            panel.tab = tab;
            for row in panel.rows(&live).iter() {
                assert_eq!(row[0].1, Style::new(), "{row:?}");
                assert!(
                    row[1..].iter().all(|cell| cell.1 == events::dim()),
                    "{row:?}"
                );
            }
        }
        // An answer that is an error has no rows, and neither has a tab not read yet.
        let mut live = work_live();
        answer(&mut live, 0, Err("timed out".into()));
        live.work.tabs[1].got = None;
        for tab in [TASKS, TASKS + 1] {
            panel.tab = tab;
            assert!(panel.rows(&live).is_empty());
        }
    }

    /// V17 on the panel: a text of the list cannot pass for the panel's own glyphs or
    /// break a row: it is shown in the escaped form, in every cell of both tabs.
    #[test]
    fn text_of_a_list_is_shown_in_the_escaped_form() {
        let _g = events::display_test_lock();
        let fake = "▸ a ⟨U+0041⟩\\u000bb \\u202e\\ud83d\\ude00";
        let tasks = format!(
            r#"[{{"id":"{fake}","status":"{fake}","attempt":"{fake}","max_attempts":"{fake}",
                "batch_id":"{fake}","dedupe_key":"{fake}","reason":"{fake}"}}]"#
        );
        let servers = format!(
            r#"{{"servers":[{{"name":"{fake}","transport":"{fake}","enabled":true,"valid":false}}]}}"#
        );
        let mut live = Live::default();
        answer(&mut live, 0, ledger::parse(0, &tasks));
        answer(&mut live, 1, ledger::parse(1, &servers));
        let e = "⟨U+25B8⟩ a ⟨U+27E8⟩U+0041⟨U+27E9⟩";
        let mut panel = Panel {
            tab: TASKS,
            ..Default::default()
        };
        let rows = shown_rows(&mut panel, &live, 400, 6);
        assert_eq!(
            rows,
            [format!("▸ #{e}  {e}  try {e}/{e}  {e}  {e}  {e}")],
            "a line break ends the text; nothing after it is shown"
        );
        panel.tab = TASKS + 1;
        let rows = shown_rows(&mut panel, &live, 400, 6);
        let c = "⟨U+25B8⟩ a ⟨U+27E8⟩U+00…"; // a name and a transport are cut to the column
        assert_eq!(rows, [format!("▸ {c}  {c}  enabled  invalid")]);
        // Without the break the rest is there, every character named.
        let fake = fake.replace("\\u000b", "");
        let tasks = tasks.replace("\\u000b", "");
        assert!(fake.len() < 64 && tasks.contains(&fake));
        answer(&mut live, 0, ledger::parse(0, &tasks));
        panel.tab = TASKS;
        let rows = shown_rows(&mut panel, &live, 400, 6);
        assert!(rows[0].ends_with("⟨U+27E9⟩b ⟨U+202E⟩⟨U+1F600⟩"), "{rows:?}");
    }

    /// #521: a failed read keeps the rows that were shown and says so; they are not rows to act on.
    /// Off unix the MCP tab says it is not available, not an error.
    #[test]
    fn a_failed_read_keeps_its_rows_and_off_unix_the_mcp_tab_says_it_is_not_available() {
        let _g = events::display_test_lock();
        let mut live = work_live();
        let long_ago = std::time::Instant::now() - std::time::Duration::from_secs(120);
        live.work.tabs[0].kept = ledger::parse(0, ledger::tests::TASKS)
            .ok()
            .map(|rows| (long_ago, rows));
        answer(&mut live, 0, Err("timed out".into()));
        let mut panel = Panel {
            tab: TASKS,
            ..Default::default()
        };
        let rows = shown_rows(&mut panel, &live, 100, 10);
        assert_eq!(rows.len(), 3, "{rows:?}");
        let head = heading(TASKS, &live.work.tabs[0], 200);
        assert!(head.contains("not read, the last list is shown"), "{head}");
        assert!(head.ends_with("timed out"), "{head}");
        assert!(
            head.contains("as of 12"),
            "the age of the rows shown, not of the failure: {head}"
        );
        live.work.tabs[0].kept = None;
        let head = heading(TASKS, &live.work.tabs[0], 200);
        assert!(!head.contains("last list"), "no rows are shown: {head}");
        assert_eq!(read(TASKS, &live).count(), 0, "no row of it is acted on");
        let mcp = &live.work.tabs[1];
        let off = "configured MCP servers: not available on this system";
        assert_eq!(heading_on(TASKS + 1, mcp, 200, false), off);
        assert_ne!(heading_on(TASKS, mcp, 200, false), off);
        assert_ne!(heading_on(TASKS + 1, mcp, 200, true), off);
    }

    /// The row over the list tells what the list is: of this folder or of the chela config,
    /// how many, how old, that `r` reads it again; or that it was not read, and why.
    #[cfg(unix)] // it needs the MCP tab, which off unix is not read and says so
    #[test]
    fn heading_says_what_was_read_how_long_ago_and_how_to_read_again() {
        let _g = events::display_test_lock();
        let mut live = Live::default();
        let head = |live: &Live, tab: usize| heading(tab, &live.work.tabs[tab - TASKS], 200);
        assert_eq!(head(&live, TASKS), "r reads the tasks in the work folder");
        assert_eq!(head(&live, 3), "r reads the configured MCP servers");
        let reading = || {
            std::thread::Builder::new()
                .spawn(|| Some(Ok(Vec::new())))
                .ok()
        };
        live.work.tabs[0].reading = reading();
        assert_eq!(head(&live, TASKS), "reading the tasks in the work folder");
        live.work.tabs[0].reading = None;
        answer(&mut live, 0, Ok(Vec::new()));
        answer(&mut live, 1, ledger::parse(1, ledger::tests::SERVERS));
        assert_eq!(
            head(&live, TASKS),
            "tasks in the work folder: none · r reads again · as of 0s ago"
        );
        assert_eq!(
            head(&live, 3),
            "configured MCP servers: 3 · r reads again · as of 0s ago"
        );
        live.work.tabs[1].reading = reading();
        assert_eq!(
            head(&live, 3),
            "configured MCP servers: 3 · reading again · as of 0s ago"
        );
        answer(&mut live, 0, Err("timed out".into()));
        assert_eq!(
            head(&live, TASKS),
            "tasks in the work folder: not read · r reads again · as of 0s ago · timed out"
        );
        answer(&mut live, 0, Ok(vec![Vec::new(); ledger::MAX_ROWS - 1]));
        assert!(head(&live, TASKS).starts_with("tasks in the work folder: 499 · "));
        answer(&mut live, 0, Ok(vec![Vec::new(); ledger::MAX_ROWS]));
        assert!(head(&live, TASKS).starts_with("tasks in the work folder: 500, the most shown · "));
        // At 80 columns every error still leaves the way to read again on the row.
        let errors = [
            "timed out",
            "too much output",
            "could not start chela",
            "chela printed no list",
            "the read broke off",
            "chela exit status: 101",
            "chela signal: 9 (SIGKILL)",
        ];
        live.work.tabs[1].reading = None;
        for (at, why) in [0, 1]
            .into_iter()
            .flat_map(|at| errors.map(|why| (at, why)))
        {
            answer(&mut live, at, Err(why.into()));
            let row = heading(TASKS + at, &live.work.tabs[at], 78);
            let hint = row
                .find("r reads again")
                .expect("the way to read again is on the row");
            assert!(
                row.ends_with(why) && cells(&row[..hint + 13]) <= 78,
                "{row}"
            );
        }
        answer(&mut live, 0, Ok(Vec::new()));
        // #521: below 80 columns the longest form that fits is drawn, the way to read again kept.
        let at = |live: &Live, width| heading(TASKS, &live.work.tabs[0], width);
        assert_eq!(
            at(&live, 50),
            "tasks in the work folder: none · r reads again"
        );
        assert_eq!(at(&live, 30), "none · r reads again");
        answer(&mut live, 0, Err("timed out".into()));
        assert_eq!(at(&live, 40), "not read · r reads again · timed out");
        answer(&mut live, 0, Ok(Vec::new()));
        // The age is the time since the answer came, not since the tab was opened.
        let then = std::time::Instant::now().checked_sub(std::time::Duration::from_secs(75));
        live.work.tabs[0].got = Some((then.expect("the clock allows it"), Ok(Vec::new())));
        assert!(
            head(&live, TASKS).ends_with("· as of 75s ago"),
            "{}",
            head(&live, TASKS)
        );
        events::set_ascii(true);
        let ascii = head(&live, TASKS);
        events::set_ascii(false);
        assert_eq!(
            ascii,
            "tasks in the work folder: none - r reads again - as of 75s ago"
        );
    }

    #[test]
    fn a_long_reason_is_shown_before_the_age() {
        let _g = events::display_test_lock();
        let mut live = work_live();
        let why = "chela exited with status 1: no such file or directory";
        answer(&mut live, 0, Err(why.into()));
        let row = heading(TASKS, &live.work.tabs[0], 100);
        assert!(row.ends_with(why) && !row.contains("as of"), "{row}");
    }

    /// #470: the id an action passes is the last cell of a row, which is never drawn; the
    /// other tabs, a list not read and a read that failed have none.
    #[test]
    fn ids_are_the_cells_that_are_not_drawn() {
        let _g = events::display_test_lock();
        let mut live = work_live();
        let of = |live: &Live, tab: usize| {
            let ids = read(tab, live).map(|row| row.last().unwrap().clone());
            ids.collect::<Vec<_>>()
        };
        assert_eq!(of(&live, TASKS), ["6", "4", "5"]);
        assert_eq!(of(&live, TASKS + 1), ["", "docs", "files"]);
        for tab in [0, SKILLS, 4, usize::MAX] {
            assert!(of(&live, tab).is_empty(), "{tab}");
        }
        answer(
            &mut live,
            0,
            Ok(vec![vec![
                "#7".into(),
                "queued".into(),
                "WHOLE-REASON".into(),
                "SECRET-ID".into(),
            ]]),
        );
        let mut panel = Panel {
            tab: TASKS,
            ..Default::default()
        };
        assert_eq!(shown_rows(&mut panel, &live, 80, 6), ["▸ #7  queued"]);
        assert_eq!(of(&live, TASKS), ["SECRET-ID"]);
        answer(&mut live, 0, Err("timed out".into()));
        live.work.tabs[1].got = None;
        assert!(of(&live, TASKS).is_empty() && of(&live, TASKS + 1).is_empty());
    }

    /// The row of the list that was read whose id is `id`.
    fn row_of_id(live: &Live, tab: usize, id: &str) -> Vec<String> {
        let mut rows = read(tab, live);
        rows.find(|row| row.last().unwrap() == id).unwrap().clone()
    }

    /// #470: an action waits for `y` only while a row of the tab is still the row it was asked
    /// on, and for `CONFIRM_FOR` after its command was drawn whole.
    #[test]
    fn a_pending_action_is_dropped_with_its_row_or_after_thirty_seconds() {
        let _g = events::display_test_lock();
        let mut live = work_live();
        let ago = |secs: u64| std::time::Instant::now().checked_sub(Duration::from_secs(secs));
        let mut panel = Panel {
            tab: TASKS,
            ..Default::default()
        };
        assert!(panel.pending(&live).is_none());
        let four = row_of_id(&live, TASKS, "4");
        // Review: the 30 s count from the key, drawn whole or not (`shown`), not from a frame.
        let now = Instant::now();
        for (shown, key, kept) in [
            (None, ago(0), true),
            (None, ago(29), true),
            (None, ago(31), false),
            (ago(0), ago(0), true),
            (ago(29), ago(29), true),
            (ago(0), ago(29), true),
            (ago(0), ago(31), false),
            (ago(31), ago(31), false),
        ] {
            panel.confirm = Some((0, four.clone(), shown, key.unwrap()));
            assert_eq!(panel.pending(&live).is_some(), kept, "{shown:?} {key:?}");
            assert_eq!(panel.confirm.is_some(), kept);
        }
        assert_eq!(CONFIRM_FOR, Duration::from_secs(30));
        // Read again with the same rows, and in another order: the row is still there.
        panel.confirm = Some((1, four.clone(), None, now));
        let mut rows = ledger::parse(0, ledger::tests::TASKS).unwrap();
        answer(&mut live, 0, Ok(rows.clone()));
        assert_eq!(
            panel.pending(&live).map(|c| c.1.clone()),
            Some(four.clone())
        );
        rows.reverse();
        answer(&mut live, 0, Ok(rows.clone()));
        assert_eq!(
            panel.pending(&live).map(|c| c.1.clone()),
            Some(four.clone())
        );
        // Without it, or with no list: gone.
        rows.retain(|row| row[0] != "#4");
        answer(&mut live, 0, Ok(rows));
        assert!(panel.pending(&live).is_none() && panel.confirm.is_none());
        let six = row_of_id(&work_live(), TASKS, "6");
        for got in [Err("timed out".to_string()), Ok(Vec::new())] {
            panel.confirm = Some((2, six.clone(), None, now));
            answer(&mut live, 0, got);
            assert!(panel.pending(&live).is_none() && panel.confirm.is_none());
        }
        // A row of the other tab's list is not a row of this one.
        panel.confirm = Some((0, row_of_id(&work_live(), TASKS + 1, "docs"), None, now));
        answer(&mut live, 0, ledger::parse(0, ledger::tests::TASKS));
        assert!(panel.pending(&live).is_none());
    }

    /// #470 (review): the same id with another text in any one cell that is drawn is not the
    /// row the question was asked on: the question ends. The id cell alone does not keep it.
    #[test]
    fn a_pending_action_is_dropped_when_any_cell_of_its_row_changed() {
        let _g = events::display_test_lock();
        let mut live = work_live();
        for (at, id) in [(0, "4"), (1, "docs")] {
            let rows = ledger::parse(at, [ledger::tests::TASKS, ledger::tests::SERVERS][at]);
            let rows = rows.unwrap();
            let asked = row_of_id(&live, TASKS + at, id);
            let mut panel = Panel {
                tab: TASKS + at,
                ..Default::default()
            };
            assert!(asked.len() > 2, "{asked:?}");
            for cell in 0..asked.len() - 1 {
                let mut new = rows.clone();
                let row = new.iter_mut().find(|row| row.last().unwrap() == id);
                row.unwrap()[cell].push('!');
                answer(&mut live, at, Ok(new));
                panel.confirm = Some((at * 3, asked.clone(), Some(Instant::now()), Instant::now()));
                assert!(panel.pending(&live).is_none(), "{id}: cell {cell}");
                assert!(panel.confirm.is_none(), "{id}: cell {cell}");
            }
            // Another row changed, a row was added: this one is as it was asked.
            let mut new = rows.clone();
            let other = new.iter_mut().find(|row| row.last().unwrap() != id);
            other.unwrap()[1].push('!');
            new.insert(0, vec!["#99".into(), "queued".into(), "99".into()]);
            answer(&mut live, at, Ok(new));
            panel.confirm = Some((at * 3, asked.clone(), None, Instant::now()));
            assert!(panel.pending(&live).is_some(), "{id}");
        }
    }

    #[test]
    fn ended_agent_rows_show_a_clean_clipped_reason() {
        let _g = events::display_test_lock();
        for width in [80u16, 40] {
            let mut live = Live::test();
            events::apply(
                r#"{"type":"subagent_start","call_id":"c","subagent_type":"review"}"#,
                &mut live,
                width,
            );
            let end = serde_json::json!({"type":"subagent_end", "call_id":"c", "status":"error",
                "reason":format!("bad\u{7} request {}\nnot shown", "界".repeat(100)), "child_log":"/private/child.log"});
            let transcript = events::apply(&end.to_string(), &mut live, width);
            let ended: String = transcript
                .last()
                .unwrap()
                .iter()
                .map(|span| span.content.as_ref())
                .collect();
            assert!(
                ended.contains("error") && ended.contains("bad request"),
                "{ended}"
            );
            assert!(unicode_width::UnicodeWidthStr::width(ended.as_str()) <= usize::from(width));
            let mut panel = Panel::default();
            let rows = shown_rows(&mut panel, &live, usize::from(width - 2), 6);
            assert_eq!(rows.len(), 1);
            let row = &rows[0];
            assert!(
                row.contains("error") && row.contains("bad request"),
                "{row}"
            );
            assert!(!row.contains('\u{7}') && !row.contains('\n') && !row.contains("child.log"));
            assert!(unicode_width::UnicodeWidthStr::width(row.as_str()) <= usize::from(width - 2));
        }
    }

    /// #514, #521: a long type, model or server name is cut to its column, so the state, the tools
    /// and the time, or `enabled` and `valid`, stay on the row at 80 columns.
    #[test]
    fn a_long_cell_cannot_push_the_other_cells_off_the_row() {
        let _g = events::display_test_lock();
        let long = "x".repeat(64);
        let mut live = Live::default();
        live.agent_runs = vec![run("c1", &long, "ok", "2 tools · read", Some(5.0))];
        live.agent_runs[0].model = long.clone();
        let mut panel = Panel::default();
        let rows = shown_rows(&mut panel, &live, 78, 6);
        let want = format!(
            "▸ {}…  {}…  ok  2 tools · read  5s",
            "x".repeat(23),
            "x".repeat(23)
        );
        assert_eq!(rows[0].trim_end(), want);
        let servers =
            r#"{"servers":[{"name":"NAME","transport":"stdio","enabled":true,"valid":true}]}"#;
        answer(
            &mut live,
            1,
            ledger::parse(1, &servers.replace("NAME", &long)),
        );
        panel.tab = TASKS + 1;
        let rows = shown_rows(&mut panel, &live, 78, 6);
        assert_eq!(
            rows[0].trim_end(),
            format!("▸ {}…  stdio  enabled  valid", "x".repeat(23))
        );
    }

    /// #514: a running row shows a time from the start, before any progress, and it goes on
    /// counting; an ended row keeps what chela said.
    #[test]
    fn a_running_row_counts_from_its_start() {
        let _g = events::display_test_lock();
        let secs = |run: &AgentRun| run_row(run)[4].0.clone();
        let mut one = run("c1", "k", "running", "", None);
        assert_eq!(secs(&one), "");
        one.since = Instant::now().checked_sub(Duration::from_secs(65));
        assert_eq!(secs(&one), "65s");
        let mut ended = run("c2", "k", "ok", "", Some(4.2));
        ended.since = one.since;
        assert_eq!(secs(&ended), "4s");
    }

    /// #527: the mark stays on the task it was on when the list is read again and its rows move,
    /// and it moves only by a key when the index it was noted at is not the selected one.
    #[test]
    fn the_mark_follows_its_row_when_the_list_moves() {
        let _g = events::display_test_lock();
        let mut live = work_live();
        let mut panel = Panel {
            tab: TASKS,
            selected: 1,
            ..Default::default()
        };
        let at = |panel: &mut Panel, live: &Live| {
            let rows = panel.rows(live);
            let selected = read(TASKS, live)
                .nth(panel.selected)
                .map(|row| row[0].clone());
            (rows.len(), selected.unwrap())
        };
        assert_eq!(at(&mut panel, &live), (3, "#4".to_string()));
        let mut rows = ledger::parse(0, ledger::tests::TASKS).unwrap();
        rows.insert(0, vec!["#9".into(), "queued".into(), "9".into()]);
        answer(&mut live, 0, Ok(rows.clone()));
        assert_eq!(at(&mut panel, &live), (4, "#4".to_string()));
        assert_eq!(panel.selected, 2);
        // A key moved the mark: the next frame keeps that, not the row it was on.
        panel.selected = 0;
        assert_eq!(at(&mut panel, &live), (4, "#9".to_string()));
        rows.retain(|row| row[0] != "#9");
        answer(&mut live, 0, Ok(rows));
        assert_eq!(at(&mut panel, &live).0, 3);
    }

    #[test]
    fn the_mark_stays_on_its_row_when_the_list_gets_shorter_under_it() {
        let _g = events::display_test_lock();
        let mut live = work_live();
        let task = |id: &str| vec![format!("#{id}"), "queued".into(), id.to_string()];
        answer(&mut live, 0, Ok(vec![task("4"), task("6"), task("5")]));
        let mut panel = Panel {
            tab: TASKS,
            selected: 2,
            ..Default::default()
        };
        assert_eq!(panel.rows(&live).len(), 3);
        // A read with the marked row first and one row fewer: the mark goes with #5, not to #6.
        answer(&mut live, 0, Ok(vec![task("5"), task("6")]));
        assert_eq!(panel.rows(&live).len(), 2);
        assert_eq!(panel.selected, 0);
    }

    #[test]
    fn a_running_row_reads_whole_seconds_rounded_down() {
        let _g = events::display_test_lock();
        let at = |ms| {
            Instant::now()
                .checked_sub(Duration::from_millis(ms))
                .unwrap()
        };
        let run = |ms| AgentRun {
            running: true,
            since: Some(at(ms)),
            ..Default::default()
        };
        let secs = |ms| run_row(&run(ms)).last().unwrap().0.clone();
        assert_eq!((secs(900), secs(12_900)), ("0s".into(), "12s".into()));
    }

    /// #556: a red row that appears while a question is open starts its time again.
    #[test]
    fn a_red_row_that_appears_restarts_the_time_of_the_question() {
        use ratatui::{backend::TestBackend, Terminal};
        let _g = events::display_test_lock();
        let mut live = work_live();
        let mut panel = Panel {
            tab: TASKS,
            ..Default::default()
        };
        let past = Instant::now().checked_sub(Duration::from_secs(5)).unwrap();
        panel.confirm = Some((1, row_of_id(&live, TASKS, "4"), Some(past), past));
        let mut terminal = Terminal::new(TestBackend::new(100, 10)).unwrap();
        let mut frame = |panel: &mut Panel, live: &Live| {
            let drawn = terminal.draw(|f| {
                draw(f, panel, live, "", f.area());
            });
            drawn.unwrap();
            panel.confirm.as_ref().unwrap().2.unwrap()
        };
        assert_eq!(
            frame(&mut panel, &live),
            past,
            "no red row: the time is kept"
        );
        live.unconfined = "unconfined: commands may run, by a policy override";
        assert!(
            frame(&mut panel, &live) > past,
            "the red row came: counted again"
        );
        let again = frame(&mut panel, &live);
        assert_eq!(frame(&mut panel, &live), again, "the same frame: kept");
    }

    /// #521: the page keys move by the list rows the last frame drew.
    #[test]
    fn a_frame_notes_how_many_list_rows_it_drew() {
        use ratatui::{backend::TestBackend, Terminal};
        let _g = events::display_test_lock();
        let live = work_live();
        let mut panel = Panel {
            tab: TASKS,
            ..Default::default()
        };
        let mut terminal = Terminal::new(TestBackend::new(100, 10)).unwrap();
        let drawn = terminal.draw(|f| {
            draw(f, &mut panel, &live, "", f.area());
        });
        drawn.unwrap();
        assert_eq!(panel.page, 7, "8 inner rows less the row over the list");
    }

    /// #547: an escaped char of the request (`⟨U+0007⟩`) is never split over two rows of the
    /// question, at any width that asks, in both display modes; the rows still hold the whole text.
    #[test]
    fn an_escaped_char_of_the_request_is_never_split_over_two_rows() {
        use ratatui::{backend::TestBackend, Terminal};
        let _g = events::display_test_lock();
        let (mut asked, mut seen) = (0, 0);
        for ascii in [false, true] {
            events::set_ascii(ascii);
            let (open, close) = [('⟨', '⟩'), ('<', '>')][usize::from(ascii)];
            let mut live = work_live();
            let reason = "\u{7}x\u{7}\u{7}y\u{202e}\u{200b}\u{ad}\0\u{e0001}\u{600}".repeat(3)
                + "\u{7}  \u{7}";
            let gate = serde_json::json!({ "point": "dispatch", "dispatch_id": ledger::tests::D,
                "reason": reason, "by": "g\u{7}", "repeat": false });
            let request = ledger::request("4", &ledger::tests::show("4", &gate.to_string()));
            let made = request.as_ref().expect("read").0.clone();
            live.work.asked = Some(("4".into(), Instant::now(), Some(request)));
            for width in 50..=140u16 {
                let mut panel = Panel {
                    tab: TASKS,
                    ..Default::default()
                };
                let now = Instant::now();
                panel.confirm = Some((0, row_of_id(&live, TASKS, "4"), None, now));
                let mut terminal = Terminal::new(TestBackend::new(width, 14)).unwrap();
                let drawn = terminal.draw(|f| {
                    draw(f, &mut panel, &live, "", f.area());
                });
                drawn.unwrap();
                let buffer = terminal.backend().buffer();
                let row = |y: u16| (1..width - 1).map(|x| buffer[(x, y)].symbol()).collect();
                let rows: Vec<String> = (1..13).map(row).collect();
                let Some(first) = rows.iter().position(|row| row.starts_with("approve #4?")) else {
                    continue;
                };
                asked += 1;
                let theirs = rows[first..]
                    .iter()
                    .take_while(|row| !row.starts_with("run chela"));
                let theirs: Vec<&String> = theirs.collect();
                for row in &theirs {
                    let n = |c: char| row.matches(c).count();
                    assert_eq!(n(open), n(close), "width {width}: {rows:#?}");
                    seen += n(open);
                }
                // What is painted is `fold`'s rows, blanks and all (the frame pads a row, so its
                // last blanks are the frame's); `fold` keeps the text exactly (the test below).
                let inner = usize::from(width - 2);
                let folded = made.iter().flat_map(|row| {
                    let rows = fold(row, inner, inner - 4).into_iter().enumerate();
                    rows.map(|(at, r)| [r.clone(), format!("    {r}")][usize::from(at > 0)].clone())
                });
                let folded: Vec<String> = folded.collect();
                let theirs: Vec<&str> = theirs.iter().map(|row| row.trim_end()).collect();
                let folded: Vec<&str> = folded.iter().map(|row| row.trim_end()).collect();
                assert_eq!(theirs, folded, "width {width}");
            }
        }
        events::set_ascii(false);
        assert!(asked > 100 && seen > 1000, "{asked} {seen}");
    }

    /// The escaped chars of `text` as `field_display` writes them, told apart without `escaped`: in
    /// the mode in use, its opener (`⟨`, or `<U+`: a typed one is escaped) to the first closer.
    fn escapes(text: &str) -> Vec<std::ops::Range<usize>> {
        let (open, close) = [("⟨", '⟩'), ("<U+", '>')][usize::from(events::ascii())];
        let starts = text.match_indices(open).map(|(at, _)| at);
        let end = |at: usize| at + text[at..].find(close).expect("closed") + close.len_utf8();
        starts.map(|at| at..end(at)).collect()
    }

    /// #547: whatever an agent types (a `<U+`, `>`, `⟨` or `⟩` of its own, wide chars, Thai,
    /// combining marks, long words), `fold` keeps each escaped char on one row, no row is wider
    /// than its room, and the rows joined are the text exactly, blanks included; both modes.
    #[test]
    fn fold_keeps_every_escaped_char_whole_and_the_text_exact() {
        let _g = events::display_test_lock();
        let pieces =
            "a|b| |  |\t|\n|\u{7}|\u{202e}|\0|\u{ad}|\u{200b}|\u{e0001}|\u{600}|中|日本語|ก|น้ำ|\
            ผู้ใหญ่ที่|กํา|e\u{301}|👨‍👩‍👧|ﾞﾞﾞﾞﾞ|<U+|<U+aa|<U+0041>|<U+0041 x2>|>|⟨|⟩|⟨U+0041⟩|U+|×| x3|x|/a/b|=";
        let pieces: Vec<&str> = pieces.split('|').collect();
        let long = "w".repeat(150);
        let (mut seed, mut cases, mut tokens, mut cuts) = (0x05ee_d547_u64, 0, 0, 0);
        let mut next = |n: usize| {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            usize::try_from(seed % n as u64).unwrap()
        };
        for _ in 0..400 {
            let raw: String = (0..1 + next(30))
                .map(|_| match next(60) {
                    0 => long.as_str(),
                    i => pieces[i % pieces.len()],
                })
                .collect();
            for ascii in [false, true] {
                events::set_ascii(ascii);
                let text = shown(&raw);
                let escapes = escapes(&text);
                for first in [6_usize, 9, 20, 33, 47, 60, 80, 119, 200] {
                    for rest in [first, first.saturating_sub(4).max(6)] {
                        let rows = fold(&text, first, rest);
                        assert_eq!(rows.concat(), text, "{first}/{rest}: {rows:?}");
                        let mut at = 0;
                        for (i, row) in rows.iter().enumerate() {
                            let room = [first, rest][usize::from(i > 0)];
                            assert!(thai_words::width(row) <= room, "{room}: {row:?}");
                            at += row.len();
                            let cut = escapes.iter().find(|e| e.start < at && at < e.end);
                            let wide =
                                cut.filter(|e| thai_words::width(&text[(*e).clone()]) > rest);
                            assert!(cut.is_none() || wide.is_some(), "{ascii}: {rows:?}");
                            cuts += usize::from(i + 1 < rows.len());
                        }
                        (cases, tokens) = (cases + 1, tokens + escapes.len());
                    }
                }
            }
        }
        events::set_ascii(false);
        assert!(
            cases == 14_400 && tokens > 150_000 && cuts > 100_000,
            "{cases} {tokens} {cuts}"
        );
    }

    /// #547: an escaped char too wide for every row is cut by its chars, nothing lost; one too wide
    /// for a short first row only goes whole to the next row, which leaves the first row empty;
    /// one that fits the first row stays there whole; a typed `<U+` is plain text.
    #[test]
    fn fold_cuts_only_a_unit_no_row_holds() {
        let _g = events::display_test_lock();
        events::set_ascii(false);
        let bell = "⟨U+0007⟩";
        assert_eq!(fold(bell, 6, 6), ["⟨U+000", "7⟩"]);
        assert_eq!(fold(&format!("ab{bell}"), 4, 10), ["ab", bell]);
        assert_eq!(fold(bell, 4, 10), ["", bell]);
        assert_eq!(
            fold(&format!("{bell}abc"), 10, 4),
            [format!("{bell}ab"), "c".into()]
        );
        events::set_ascii(true);
        assert_eq!(fold("ab<U+aa>", 5, 6), ["ab<U+", "aa>"]);
        assert_eq!(fold("ab⟨U+0041⟩", 5, 9), ["ab⟨U+", "0041⟩"]);
        assert_eq!(fold("<U+0041 x1>", 6, 6), ["<U+004", "1 x1>"]);
        events::set_ascii(false);
    }

    /// #521: the rows of a list read are made once for each read, not again in every frame; a new
    /// read, another tab or another display mode makes them again.
    #[test]
    fn the_rows_of_a_list_read_are_made_once_for_each_read() {
        let _g = events::display_test_lock();
        let mut live = work_live();
        let mut panel = Panel {
            tab: TASKS,
            ..Default::default()
        };
        let first = panel.rows(&live);
        assert!(
            Rc::ptr_eq(&first, &panel.rows(&live)),
            "the same read: kept"
        );
        panel.tab = TASKS + 1;
        let mcp = panel.rows(&live);
        assert!(!Rc::ptr_eq(&first, &mcp) && Rc::ptr_eq(&mcp, &panel.rows(&live)));
        panel.tab = TASKS;
        let again = panel.rows(&live);
        assert!(
            !Rc::ptr_eq(&first, &again) && *first == *again,
            "made again, the same"
        );
        answer(&mut live, 0, ledger::parse(0, ledger::tests::TASKS));
        let read = panel.rows(&live);
        assert!(!Rc::ptr_eq(&again, &read), "a new read: made again");
        // Another answer with the same stamp (a clock that did not move) is made again too.
        let stamp = live.work.tabs[0].got.as_ref().expect("an answer").0;
        let other = ledger::tests::TASKS.replace("\"failed\"", "\"queued\"");
        live.work.tabs[0].got = Some((stamp, ledger::parse(0, &other)));
        assert!(Rc::ptr_eq(&read, &panel.rows(&live)), "no answer counted");
        live.work.tabs[0].reads += 1;
        let queued = panel.rows(&live);
        assert!(queued.len() == read.len() && *queued != *read, "{queued:?}");
        live.work.tabs[0].got = Some((stamp, ledger::parse(0, ledger::tests::TASKS)));
        live.work.tabs[0].reads += 1;
        let read = panel.rows(&live);
        assert!(!Rc::ptr_eq(&queued, &read) && *read == *again);
        events::set_ascii(true);
        let ascii = panel.rows(&live);
        events::set_ascii(false);
        assert!(
            !Rc::ptr_eq(&read, &ascii),
            "another display mode: made again"
        );
        let read = panel.rows(&live);
        events::set_no_color(true);
        let plain = panel.rows(&live);
        events::set_no_color(false);
        assert!(!Rc::ptr_eq(&read, &plain), "no color: made again");
        panel.tab = 0;
        assert!(
            !Rc::ptr_eq(&panel.rows(&live), &panel.rows(&live)),
            "agents tick"
        );
    }
}
