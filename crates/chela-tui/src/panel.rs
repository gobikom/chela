//! The work panel (#468): ctrl+t shows it in place of the input box. Its first two tabs
//! come from events the session already sends: the sub-agents with the agent definitions,
//! and the skills. It only reads; Enter on a skill edits the draft (`on_panel_key`).

use ratatui::layout::Rect;
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::Line;
use ratatui::widgets::{Block, Paragraph};
use ratatui::Frame;

use crate::events::{self, AgentRun, Listed, Live};
use crate::thai_words::field_display as shown;
use crate::{cells, fit_spans, slash};

pub const TABS: [&str; 4] = ["Agents", "Skills", "Tasks", "MCP"];
/// The index of the Skills tab in `TABS`.
pub const SKILLS: usize = 1;
/// The widest padded column, in cells; a longer cell pushes the rest of its own row right.
const COL_CELLS: usize = 24;

/// The cells of one row, left to right, before the selection mark and the cut to the width.
type Row = Vec<(String, Style)>;

/// The open panel: the tab shown (an index into `TABS`) and the selected row of it.
#[derive(Default)]
pub struct Panel {
    pub tab: usize,
    pub selected: usize,
    pub told: bool, // the kept-draft notice was written for the last key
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

/// Every cell but a row's last padded to the widest of its column (at most `COL_CELLS`),
/// with two blanks after it. The rows of one table have the same number of cells.
fn table(mut rows: Vec<Row>) -> Vec<Row> {
    for column in 0..rows.first().map_or(0, |row| row.len() - 1) {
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
    table(defs.map(def).collect())
}

/// Type, model, state, tool count with the kind of the last tool, and seconds.
fn run_row(run: &AgentRun) -> Row {
    let dim = events::dim();
    let state = match (run.running, run.state.as_str()) {
        (true, _) => events::fg(Color::Cyan),
        (false, "ok") => dim,
        _ => events::fg(Color::Red),
    };
    let secs = run.secs.map_or(String::new(), |s| format!("{s:.0}s"));
    let [kind, model, at] = [&run.kind, &run.model, &run.state].map(|text| shown(text));
    let styles = [Style::new(), dim, state, dim, dim];
    row([kind, model, at, run.work.clone(), secs], styles)
}

impl Panel {
    /// The rows of the open tab; the selection never passes the last one. Agents: the
    /// running sub-agents, newest first, then the ended ones, then the definitions.
    pub fn rows(&mut self, live: &Live) -> Vec<Row> {
        let rows = match self.tab {
            0 => {
                let runs = live.agent_runs.iter().rev();
                let (on, off): (Vec<_>, Vec<_>) = runs.partition(|run| run.running);
                let mut rows = table(on.into_iter().chain(off).map(run_row).collect());
                let label = format!("definition {} ", events::glyph("·", "-"));
                rows.extend(listed(live.agent_defs.iter(), &label));
                rows
            }
            SKILLS => listed(skills(live).into_iter(), ""),
            _ => Vec::new(),
        };
        self.selected = self.selected.min(rows.len().saturating_sub(1));
        rows
    }
}

/// At most `height` rows with the selected one in view and marked, each through the
/// approval card's painter (`fit_spans`): cut to `width` cells, a cut ends in an ellipsis.
fn lines(rows: Vec<Row>, selected: usize, width: usize, height: usize) -> Vec<Line<'static>> {
    let on = events::fg(Color::Cyan).add_modifier(Modifier::BOLD);
    let first = (selected + 1).saturating_sub(height);
    let window = rows.into_iter().enumerate().skip(first).take(height);
    let line = |(at, mut row): (usize, Row)| {
        let mark = [events::glyph("▸ ", "> "), "  "][usize::from(at != selected)];
        row.insert(0, (mark.to_string(), on));
        fit_spans(row, width).into()
    };
    window.map(line).collect()
}

/// Draws the panel over `area`: the tabs on the top border, a non-empty draft named on the
/// bottom one, a red row for allow-all or an unconfined override, then the rows. Returns the footer's
/// count (`3 of 14`).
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
    let mut block = Block::bordered()
        .border_style(events::fg(Color::Cyan))
        .title(Line::from(fit_spans(title, width)));
    if !draft.is_empty() {
        let kept = format!(" draft kept: {} ", shown(draft));
        block = block.title_bottom(Line::from(fit_spans(vec![(kept, dim)], width)));
    }
    let mut out: Vec<Line> = Vec::new();
    if !live.unconfined.is_empty() {
        let mark = format!("{} {}", events::glyph("⚠", "!"), live.unconfined);
        out.push(fit_spans(vec![(mark, events::fg(Color::Red))], width).into());
    }
    let rows = panel.rows(live);
    let count = format!("{} of {}", rows.len().min(panel.selected + 1), rows.len());
    if rows.is_empty() {
        let none = match panel.tab {
            0 => "no sub-agents and no agent definitions in this session",
            SKILLS => "no skills in this session",
            _ => "opens in a later version",
        };
        out.push(fit_spans(vec![(none.to_string(), dim)], width).into());
    }
    let room = usize::from(block.inner(area).height).saturating_sub(out.len());
    out.extend(lines(rows, panel.selected, width, room));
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
            secs,
        }
    }

    fn shown_rows(panel: &mut Panel, live: &Live, width: usize, height: usize) -> Vec<String> {
        let rows = panel.rows(live);
        let lines = lines(rows, panel.selected, width, height);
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
        for line in lines(rows, 1, 80, 3) {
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
        let rows = shown_rows(&mut Panel::default(), &live, 400, 6);
        assert_eq!(rows[0].trim_end(), format!("▸ {e}  {e}  {e}"));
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
                told: false,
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
        for ascii in [false, true] {
            events::set_ascii(ascii);
            for tab in [0, SKILLS] {
                for width in 0..140 {
                    for selected in [0, 3, 99] {
                        let mut panel = Panel {
                            tab,
                            selected,
                            told: false,
                        };
                        let rows = panel.rows(&live);
                        for row in lines(rows, panel.selected, width, 6) {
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
}
