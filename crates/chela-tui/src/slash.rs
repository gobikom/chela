//! The slash list (#467): while the draft is one word that starts with `/`, the commands
//! and the session's skills that match it are listed above the input box. The list only
//! edits the draft; nothing is sent to chela until the person presses Enter on the line.

use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span};

use crate::{cells, events, take_graphemes, thai, thai_words};

/// Item rows the list shows; one hint row follows them.
pub const ITEM_ROWS: usize = 3;
/// Rows the list takes in the viewport.
pub const HEIGHT: u16 = ITEM_ROWS as u16 + 1;
/// The widest name column, in cells; a longer name pushes its own note to the right.
const NAME_CELLS: usize = 24;

/// The commands `/help` names, each with a short note.
pub const COMMANDS: &[(&str, &str)] = &[
    ("model", "switch or list models"),
    ("retry", "send the last prompt again"),
    ("compact", "summarize the conversation"),
    ("goal", "set or show the goal"),
    ("skills", "list skills"),
    ("status", "session status"),
    ("bg", "background work"),
    ("tasks", "queued tasks"),
    ("steer", "guide the running turn"),
    ("stop", "cancel the running turn"),
    ("exit", "quit"),
    ("help", "keys and commands"),
];

/// One row of the list: the word after `/`, and what it is.
#[derive(Debug, PartialEq)]
pub struct Item {
    pub name: String,
    pub note: String,
}

/// A skill name the list may show and put in the draft: the plain shape chela itself
/// lists (ASCII letters and digits, then also `: _ - .`, at most 64 bytes) that the
/// credential scrub leaves as it is. Any other name is not listed, so the name shown is
/// always the name completed.
pub fn plain_name(name: &str) -> bool {
    let mut bytes = name.bytes();
    name.len() <= 64
        && bytes.next().is_some_and(|b| b.is_ascii_alphanumeric())
        && bytes.all(|b| b.is_ascii_alphanumeric() || matches!(b, b':' | b'_' | b'-' | b'.'))
        && crate::scrub::scrub(name) == name
}

/// Commands first, then skills as `skill · {description}`. A skill named like a command,
/// or like a skill before it, is dropped: the command wins in chela too.
pub fn items(skills: &[(String, String)]) -> Vec<Item> {
    let mut out: Vec<Item> = COMMANDS
        .iter()
        .map(|(name, note)| Item {
            name: (*name).into(),
            note: (*note).into(),
        })
        .collect();
    for (name, description) in skills {
        if out.iter().any(|i| i.name == *name) {
            continue;
        }
        let note = match description.as_str() {
            "" => "skill".to_string(),
            d => format!("skill {} {d}", events::glyph("·", "-")),
        };
        out.push(Item {
            name: name.clone(),
            note,
        });
    }
    out
}

/// The items whose name starts with `typed` (case-sensitive), in order, except that an
/// exact match comes first: Enter on a name typed in full sends the line.
pub fn filter(items: Vec<Item>, typed: &str) -> Vec<Item> {
    let mut found: Vec<Item> = items
        .into_iter()
        .filter(|i| i.name.starts_with(typed))
        .collect();
    if let Some(at) = found.iter().position(|i| i.name == typed) {
        found[..=at].rotate_right(1);
    }
    found
}

/// What is typed after the `/`, when the draft is one word that starts with it.
pub fn typed(draft: &str) -> Option<&str> {
    draft
        .strip_prefix('/')
        .filter(|rest| !rest.contains(char::is_whitespace))
}

/// The list's own state. Whether it is open is worked out from the draft each time
/// (`open`), so it cannot stay open over a draft it does not belong to.
#[derive(Default)]
pub struct Slash {
    pub selected: usize,
    /// The draft `selected` and `closed` belong to.
    draft: String,
    /// Esc closed the list for this draft.
    closed: bool,
}

impl Slash {
    /// The matching items for `draft`, empty when the list is closed. A changed draft
    /// starts again from the first row and forgets an Esc.
    pub fn open(&mut self, draft: &str, skills: &[(String, String)]) -> Vec<Item> {
        if draft != self.draft {
            self.draft = draft.to_string();
            self.selected = 0;
            self.closed = false;
        }
        let Some(typed) = typed(draft).filter(|_| !self.closed) else {
            return Vec::new();
        };
        let found = filter(items(skills), typed);
        self.selected = self.selected.min(found.len().saturating_sub(1));
        found
    }

    /// Esc: closed until the draft changes.
    pub fn close(&mut self) {
        self.closed = true;
    }
}

/// `text` in the transcript's display form, cut to `width` cells between clusters with an
/// ellipsis when it does not fit.
fn fit(text: &str, width: usize) -> String {
    let safe = thai_words::paint_safe(text);
    let shown = thai::display(&safe);
    if cells(&shown) <= width {
        return shown.into_owned();
    }
    let ellipsis = events::glyph("…", "...");
    let kept = take_graphemes(&shown, width.saturating_sub(cells(ellipsis)));
    take_graphemes(&format!("{kept}{ellipsis}"), width)
}

/// `ITEM_ROWS` item rows with the selected one in view, then the hint row. No row is
/// wider than `width` cells.
pub fn rows(found: &[Item], selected: usize, width: usize) -> Vec<Line<'static>> {
    let dim = events::dim();
    let name_cells = found
        .iter()
        .map(|i| cells(&i.name))
        .max()
        .unwrap_or(0)
        .min(NAME_CELLS);
    let first = selected.saturating_sub(ITEM_ROWS - 1);
    let mut out: Vec<Line> = (first..first + ITEM_ROWS)
        .map(|at| {
            let Some(item) = found.get(at) else {
                return Line::default();
            };
            let (mark, style) = if at == selected {
                let on = events::fg(Color::Cyan).add_modifier(Modifier::BOLD);
                (events::glyph("▸ ", "> "), on)
            } else {
                ("  ", Style::new())
            };
            let name = fit(&format!("{mark}/{:<name_cells$}", item.name), width);
            let note = fit(&format!("  {}", item.note), width - cells(&name));
            vec![Span::styled(name, style), Span::styled(note, dim)].into()
        })
        .collect();
    let hint = format!(
        "  {} of {} {dot} {} select {dot} tab complete {dot} esc close",
        selected + 1,
        found.len(),
        events::glyph("↑↓", "up/down"),
        dot = events::glyph("·", "-"),
    );
    out.push(Span::styled(fit(&hint, width), dim).into());
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn skills(list: &[(&str, &str)]) -> Vec<(String, String)> {
        list.iter()
            .map(|(n, d)| (n.to_string(), d.to_string()))
            .collect()
    }

    fn names(found: &[Item]) -> Vec<&str> {
        found.iter().map(|i| i.name.as_str()).collect()
    }

    fn text(line: &Line<'_>) -> String {
        line.spans.iter().map(|s| s.content.as_ref()).collect()
    }

    /// V4: prefix match on the name, commands before skills, and a skill named like a
    /// command (or like an earlier skill) is dropped.
    #[test]
    fn filter_is_a_prefix_match_with_commands_first() {
        let _g = events::display_test_lock();
        let sk = skills(&[
            ("hello", "say hello"),
            ("help", "not the command"),
            ("status-page", ""),
            ("hello", "again"),
        ]);
        let all = items(&sk);
        assert_eq!(all.len(), COMMANDS.len() + 2);
        assert_eq!(names(&all[..COMMANDS.len()]), {
            let c: Vec<&str> = COMMANDS.iter().map(|(n, _)| *n).collect();
            c
        });
        let found = filter(items(&sk), "h");
        assert_eq!(names(&found), ["help", "hello"]);
        assert_eq!(found[0].note, "keys and commands");
        assert_eq!(found[1].note, "skill · say hello");
        assert_eq!(
            names(&filter(items(&sk), "st")),
            ["status", "steer", "stop", "status-page"]
        );
        assert_eq!(filter(items(&sk), "st")[3].note, "skill");
        // Case-sensitive, and a prefix of the name only (never a match inside it).
        assert!(filter(items(&sk), "H").is_empty());
        assert!(filter(items(&sk), "ello").is_empty());
        assert_eq!(filter(items(&sk), "").len(), COMMANDS.len() + 2);
    }

    /// An exact name is listed first, so Enter on a name typed in full sends it even when
    /// a longer command comes earlier in the list.
    #[test]
    fn an_exact_match_is_listed_first() {
        let sk = skills(&[("go", "run go"), ("goalie", "")]);
        assert_eq!(names(&filter(items(&sk), "go")), ["go", "goal", "goalie"]);
        assert_eq!(names(&filter(items(&sk), "goa")), ["goal", "goalie"]);
    }

    #[test]
    fn typed_needs_one_word_after_a_leading_slash() {
        assert_eq!(typed("/"), Some(""));
        assert_eq!(typed("/he"), Some("he"));
        assert_eq!(typed("/ไทย"), Some("ไทย"));
        for draft in ["", "he", " /he", "/he ", "/he llo", "/he\n", "/he\tx"] {
            assert_eq!(typed(draft), None, "{draft:?}");
        }
    }

    #[test]
    fn plain_name_is_the_shape_chela_lists() {
        for ok in ["hello", "a", "code-review", "ns:skill_1.x", "9lives"] {
            assert!(plain_name(ok), "{ok}");
        }
        let long = "a".repeat(65);
        let token = format!("sk-ant-{}", "a1B2".repeat(8));
        for bad in [
            "",
            "-x",
            "a b",
            "a/b",
            "a\u{1b}[31m",
            "สวัสดี",
            "a\n",
            long.as_str(),
            token.as_str(),
        ] {
            assert!(!plain_name(bad), "{bad:?}");
        }
        assert!(plain_name(&"a".repeat(64)));
    }

    /// Esc closes the list for the draft it was pressed on; a changed draft opens it
    /// again and starts from the first row.
    #[test]
    fn open_follows_the_draft() {
        let mut s = Slash::default();
        assert_eq!(s.open("/", &[]).len(), COMMANDS.len());
        s.selected = 4;
        assert_eq!(s.open("/", &[]).len(), COMMANDS.len());
        assert_eq!(s.selected, 4);
        assert_eq!(
            names(&s.open("/s", &[])),
            ["skills", "status", "steer", "stop"]
        );
        assert_eq!(s.selected, 0);
        s.selected = 99;
        s.open("/s", &[]);
        assert_eq!(s.selected, 3, "the selection never passes the last row");
        s.close();
        assert!(s.open("/s", &[]).is_empty());
        assert_eq!(s.open("/st", &[]).len(), 3);
        for closed in ["", "hello", "/st op", "/st\n", "/nothing-like-this"] {
            assert!(s.open(closed, &[]).is_empty(), "{closed:?}");
        }
    }

    /// V5 (row side): no row is wider than the area at any width, in both glyph modes,
    /// and a cut shows an ellipsis.
    #[test]
    fn rows_fit_every_width() {
        let _g = events::display_test_lock();
        let sk = skills(&[
            ("hello", &"long description ".repeat(20)),
            (&"n".repeat(64), "ผู้ใหญ่ทำน้ำ 日本語の説明 🙂 mixed"),
        ]);
        let found = filter(items(&sk), "");
        for ascii in [false, true] {
            events::set_ascii(ascii);
            for width in 0..140 {
                for selected in [0, 5, found.len() - 2, found.len() - 1] {
                    let rows = rows(&found, selected, width);
                    assert_eq!(rows.len(), usize::from(HEIGHT));
                    for row in &rows {
                        assert!(cells(&text(row)) <= width, "{width}: {:?}", text(row));
                    }
                }
            }
        }
        events::set_ascii(false);
        let rows = rows(&found, found.len() - 2, 60);
        let hello = text(&rows[ITEM_ROWS - 1]);
        assert!(hello.starts_with("▸ /hello"), "{hello}");
        assert!(hello.ends_with('…'), "{hello}");
        assert_eq!(cells(&hello), 60);
    }

    /// The selected row stays in view, the counter names it, and rows past the end of the
    /// list are blank.
    #[test]
    fn rows_keep_the_selection_in_view() {
        let _g = events::display_test_lock();
        let many: Vec<(String, String)> = (0..200)
            .map(|i| (format!("s{i:03}"), String::new()))
            .collect();
        let found = filter(items(&many), "s0");
        assert_eq!(found.len(), 100);
        let top: Vec<String> = rows(&found, 0, 80).iter().map(text).collect();
        assert!(top[0].starts_with("▸ /s000"), "{top:?}");
        assert!(top[1].starts_with("  /s001"), "{top:?}");
        assert!(top[3].contains("1 of 100 · ↑↓ select · tab complete · esc close"));
        let low: Vec<String> = rows(&found, 57, 80).iter().map(text).collect();
        assert!(
            low[0].starts_with("  /s055") && low[2].starts_with("▸ /s057"),
            "{low:?}"
        );
        assert!(low[3].contains("58 of 100"), "{low:?}");
        let one = filter(items(&[]), "he");
        let short: Vec<String> = rows(&one, 0, 80).iter().map(text).collect();
        assert_eq!(short[0], "▸ /help  keys and commands");
        assert_eq!((short[1].as_str(), short[2].as_str()), ("", ""));
        events::set_ascii(true);
        let ascii: Vec<String> = rows(&one, 0, 80).iter().map(text).collect();
        events::set_ascii(false);
        assert_eq!(ascii[0], "> /help  keys and commands");
        assert_eq!(
            ascii[3],
            "  1 of 1 - up/down select - tab complete - esc close"
        );
    }
}
