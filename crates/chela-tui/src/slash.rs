//! The slash list (#467): while the draft is one word that starts with `/`, the commands
//! and skills that match it are listed above the input box. The list only edits the draft.

use ratatui::style::{Color, Modifier, Style};
use ratatui::text::Line;

use crate::{events, fit_spans, thai_words, wire};

/// Item rows the list shows, and its height with the hint row that follows them.
pub const ITEM_ROWS: usize = 3;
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
    ("changes", "list files each turn wrote"),
    ("diff", "show a turn's changed lines"),
    ("undo", "undo a turn's file changes"),
    ("redo", "redo a turn's file changes"),
    ("tasks", "queued tasks"),
    ("steer", "guide the running turn"),
    ("stop", "cancel the running turn"),
    ("orchestrate", "run a batch"),
    ("exit", "quit"),
    ("quit", "quit"),
    ("help", "keys and commands"),
];

/// Commands chela may announce that the plain list does not hold: shown only when it
/// announced them, so an older chela or the plain chat is unchanged.
const ANNOUNCED_COMMANDS: [(&str, &str); 2] = [
    ("proactive", "control wakes"),
    ("proposals", "saved proposals"),
];

/// One row of the list: the word after `/`, and what it is.
#[derive(Debug, PartialEq)]
pub struct Item {
    pub name: String,
    pub note: String,
}

/// Whether chela may announce `name` as a command beyond the plain list.
pub fn may_announce(name: &str) -> bool {
    ANNOUNCED_COMMANDS
        .iter()
        .any(|(command, _)| *command == name)
}

/// A skill name the list may show and complete: the plain shape chela itself lists (ASCII
/// letters and digits, then also `: _ - .`, at most 64 bytes), unchanged by the scrub.
pub fn plain_name(name: &str) -> bool {
    let mut bytes = name.bytes();
    name.len() <= 64
        && bytes.next().is_some_and(|b| b.is_ascii_alphanumeric())
        && bytes.all(|b| b.is_ascii_alphanumeric() || matches!(b, b':' | b'_' | b'-' | b'.'))
        && crate::scrub::display_raw(name) == name
}

/// Commands first, then skills as `skill · {description}` (in the approval card's escaped
/// form). A skill named like a command or an earlier skill is dropped: the command wins.
pub fn items(skills: &[events::Listed]) -> Vec<Item> {
    items_with(skills, None)
}

/// Like [`items`], plus the commands chela announced that the plain list omits.
fn items_with(skills: &[events::Listed], announced: Option<&[String]>) -> Vec<Item> {
    let mut out: Vec<Item> = COMMANDS
        .iter()
        .map(|(name, note)| Item {
            name: (*name).into(),
            note: (*note).into(),
        })
        .collect();
    for (name, note) in ANNOUNCED_COMMANDS {
        if announced.is_some_and(|commands| commands.iter().any(|command| command == name)) {
            out.push(Item {
                name: name.into(),
                note: note.into(),
            });
        }
    }
    for (name, description, _) in skills {
        if out.iter().any(|i| i.name == *name) {
            continue;
        }
        let note = match description.as_str() {
            "" => "skill".to_string(),
            d => format!(
                "skill {} {}",
                events::glyph("·", "-"),
                thai_words::field_display(d)
            ),
        };
        out.push(Item {
            name: name.clone(),
            note,
        });
    }
    out
}

/// The items whose name starts with `typed` (case-sensitive), in order.
pub fn filter(mut items: Vec<Item>, typed: &str) -> Vec<Item> {
    items.retain(|i| i.name.starts_with(typed));
    items
}

/// What is typed after the `/`, when the draft is one word that starts with it.
pub fn typed(draft: &str) -> Option<&str> {
    draft
        .strip_prefix('/')
        .filter(|rest| !rest.contains(char::is_whitespace))
}

/// The list's own state; whether it is open is worked out from the draft (`open`).
#[derive(Default)]
pub struct Slash {
    pub selected: usize,
    /// Up or Down moved the selection since the list opened: only then Enter completes.
    pub moved: bool,
    draft: String, // the draft `selected`, `moved` and `closed` belong to
    closed: bool,  // by Esc, for this draft
    /// The list would be open, but for `hidden`: the draft is a slash word that matches something.
    pub wanted: bool,
    /// Set by `draw`: no room for the list (an approval card, a short viewport), and
    /// whether the last frame showed it.
    pub hidden: bool,
    pub shown: bool,
}

impl Slash {
    /// The items matching `draft` that work when `wired` (the commands chela takes on the signed
    /// channel). None, or a new draft: no row is chosen.
    pub fn open(
        &mut self,
        draft: &str,
        skills: &[events::Listed],
        wired: Option<&[String]>,
    ) -> Vec<Item> {
        if draft != self.draft {
            self.draft = draft.to_string();
            self.closed = false;
            self.pick(0, false);
        }
        let mut found = match typed(draft).filter(|_| !self.closed) {
            Some(typed) => filter(items_with(skills, wired), typed),
            None => Vec::new(),
        };
        found.retain(|item| wired.is_none_or(|commands| wire::offered(&item.name, commands)));
        // #545: a bare `/model` lists the models only where chela takes it (`wire::frame_for`).
        let bare = wired.is_none_or(|commands| commands.iter().any(|c| c == "model"));
        if let Some(model) = found.iter_mut().find(|i| !bare && i.name == "model") {
            model.note = "switch to the model you name".into();
        }
        if found.is_empty() {
            self.pick(0, false);
        }
        self.selected = self.selected.min(found.len().saturating_sub(1));
        self.wanted = !found.is_empty();
        // Hidden (a card, the panel, a short viewport) it takes no key, but keeps its chosen row.
        if self.hidden {
            Vec::new()
        } else {
            found
        }
    }

    /// Up or Down to row `to`: only a move counts as choosing a row.
    pub fn step(&mut self, to: usize) {
        self.pick(to, self.moved || to != self.selected);
    }

    /// The selected row, and whether Up or Down chose it.
    pub fn pick(&mut self, at: usize, moved: bool) {
        (self.selected, self.moved) = (at, moved);
    }

    pub fn close(&mut self) {
        self.closed = true;
    }
}

/// The item rows with the selected one in view, then the hint row, all through the approval
/// card's painter (`fit_spans`): escaped display form, cut to `width` cells.
pub fn rows(found: &[Item], selected: usize, width: usize) -> Vec<Line<'static>> {
    let dim = events::dim();
    let name_cells = found.iter().map(|i| i.name.len().min(NAME_CELLS)).max();
    let name_cells = name_cells.unwrap_or(0);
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
            let name = format!("{mark}/{:<name_cells$}", item.name);
            fit_spans(
                vec![(name, style), (format!("  {}", item.note), dim)],
                width,
            )
            .into()
        })
        .collect();
    let hint = format!(
        "  {} of {} {dot} tab complete {dot} {} choose, then enter {dot} esc close",
        selected + 1,
        found.len(),
        events::glyph("↑↓", "up/down"),
        dot = events::glyph("·", "-"),
    );
    out.push(fit_spans(vec![(hint, dim)], width).into());
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cells;

    fn skills(list: &[(&str, &str)]) -> Vec<events::Listed> {
        list.iter()
            .map(|(n, d)| (n.to_string(), d.to_string(), String::new()))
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

    #[test]
    fn announced_proactive_commands_are_listed_with_notes() {
        let _g = events::display_test_lock();
        let commands = ["proactive".to_string(), "proposals".to_string()];
        let mut s = Slash::default();
        let found = s.open("/", &[], Some(&commands));
        let note = |name: &str| {
            found
                .iter()
                .find(|i| i.name == name)
                .map(|i| i.note.clone())
        };
        assert_eq!(note("proactive").as_deref(), Some("control wakes"));
        assert_eq!(note("proposals").as_deref(), Some("saved proposals"));
        for commands in [None, Some(&[][..])] {
            let mut s = Slash::default();
            let found = s.open("/", &[], commands);
            for name in ["proactive", "proposals"] {
                assert!(!found.iter().any(|i| i.name == name), "{name} {commands:?}");
            }
        }
    }

    /// Esc closes the list for the draft it was pressed on; a changed draft opens it
    /// again. A changed draft, and a list that is closed or has no room, forget the row
    /// that was chosen.
    #[test]
    fn open_follows_the_draft() {
        let mut s = Slash::default();
        assert_eq!(s.open("/", &[], None).len(), COMMANDS.len());
        s.pick(4, true);
        assert_eq!(s.open("/", &[], None).len(), COMMANDS.len());
        assert_eq!((s.selected, s.moved), (4, true));
        assert_eq!(
            names(&s.open("/s", &[], None)),
            ["skills", "status", "steer", "stop"]
        );
        assert_eq!((s.selected, s.moved), (0, false));
        s.pick(99, true);
        s.open("/s", &[], None);
        assert_eq!(s.selected, 3, "the selection never passes the last row");
        s.close();
        assert!(s.open("/s", &[], None).is_empty());
        assert_eq!((s.selected, s.moved), (0, false), "esc forgets the row");
        assert_eq!(s.open("/st", &[], None).len(), 3);
        s.pick(2, true);
        s.hidden = true;
        assert!(s.open("/st", &[], None).is_empty());
        s.hidden = false;
        assert_eq!(s.open("/st", &[], None).len(), 3);
        assert_eq!(
            (s.selected, s.moved),
            (2, true),
            "no room keeps the chosen row"
        );
        s.step(2);
        assert!(s.moved, "a step that moves nothing keeps what was chosen");
        s.pick(0, false);
        s.step(0);
        assert!(!s.moved, "a step that moves nothing chooses nothing");
        s.step(1);
        assert!(s.moved);
        for closed in ["", "hello", "/st op", "/st\n", "/nothing-like-this"] {
            assert!(s.open(closed, &[], None).is_empty(), "{closed:?}");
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
        let many: Vec<events::Listed> = (0..200)
            .map(|i| (format!("s{i:03}"), String::new(), String::new()))
            .collect();
        let found = filter(items(&many), "s0");
        assert_eq!(found.len(), 100);
        let top: Vec<String> = rows(&found, 0, 80).iter().map(text).collect();
        assert!(top[0].starts_with("▸ /s000"), "{top:?}");
        assert!(top[1].starts_with("  /s001"), "{top:?}");
        assert_eq!(
            top[3],
            "  1 of 100 · tab complete · ↑↓ choose, then enter · esc close"
        );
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
            "  1 of 1 - tab complete - up/down choose, then enter - esc close"
        );
    }
}
