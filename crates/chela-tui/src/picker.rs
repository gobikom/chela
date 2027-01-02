//! chela#815: the model picker, shown in place of the input box. Its rows come from
//! `chela models --choices`, asked off the UI thread; a paid row says so before use.

use std::sync::mpsc::{self, Receiver, TryRecvError};
use std::time::{Duration, Instant};

use ratatui::crossterm::event::{KeyCode, KeyEvent, KeyModifiers};
use ratatui::layout::{Position, Rect};
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, Paragraph};
use ratatui::Frame;
use serde_json::Value;

use crate::thai_words::field_display;
use crate::{cells, events, input, scrub, take_graphemes, thai, ARM_DELAY};

struct Choice {
    id: String, // empty: a provider with no listed model
    short: String,
    provider: String,
    state: &'static str,
    ready: bool,
    paid: bool,
    fix: String,
}

/// A sign-in the quick list did not ask about.
const CHECKING: &str = "checking";

pub enum Act {
    Stay,
    Close,
    Use(String),
}

pub struct Picker {
    bin: String,
    rows: Vec<Choice>,
    default: String,
    active: String,
    filter: input::Input,
    selected: Option<usize>,
    note: String,
    auto: bool,  // it opened by itself: never on a paid row, and not on keys typed ahead
    moved: bool, // the person chose the row: a later answer leaves it there
    opened: Instant,
    /// The running list call; `true` while it is the first, quick one.
    listing: Option<(bool, Receiver<Option<Value>>)>,
    /// The running save, with the id being saved.
    saving: Option<(String, Receiver<Option<Value>>)>,
    saved: bool, // a list asked before a save must not undo its mark
}

/// Whether `id` is safe to hand back to chela as one argument or one line.
pub fn plain_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 128
        && !id.starts_with('-')
        && id.bytes().all(|b| b.is_ascii_graphic())
}

/// Text from another program, made safe to draw.
fn clean(value: &Value) -> String {
    field_display(&scrub::display(value.as_str().unwrap_or_default()))
}

fn choices(report: &Value) -> Vec<Choice> {
    let mut rows = Vec::new();
    for provider in report["providers"].as_array().into_iter().flatten() {
        let (state, ready) = match provider["state"].as_str() {
            _ if provider["source"] == "not_checked" => (CHECKING, false),
            Some("ready") => ("ready", true),
            Some("expired") => ("sign-in expired", false),
            Some("needs_key") => ("needs a key", false),
            Some("signed_out") => ("signed out", false),
            _ => ("not checked", false),
        };
        let row = |id: String, short: String| Choice {
            id,
            short,
            provider: clean(&provider["name"]),
            state,
            ready,
            // Anything but a plain "no" may cost money.
            paid: provider["paid"] != false,
            fix: clean(&provider["fix"]),
        };
        let models = provider["models"].as_array();
        let listed = models.into_iter().flatten().filter_map(|model| {
            let id = model["id"].as_str().filter(|id| plain_id(id))?;
            Some(row(id.to_string(), clean(&model["short"])))
        });
        let before = rows.len();
        rows.extend(listed);
        if rows.len() == before {
            rows.push(row(String::new(), "other".to_string()));
        }
    }
    // What can be used now is on screen first, and what costs nothing before what may.
    rows.sort_by_key(|row| (!row.ready && row.state != CHECKING, row.paid));
    rows
}

impl Picker {
    pub fn open(bin: &str, active: &str, auto: bool) -> Self {
        let mut picker = Picker {
            bin: bin.to_string(),
            rows: Vec::new(),
            default: String::new(),
            active: active.to_string(),
            filter: input::Input::default(),
            selected: None,
            note: String::new(),
            auto,
            moved: false,
            opened: Instant::now(),
            listing: None,
            saving: None,
            saved: false,
        };
        picker.list(true);
        picker
    }

    /// Lists the choices: first the quick way, then with every sign-in checked.
    fn list(&mut self, quick: bool) {
        let how = if quick { "--quick" } else { "--all" };
        let rx = self.run(&["models", "--choices", "--json", how]);
        self.listing = Some((quick, rx));
    }

    /// Runs chela off the UI thread, with a time and a size limit.
    fn run(&self, args: &[&str]) -> Receiver<Option<Value>> {
        let bin = self.bin.clone();
        let args: Vec<String> = args.iter().map(|a| a.to_string()).collect();
        let (tx, rx) = mpsc::channel();
        let _ = std::thread::Builder::new().spawn(move || {
            let args: Vec<&str> = args.iter().map(String::as_str).collect();
            let out = crate::bounded_output(&bin, &args, Duration::from_secs(3), 16 * 1024);
            let report = out.and_then(|(_, out)| serde_json::from_slice::<Value>(&out).ok());
            let _ = tx.send(report.filter(|report| report["schema"] == 1));
        });
        rx
    }

    /// Takes the answers of the running calls, when they came.
    pub fn poll(&mut self) {
        let came = |rx: &Receiver<Option<Value>>| match rx.try_recv() {
            Err(TryRecvError::Empty) => None,
            report => Some(report.ok().flatten()),
        };
        if let Some(report) = self.listing.as_ref().and_then(|job| came(&job.1)) {
            let quick = self.listing.take().is_some_and(|job| job.0);
            self.listed(report);
            if quick && self.rows.iter().any(|row| row.state == CHECKING) {
                self.list(false);
            }
        }
        if let Some(report) = self.saving.as_ref().and_then(|job| came(&job.1)) {
            let id = self.saving.take().map(|job| job.0).unwrap_or_default();
            let report = report.unwrap_or_default();
            if report["saved"] == true {
                (self.default, self.saved) = (id, true);
            }
            let line = clean(&report["line"]);
            self.note = if line.is_empty() {
                "Could not save the default.".to_string()
            } else {
                line
            };
        }
    }

    fn listed(&mut self, report: Option<Value>) {
        let Some(report) = report else {
            // The quick list stays; only what it did not ask stays unanswered.
            for row in self.rows.iter_mut().filter(|row| row.state == CHECKING) {
                row.state = "not checked";
            }
            if self.rows.is_empty() {
                self.note = "Could not list the models.\nType /model <name> instead.".to_string();
            }
            return;
        };
        let was = self.selected.and_then(|at| self.rows.get(at));
        let was = was.map(|row| (row.id.clone(), row.provider.clone(), row.ready && !row.paid));
        self.rows = choices(&report);
        if !self.saved && report["decision"]["kind"] == "configured" {
            self.default = clean(&report["decision"]["model"]);
        }
        self.selected = was.as_ref().and_then(|(id, provider, _)| {
            let same = |row: &Choice| row.id == *id && row.provider == *provider;
            self.rows.iter().position(same)
        });
        if !(self.moved || was.is_some_and(|was| was.2)) || self.selected.is_none() {
            self.preselect();
        }
    }

    fn visible(&self) -> Vec<usize> {
        let word = self.filter.text().to_lowercase();
        let has = |text: &String| text.to_lowercase().contains(&word);
        let rows = self.rows.iter().enumerate();
        rows.filter(|(_, r)| has(&r.id) || has(&r.short) || has(&r.provider))
            .map(|(at, _)| at)
            .collect()
    }

    fn preselect(&mut self) {
        let visible = self.visible();
        let find = |test: &dyn Fn(&Choice) -> bool| {
            visible.iter().copied().find(|&at| test(&self.rows[at]))
        };
        let free = find(&|r| r.ready && !r.paid && !r.id.is_empty());
        self.selected = if self.auto {
            free
        } else {
            find(&|r| !r.id.is_empty() && r.id == self.active)
                .or(free)
                .or_else(|| visible.first().copied())
        };
    }

    pub fn key(&mut self, k: KeyEvent) -> Act {
        let visible = self.visible();
        let at = visible.iter().position(|&at| Some(at) == self.selected);
        match k.code {
            KeyCode::Esc => return Act::Close,
            KeyCode::Up | KeyCode::Down => {
                let next = match (at, k.code) {
                    (Some(at), KeyCode::Up) => at.saturating_sub(1),
                    (Some(at), _) => at + 1,
                    (None, _) => 0,
                };
                let next = next.min(visible.len().saturating_sub(1));
                self.selected = visible.get(next).copied();
                self.moved = true;
                self.note.clear();
            }
            KeyCode::Enter | KeyCode::Tab => return self.choose(k.code == KeyCode::Tab),
            KeyCode::Backspace => {
                self.filter.backspace();
                self.note.clear();
                self.preselect();
            }
            KeyCode::Char(c)
                if !k.modifiers.contains(KeyModifiers::CONTROL)
                    && self.filter.text().len() < 64 =>
            {
                self.filter.insert(c.encode_utf8(&mut [0; 4]));
                self.moved = false;
                self.note.clear();
                self.preselect();
            }
            _ => {}
        }
        Act::Stay
    }

    fn choose(&mut self, save: bool) -> Act {
        if self.auto && self.opened.elapsed() < ARM_DELAY {
            return Act::Stay;
        }
        let Some(row) = self.selected.and_then(|at| self.rows.get(at)) else {
            self.note = "Choose a row with up or down.".to_string();
            return Act::Stay;
        };
        if row.state == CHECKING {
            self.note = format!("{}: still checking. Try again in a moment.", row.provider);
            return Act::Stay;
        }
        if !row.ready || row.id.is_empty() {
            // The one place a screen that fixes this row would open instead.
            self.note = format!("{}: {}.\n{}", row.provider, row.state, row.fix);
            return Act::Stay;
        }
        let id = row.id.clone();
        if !save {
            return Act::Use(id);
        }
        if self.saving.is_none() {
            self.note = "Saving...".to_string();
            let rx = self.run(&["models", "--set-default", &id, "--json"]);
            self.saving = Some((id, rx));
        }
        Act::Stay
    }

    pub fn say(&mut self, note: &str) {
        self.note = note.to_string();
    }

    fn row_line(&self, at: usize) -> Line<'static> {
        let row = &self.rows[at];
        let chosen = self.selected == Some(at);
        let mark = if chosen {
            events::glyph("›", ">")
        } else {
            " "
        };
        let tags = [
            (!row.id.is_empty() && row.id == self.active, "in use"),
            (!row.id.is_empty() && row.id == self.default, "default"),
            (row.paid, "paid API key"),
        ];
        let tags: Vec<_> = tags.iter().filter(|t| t.0).map(|t| t.1).collect();
        let name = row.id.rsplit('/').next().unwrap_or_default();
        let text = format!("{mark} {:<8} {}  {name}", row.short, tags.join(", "));
        let style = match (chosen, row.ready) {
            (true, _) => events::fg(Color::Cyan).add_modifier(Modifier::BOLD),
            (false, true) => Style::new(),
            (false, false) => events::dim(),
        };
        Line::styled(text, style)
    }

    /// Draws the list and gives the place of the filter's cursor.
    pub fn draw(&self, f: &mut Frame, area: Rect) -> Position {
        let title = " Choose a model  filter: ";
        let filter = field_display(self.filter.text());
        let filter = thai::display(&filter).into_owned();
        let block = Block::bordered()
            .border_style(events::fg(Color::Cyan))
            .title(Span::raw(format!("{title}{filter}")));
        let inner = block.inner(area);
        let width = usize::from(inner.width);
        let mut note = self.note.clone();
        if note.is_empty() && self.rows.is_empty() && self.listing.is_some() {
            note = "checking sign-ins...".to_string();
        }
        let mut notes: Vec<Line> = Vec::new();
        for part in note.lines() {
            // Wrapped, not cut: a command to run must be whole.
            let mut rest = part;
            while !rest.is_empty() && width > 0 {
                let mut head = crate::wrap::word_prefix(rest, width).to_string();
                if head.is_empty() {
                    head = take_graphemes(rest, width);
                }
                if head.is_empty() {
                    break;
                }
                rest = rest.get(head.len()..).unwrap_or_default().trim_start();
                notes.push(Line::styled(head, events::fg(Color::Yellow)));
            }
        }
        let mut list = Vec::new();
        let (mut provider, mut chosen) = ("", 0);
        for at in self.visible() {
            let row = &self.rows[at];
            if row.provider != provider {
                provider = &row.provider;
                let paid = if row.paid { "  paid API key" } else { "" };
                let head = format!("  {}  {}{paid}", row.provider, row.state);
                list.push(Line::styled(head, events::dim()));
            }
            if self.selected == Some(at) {
                chosen = list.len();
            }
            list.push(self.row_line(at));
        }
        let room = usize::from(inner.height).saturating_sub(notes.len());
        let first = (chosen + 1).saturating_sub(room);
        let mut lines: Vec<Line> = list.into_iter().skip(first).take(room).collect();
        lines.resize_with(room, Line::default);
        lines.extend(notes);
        for line in &mut lines {
            let text: String = line.spans.iter().map(|s| &*s.content).collect();
            *line = Line::styled(take_graphemes(&text, width), line.style);
        }
        f.render_widget(Paragraph::new(lines).block(block), area);
        let col = (1 + cells(title) + cells(&filter)).min(usize::from(area.width).max(2) - 2);
        Position::new(area.x + col as u16, area.y)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ratatui::backend::TestBackend;
    use ratatui::Terminal;
    use serde_json::json;

    #[cfg(unix)]
    #[allow(dead_code)]
    mod exec_support {
        include!("../../../test-support/write_executable.rs");
    }

    /// A model is set, so the quick list did not ask `claude`; the full one finds it signed in.
    #[cfg(unix)]
    #[test]
    fn claude_shows_checking_and_then_what_the_full_check_found() {
        let dir = std::env::temp_dir().join(format!("chela-815-check-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let row = |state: &str, source: &str| {
            let model = r#"{"id":"agent/opus","short":"opus"}"#;
            let head = r#"{"schema":1,"decision":{"kind":"configured","model":"glm-5.2"},"#;
            format!(
                r#"{head}"providers":[{{"name":"Claude Code","state":"{state}","source":"{source}","paid":false,"models":[{model}]}}]}}"#
            )
        };
        let (quick, full) = (row("unknown", "not_checked"), row("ready", "claude_cli"));
        let bin = dir.join("chela");
        let script = format!(
            "#!/bin/sh\nif [ \"$4\" = --quick ]; then echo '{quick}'; exit; fi\n\
             while [ ! -e \"$0.go\" ]; do sleep 0.05; done\necho '{full}'\n"
        );
        exec_support::write_executable(&bin, script);
        let mut opened = Picker::open(bin.to_str().unwrap(), "glm-5.2", false);
        let end = Instant::now() + Duration::from_secs(10);
        let wait = |opened: &mut Picker, state: &str| {
            while opened.rows.first().is_none_or(|row| row.state != state) {
                assert!(Instant::now() < end, "never {state}");
                opened.poll();
                std::thread::sleep(Duration::from_millis(10));
            }
        };
        wait(&mut opened, CHECKING);
        assert!(screen(&opened, 60).0.contains("Claude Code  checking"));
        assert!(matches!(press(&mut opened, KeyCode::Enter), Act::Stay));
        assert!(opened.note.contains("still checking"), "{}", opened.note);
        std::fs::write(dir.join("chela.go"), "").unwrap();
        wait(&mut opened, "ready");
        assert!(matches!(press(&mut opened, KeyCode::Enter), Act::Use(id) if id == "agent/opus"));
        std::fs::remove_dir_all(dir).ok();
    }

    fn report() -> Value {
        let provider = |name: &str, state: &str, paid: bool, ids: &[(&str, &str)], fix: &str| {
            let models: Vec<_> = ids
                .iter()
                .map(|(id, short)| json!({"id": id, "short": short}))
                .collect();
            json!({"name": name, "state": state, "paid": paid, "models": models, "fix": fix})
        };
        json!({
            "schema": 1,
            "decision": {"kind": "configured", "model": "agent/opus"},
            "providers": [
                provider("OpenCode", "ready", true, &[("opencode/deep", "deepseek")], ""),
                provider("Codex", "ready", false, &[("chatgpt-codex/sol", "sol")], ""),
                provider("Claude Code", "ready", false, &[("agent/opus", "opus")], ""),
                provider("Grok", "expired", false, &[("grok-sub/g", "grok")], "chela login grok"),
                provider("OpenAI", "needs_key", true, &[], "set OPENAI_API_KEY, then start again"),
            ],
        })
    }

    fn picker(active: &str, auto: bool) -> Picker {
        let mut picker = Picker::open("/nonexistent", active, auto);
        picker.listing = None;
        picker.opened = Instant::now() - ARM_DELAY;
        picker.listed(Some(report()));
        picker
    }

    fn press(picker: &mut Picker, code: KeyCode) -> Act {
        picker.key(KeyEvent::new(code, KeyModifiers::NONE))
    }

    fn typed(picker: &mut Picker, text: &str) {
        text.chars().for_each(|c| {
            press(picker, KeyCode::Char(c));
        });
    }

    fn chosen(picker: &Picker) -> &str {
        picker.selected.map_or("-", |at| &picker.rows[at].short)
    }

    fn screen(picker: &Picker, width: u16) -> (String, Position) {
        let mut terminal = Terminal::new(TestBackend::new(width, 8)).unwrap();
        let mut cursor = Position::ORIGIN;
        terminal
            .draw(|f| cursor = picker.draw(f, f.area()))
            .unwrap();
        let buffer = terminal.backend().buffer();
        let rows: Vec<String> = (0..8)
            .map(|y| (0..width).map(|x| buffer[(x, y)].symbol()).collect())
            .collect();
        (rows.join("\n"), cursor)
    }

    #[test]
    fn a_paid_row_is_never_preselected_when_it_opened_by_itself() {
        let mut opened = picker("", true);
        assert_eq!(chosen(&opened), "sol");
        typed(&mut opened, "deep");
        assert_eq!(chosen(&opened), "-");
        assert!(matches!(press(&mut opened, KeyCode::Enter), Act::Stay));
        press(&mut opened, KeyCode::Down);
        assert!(
            matches!(press(&mut opened, KeyCode::Enter), Act::Use(id) if id == "opencode/deep")
        );
        // Asked for with /model: the model in use is marked and selected.
        assert_eq!(chosen(&picker("agent/opus", false)), "opus");
        assert_eq!(chosen(&picker("", false)), "sol");
    }

    #[test]
    fn a_row_that_is_not_ready_shows_its_command_and_starts_nothing() {
        for code in [KeyCode::Enter, KeyCode::Tab] {
            let mut opened = picker("", false);
            typed(&mut opened, "grok");
            assert!(matches!(press(&mut opened, code), Act::Stay));
            assert_eq!(opened.note, "Grok: sign-in expired.\nchela login grok");
            assert!(opened.saving.is_none());
        }
        let mut opened = picker("", false);
        typed(&mut opened, "openai");
        press(&mut opened, KeyCode::Enter);
        let shown = screen(&opened, 40).0;
        assert!(shown.contains("set OPENAI_API_KEY, then start"), "{shown}");
        assert!(shown.contains("again"), "{shown}");
    }

    #[test]
    fn keys_typed_ahead_do_not_choose_on_a_list_that_opened_by_itself() {
        let mut opened = picker("", true);
        opened.opened = Instant::now();
        assert!(matches!(press(&mut opened, KeyCode::Enter), Act::Stay));
        assert!(matches!(press(&mut opened, KeyCode::Esc), Act::Close));
    }

    #[test]
    fn narrow_without_color_says_paid_and_marks_the_active_model() {
        events::set_no_color(true);
        let shown = screen(&picker("agent/opus", false), 40).0;
        events::set_no_color(false);
        assert!(shown.contains("Choose a model"), "{shown}");
        assert!(shown.contains("in use, default"), "{shown}");
        let first = screen(&picker("opencode/deep", false), 40).0;
        assert!(first.contains("OpenCode  ready  paid API key"), "{first}");
        assert!(first.contains("deepseek in use, paid API key"), "{first}");
    }

    #[test]
    fn thai_in_the_filter_keeps_the_cursor_after_the_text() {
        let mut opened = picker("", false);
        let at = screen(&opened, 60).1.x;
        typed(&mut opened, "ที่");
        assert_eq!(screen(&opened, 60).1.x, at + 1);
        press(&mut opened, KeyCode::Backspace);
        assert_eq!(screen(&opened, 60).1.x, at);
    }

    #[test]
    fn hostile_provider_text_is_drawn_harmless() {
        let bad = "\u{1b}]0;x\u{7}\u{1b}[2J";
        let mut opened = picker("", false);
        opened.listed(Some(json!({
            "schema": 1,
            "providers": [{"name": bad, "state": bad, "paid": false, "fix": bad,
                "models": [{"id": bad, "short": bad}]}],
        })));
        press(&mut opened, KeyCode::Enter);
        let row = &opened.rows[0];
        for text in [&row.id, &row.short, &row.provider, &row.fix, &opened.note] {
            assert!(!text.contains(['\u{1b}', '\u{7}']), "{text:?}");
        }
        assert!(row.id.is_empty());
    }
}
