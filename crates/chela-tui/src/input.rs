//! Multi-line prompt editor. The cursor moves by grapheme cluster, so a Thai
//! consonant with its vowel and tone mark is one step for ←/→/backspace.

use std::{collections::VecDeque, ops::Range};

use unicode_segmentation::UnicodeSegmentation;
use unicode_width::UnicodeWidthStr;

use crate::wrap;

#[derive(Default)]
pub struct Input {
    text: String,
    cursor: usize, // byte offset, always on a grapheme boundary
    row_end: bool, // at a soft break, keep the cursor on the preceding row
    column: Option<usize>,
    layout: Option<(usize, Vec<Range<usize>>)>,
    recalled: Option<(usize, String, usize, bool)>, // history index and saved draft position
}

#[derive(Default)]
pub struct History {
    lines: VecDeque<String>,
    bytes: usize,
}

impl History {
    pub fn record(&mut self, line: String) {
        if line.len() > 1024 * 1024 || self.lines.back() == Some(&line) {
            return;
        }
        self.bytes += line.len();
        self.lines.push_back(line);
        while self.lines.len() > 100 || self.bytes > 1024 * 1024 {
            self.bytes -= self.lines.pop_front().unwrap().len();
        }
    }
}

impl Input {
    pub fn is_empty(&self) -> bool {
        self.text.is_empty()
    }

    pub fn insert(&mut self, s: &str) {
        if !s.is_empty() {
            self.changed();
            self.text.insert_str(self.cursor, s);
            self.cursor += s.len();
            self.snap();
        }
    }

    pub fn backspace(&mut self) {
        if let Some((start, _)) = self.text[..self.cursor].grapheme_indices(true).next_back() {
            self.erase(start..self.cursor);
        }
    }

    pub fn delete(&mut self) {
        let end = self.next_boundary();
        if end != self.cursor {
            self.erase(self.cursor..end);
        }
    }

    fn erase(&mut self, range: Range<usize>) {
        self.changed();
        self.cursor = range.start;
        self.text.replace_range(range, "");
        self.snap();
    }

    pub fn left(&mut self) {
        self.row_end = false;
        if let Some((start, _)) = self.text[..self.cursor].grapheme_indices(true).next_back() {
            self.cursor = start;
        }
    }

    fn next_boundary(&self) -> usize {
        self.cursor
            + self.text[self.cursor..]
                .graphemes(true)
                .next()
                .map_or(0, str::len)
    }

    pub fn right(&mut self) {
        self.row_end = false;
        self.cursor = self.next_boundary();
    }

    pub fn home(&mut self) {
        self.row_end = false;
        self.cursor = self.text[..self.cursor].rfind('\n').map_or(0, |i| i + 1);
    }

    pub fn end(&mut self) {
        self.row_end = false;
        let tail = &self.text[self.cursor..];
        self.cursor += tail
            .find('\n')
            .map_or(tail.len(), |i| i - usize::from(tail[..i].ends_with('\r')));
    }

    pub fn text(&self) -> &str {
        &self.text
    }

    /// Replaces the draft; the cursor goes to its end.
    pub fn set(&mut self, text: &str) {
        self.changed();
        self.text = text.to_string();
        self.cursor = self.text.len();
    }

    pub fn take(&mut self) -> String {
        self.changed();
        self.cursor = 0;
        std::mem::take(&mut self.text)
    }

    fn changed(&mut self) {
        self.layout = None;
        self.row_end = false;
        self.recalled = None;
        self.forget_column();
    }

    pub fn forget_column(&mut self) {
        self.column = None;
    }

    pub fn is_recalled(&self) -> bool {
        self.recalled.is_some()
    }

    /// Lines sent while this draft was set aside: Up starts again at the newest one.
    pub fn restart_recall(&mut self, history: &History) {
        if let Some(recalled) = &mut self.recalled {
            recalled.0 = history.lines.len();
        }
    }

    fn cache_rows(&mut self, width: usize) {
        if self.layout.as_ref().is_none_or(|(w, _)| *w != width) {
            self.layout = Some((width, wrap::input_rows(&self.text, width)));
        }
    }

    // A full row before a newline or at draft end still gets space for the cursor.
    fn position(&self, width: usize, rows: &[Range<usize>]) -> (usize, usize, bool) {
        let mut row = rows.partition_point(|r| r.start <= self.cursor) - 1;
        if self.row_end && row > 0 && rows[row - 1].end == self.cursor {
            row -= 1;
        }
        let col = wrap::input_columns(&self.text[rows[row].start..self.cursor], width);
        let extra = (!self.row_end || self.cursor == self.text.len())
            && col == width
            && self.cursor == rows[row].end;
        (row, col, extra)
    }

    /// Soft-wrapped display rows and cursor, without changing the draft.
    pub fn wrapped(&mut self, width: usize) -> (Vec<&str>, usize, usize) {
        let width = width.max(1);
        self.cache_rows(width);
        let (_, rows) = self.layout.as_ref().unwrap();
        let (row, col, extra) = self.position(width, rows);
        let mut lines: Vec<_> = rows.iter().map(|r| &self.text[r.clone()]).collect();
        if extra {
            lines.insert(row + 1, "");
            return (lines, row + 1, 0);
        }
        (lines, row, col)
    }

    pub fn row_edge(&mut self, width: usize, end: bool) {
        let width = width.max(1);
        self.cache_rows(width);
        let (_, rows) = self.layout.as_ref().unwrap();
        let (row, _, extra) = self.position(width, rows);
        if !extra {
            self.cursor = if end { rows[row].end } else { rows[row].start };
            self.row_end = end && !rows[row].is_empty();
            // A full row before another row has no cell after its last cluster.
            if self.row_end
                && row + 1 < rows.len()
                && wrap::input_columns(&self.text[rows[row].clone()], width) == width
            {
                self.left();
            }
        }
    }

    pub fn vertical(&mut self, width: usize, up: bool, history: &History) {
        let width = width.max(1);
        self.cache_rows(width);
        let (_, rows) = self.layout.as_ref().unwrap();
        let (row, col, extra) = self.position(width, rows);
        let column = *self
            .column
            .get_or_insert(if extra { 0 } else { col.min(width - 1) });
        let target = if up {
            (row + usize::from(extra)).checked_sub(1)
        } else {
            Some(row + 1)
        };
        if let Some(range) = target.and_then(|row| rows.get(row)) {
            let (mut at, mut used) = (range.start, 0);
            for g in self.text[range.clone()].graphemes(true) {
                used += wrap::input_cells(g, used, width);
                if used > column {
                    break;
                }
                at += g.len();
            }
            self.cursor = at;
            self.row_end = at == range.end && !range.is_empty();
        } else if !up
            && !extra
            && wrap::input_columns(&self.text[rows[row].clone()], width) == width
        {
            // Down from the last text row can reach its cursor-only row.
            self.cursor = self.text.len();
            self.row_end = false;
        } else {
            self.recall(history, up);
        }
    }

    fn recall(&mut self, history: &History, up: bool) {
        let at = self.recalled.as_ref().map_or(history.lines.len(), |r| r.0);
        let next = if up { at.checked_sub(1) } else { Some(at + 1) };
        if let Some((index, line)) = next.and_then(|i| history.lines.get(i).map(|line| (i, line))) {
            let saved = self.recalled.take().unwrap_or_else(|| {
                (
                    index,
                    std::mem::take(&mut self.text),
                    self.cursor,
                    self.row_end,
                )
            });
            self.set(line);
            self.recalled = Some((index, saved.1, saved.2, saved.3));
        } else if let Some((_, text, cursor, row_end)) = self.recalled.take_if(|_| !up) {
            self.changed();
            (self.text, self.cursor, self.row_end) = (text, cursor, row_end);
        }
    }

    /// Lines to draw on the approval card, plus the cursor as (row, display column).
    pub fn view(&self) -> (Vec<&str>, usize, usize) {
        let before = &self.text[..self.cursor];
        let row = before.matches('\n').count();
        let line_start = before.rfind('\n').map_or(0, |i| i + 1);
        let col = self.text[line_start..self.cursor].width();
        (self.text.split('\n').collect(), row, col)
    }

    /// A combining mark typed on its own lands after its base; keep the cursor
    /// at the end of that cluster, never inside it.
    fn snap(&mut self) {
        let mut at = 0;
        for g in self.text.graphemes(true) {
            if at + g.len() > self.cursor {
                if at < self.cursor {
                    self.cursor = at + g.len();
                }
                return;
            }
            at += g.len();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn history_evicts_oldest_entries_by_line_count_and_utf8_bytes() {
        let mut history = History::default();
        for n in 0..101 {
            history.record(format!("{n} น้ำ界"));
        }
        assert_eq!(history.lines.len(), 100);
        assert_eq!(history.lines.front().unwrap(), "1 น้ำ界");
        assert_eq!(history.lines.back().unwrap(), "100 น้ำ界");

        let half = "界".repeat(174_762) + "ab";
        assert_eq!(half.len(), 512 * 1024);
        for line in [half.clone(), "x".repeat(half.len())] {
            history.record(line);
        }
        assert_eq!(history.lines.len(), 2);
        assert_eq!(history.lines.front(), Some(&half));
        history.record("น้ำ".into());
        assert_eq!(history.lines.len(), 2);
        assert_eq!(history.lines.front().unwrap().len(), half.len());
        assert!(history.lines.front().unwrap().starts_with('x'));
        history.record("x".repeat(1024 * 1024 + 1));
        assert_eq!(history.lines.back().unwrap(), "น้ำ");
        assert_eq!(history.bytes, half.len() + "น้ำ".len());
    }

    #[test]
    fn row_ranges_are_reused_until_text_or_width_changes() {
        let mut input = Input::default();
        input.set("aน้ำ界");
        assert_eq!(input.wrapped(4).0, ["aน้ำ", "界"]);
        let rows = &mut input.layout.as_mut().unwrap().1;
        rows.reserve(100);
        let capacity = rows.capacity();
        input.left();
        assert_eq!(input.wrapped(4).0, ["aน้ำ", "界"]);
        assert_eq!(input.layout.as_ref().unwrap().1.capacity(), capacity);
        assert_eq!(input.wrapped(80).0, ["aน้ำ界"]);
        input.delete();
        assert_eq!(input.wrapped(80).0, ["aน้ำ"]);
    }

    #[test]
    fn thai_typed_mark_by_mark_is_one_backspace() {
        let mut i = Input::default();
        for c in ["น", "\u{0E49}", "\u{0E33}"] {
            i.insert(c); // IME delivers each code point as its own key
        }
        assert_eq!(i.view().2, 2);
        i.backspace();
        assert!(i.is_empty());
    }

    #[test]
    fn cursor_column_ignores_tone_marks() {
        let mut i = Input::default();
        i.insert("ผู้ใหญ่");
        assert_eq!(i.view().2, 4);
        i.left();
        assert_eq!(i.view().2, 3);
    }

    #[test]
    fn display_715_end_after_up_on_a_full_last_row() {
        let mut i = Input::default();
        let history = History::default();
        i.set("abcdefgh");
        i.vertical(4, true, &history);
        i.row_edge(4, true);
        assert_eq!(i.wrapped(4), (vec!["abcd", "efgh", ""], 2, 0));
        i.vertical(4, true, &history);
        i.vertical(4, true, &history);
        i.row_edge(4, true);
        assert_eq!(i.wrapped(4), (vec!["abcd", "efgh"], 0, 3));
    }

    #[test]
    fn display_715_end_on_a_full_row_before_newline() {
        let mut i = Input::default();
        for row in ["abcd", "abc\t"] {
            i.set(&format!("{row}\nxy"));
            i.vertical(4, true, &History::default());
            i.row_edge(4, true);
            assert_eq!(i.wrapped(4), (vec![row, "xy"], 0, 3));
        }
    }

    #[test]
    fn display_wrap_tracks_every_cluster_edge() {
        let mut i = Input::default();
        for thai in ["น้ำ", "น้ํา"] {
            let text = format!("a{thai}👩🏽‍💻界xyz\n");
            i.set(&text);
            i.left();
            i.home();
            for (row, col) in [(0, 0), (0, 1)] {
                assert_eq!(
                    i.wrapped(4),
                    (vec![&text[..1 + thai.len()], "👩🏽‍💻界", "xyz", ""], row, col)
                );
                i.right();
            }
            if thai == "น้ํา" {
                assert_eq!((i.wrapped(4).1, i.wrapped(4).2), (0, 2));
                i.right();
            }
            for (row, col) in [(1, 0), (1, 2), (2, 0), (2, 1), (2, 2), (2, 3), (3, 0)] {
                let (_, y, x) = i.wrapped(4);
                assert_eq!((y, x), (row, col));
                i.right();
            }
            assert_eq!(i.take(), text);
        }
    }

    #[test]
    fn daily_end_and_delete_agree_on_a_full_wrapped_row() {
        let mut input = Input::default();
        for cluster in ["ab", "น้ำ", "界"] {
            input.set(&format!("xy{cluster}z"));
            input.home();
            input.row_edge(4, true);
            let (_, row, col) = input.wrapped(4);
            assert_eq!((row, col), (0, if cluster == "ab" { 3 } else { 2 }));
            input.delete();
            assert_eq!(input.text(), if cluster == "ab" { "xyaz" } else { "xyz" });
        }
    }

    #[test]
    fn daily_a_recall_starts_a_new_vertical_column() {
        let mut input = Input::default();
        let mut history = History::default();
        history.record("abcd\nxyz".into());
        input.vertical(8, true, &history);
        assert_eq!(input.view().2, 3);
        input.vertical(8, true, &history);
        assert_eq!((input.view().1, input.view().2), (0, 3));
        input.vertical(8, false, &history);
        assert_eq!((input.view().1, input.view().2), (1, 3));
    }

    #[test]
    fn daily_down_returns_to_the_cursor_row_at_a_full_draft_end() {
        let mut input = Input::default();
        let history = History::default();
        input.set("abcdab界");
        assert_eq!(input.wrapped(4).1, 2);
        input.vertical(4, true, &history);
        assert_eq!((input.wrapped(4).1, input.wrapped(4).2), (1, 0));
        input.vertical(4, false, &history);
        assert_eq!((input.wrapped(4).1, input.wrapped(4).2), (2, 0));
        input.insert("!");
        assert_eq!(input.text(), "abcdab界!");
    }

    #[test]
    fn full_row_wraps_cursor_before_end_or_newline() {
        let mut i = Input::default();
        i.set("ab界");
        assert_eq!(i.wrapped(4), (vec!["ab界", ""], 1, 0));
        i.insert("\n");
        assert_eq!(i.wrapped(4), (vec!["ab界", ""], 1, 0));
        i.left();
        assert_eq!(i.wrapped(4), (vec!["ab界", "", ""], 1, 0));
        i.left();
        assert_eq!(i.wrapped(4), (vec!["ab界", ""], 0, 2));
    }

    #[test]
    fn cursor_before_a_cluster_leaves_the_full_row() {
        let mut i = Input::default();
        for (text, rows) in [
            ("ab\tc", vec!["ab", "\t", "c"]),
            ("ab\t\nc", vec!["ab", "\t", "c"]),
            ("ab\rc\r\nd", vec!["ab", "\rc", "d"]),
            ("ab\t", vec!["ab", "\t"]),
        ] {
            i.set(text);
            i.cursor = 2;
            assert_eq!(i.wrapped(2), (rows.clone(), 1, 0));
            i.cursor = 0;
            assert_eq!(i.wrapped(2), (rows, 0, 0), "the rows do not move");
        }
        // A cursor inside a decomposed sara am does not split its row.
        i.set("界\u{0E4D}\u{0E32}");
        i.cursor = 6;
        assert_eq!(i.wrapped(2), (vec!["界\u{0E4D}\u{0E32}"], 0, 2));
    }

    #[test]
    fn newline_moves_row() {
        let mut i = Input::default();
        i.insert("ab\nก");
        let (lines, row, col) = i.view();
        assert_eq!((lines.len(), row, col), (2, 1, 1));
    }
}
