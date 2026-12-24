//! Multi-line prompt editor. The cursor moves by grapheme cluster, so a Thai
//! consonant with its vowel and tone mark is one step for ←/→/backspace.

use unicode_segmentation::UnicodeSegmentation;
use unicode_width::UnicodeWidthStr;

#[derive(Default)]
pub struct Input {
    text: String,
    cursor: usize, // byte offset, always on a grapheme boundary
}

impl Input {
    pub fn is_empty(&self) -> bool {
        self.text.is_empty()
    }

    pub fn insert(&mut self, s: &str) {
        self.text.insert_str(self.cursor, s);
        self.cursor += s.len();
        self.snap();
    }

    pub fn backspace(&mut self) {
        if let Some((start, _)) = self.text[..self.cursor].grapheme_indices(true).next_back() {
            self.text.replace_range(start..self.cursor, "");
            self.cursor = start;
        }
    }

    pub fn left(&mut self) {
        if let Some((start, _)) = self.text[..self.cursor].grapheme_indices(true).next_back() {
            self.cursor = start;
        }
    }

    pub fn right(&mut self) {
        if let Some(g) = self.text[self.cursor..].graphemes(true).next() {
            self.cursor += g.len();
        }
    }

    pub fn home(&mut self) {
        self.cursor = self.text[..self.cursor].rfind('\n').map_or(0, |i| i + 1);
    }

    pub fn end(&mut self) {
        self.cursor += self.text[self.cursor..]
            .find('\n')
            .unwrap_or(self.text.len() - self.cursor);
    }

    pub fn text(&self) -> &str {
        &self.text
    }

    /// Replaces the draft; the cursor goes to its end.
    pub fn set(&mut self, text: &str) {
        self.text = text.to_string();
        self.cursor = self.text.len();
    }

    pub fn take(&mut self) -> String {
        self.cursor = 0;
        std::mem::take(&mut self.text)
    }

    /// Lines to draw, plus the cursor as (row, display column).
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
    fn newline_moves_row() {
        let mut i = Input::default();
        i.insert("ab\nก");
        let (lines, row, col) = i.view();
        assert_eq!((lines.len(), row, col), (2, 1, 1));
    }
}
