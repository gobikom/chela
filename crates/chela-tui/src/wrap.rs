//! Grapheme- and word-aware hard wrap of styled spans into terminal rows.
//!
//! Width is ratatui's own `CellWidth` (`thai_words::cell_width`), the measure the
//! painter uses, which gives Thai combining vowels and tone marks width 0. Whether the terminal agrees is exactly what spike S1 checks.
//!
//! AC-651-I: a Thai run is wrapped by `thai_words::segment`'s word units, not raw
//! graphemes, so a line break never lands inside a dictionary word. Non-Thai text
//! is unaffected — `segment` returns one "word" per grapheme for it, same as before.

use ratatui::text::{Line, Span};
use unicode_segmentation::UnicodeSegmentation;

use crate::thai_words;

/// Wrap an editable draft at whole clusters, keeping the cursor in display cells.
pub fn input_rows(text: &str, cursor: usize, width: usize) -> (Vec<&str>, usize, usize) {
    let width = width.max(1);
    let mut rows = Vec::new();
    let (mut start, mut at, mut used) = (0, 0, 0);
    let (mut row, mut col) = (0, 0);
    for unit in thai_words::units(text) {
        let newline = unit.ends_with('\n');
        let w = if newline { 0 } else { crate::cells(unit) };
        if used > 0 && (used + w > width || (used == width && at == cursor)) {
            rows.push(&text[start..at]);
            (start, used) = (at, 0);
        }
        if (at..at + unit.len()).contains(&cursor) {
            // The editor may stop inside an already decomposed sara am.
            (row, col) = (rows.len(), used + crate::cells(&text[at..cursor]));
        }
        if newline {
            rows.push(&text[start..at]);
            (start, used) = (at + unit.len(), 0);
        } else {
            used += w.min(width);
        }
        at += unit.len();
    }
    rows.push(&text[start..]);
    if cursor == at {
        if used == width {
            rows.push("");
            used = 0;
        }
        (row, col) = (rows.len() - 1, used);
    }
    (rows, row, col)
}

/// Split one logical line (spans, may contain '\n') into rows no wider than `width`.
/// The floor is 2 cells, the widest grapheme the painter keeps (`MAX_UNIT_CELLS`), so
/// a row is never wider than a terminal of 2 or more columns. The old floor of 8 made
/// rows wider than a narrower terminal, which clipped them with no sign (#978).
pub fn wrap(spans: &[Span<'static>], width: u16) -> Vec<Line<'static>> {
    let width = width.max(2) as usize;
    let mut rows: Vec<Line<'static>> = Vec::new();
    let mut row: Vec<Span<'static>> = Vec::new();
    let mut used = 0usize;
    for span in spans {
        let mut chunk = String::new();
        for word in thai_words::segment(&span.content) {
            if word == "\n" {
                flush_chunk(&mut row, &mut chunk, span);
                rows.push(Line::from(std::mem::take(&mut row)));
                used = 0;
                continue;
            }
            let w = thai_words::width(&word);
            if w > width {
                // Wider than one whole line (a single very long word): hard-break by
                // grapheme, the only case where word-atomicity cannot be honoured.
                for g in word.graphemes(true) {
                    let gw = thai_words::cell_width(g);
                    if used + gw > width && used > 0 {
                        flush_chunk(&mut row, &mut chunk, span);
                        rows.push(Line::from(std::mem::take(&mut row)));
                        used = 0;
                    }
                    chunk.push_str(g);
                    used += gw;
                }
                continue;
            }
            if used + w > width && used > 0 {
                flush_chunk(&mut row, &mut chunk, span);
                rows.push(Line::from(std::mem::take(&mut row)));
                used = 0;
            }
            chunk.push_str(&word);
            used += w;
        }
        flush_chunk(&mut row, &mut chunk, span);
    }
    rows.push(Line::from(row));
    rows
}

/// Breaks `text` at spaces into rows of at most `width` cells; every row after the first
/// starts with `hang` spaces. A word wider than a row is cut by grapheme (the only case
/// where a word is split). Used for fixed English text, where `wrap` would cut mid-word.
pub fn wrap_words(text: &str, width: usize, hang: usize) -> Vec<String> {
    let hang = hang.min(width.saturating_sub(8));
    let lead = text.len() - text.trim_start().len();
    let (mut rows, mut row, mut indent) = (Vec::new(), " ".repeat(lead), lead);
    let (mut used, mut gap) = (lead, 0);
    for word in text.trim_start().split(' ') {
        if word.is_empty() {
            gap += 1; // a run of spaces (the key column) stays when the row does not break
            continue;
        }
        let sep = if used > indent { gap + 1 } else { 0 };
        gap = 0;
        if used > indent && used + sep + thai_words::width(word) > width {
            rows.push(std::mem::replace(&mut row, " ".repeat(hang)));
            (used, indent) = (hang, hang);
        } else {
            row.push_str(&" ".repeat(sep));
            used += sep;
        }
        for g in word.graphemes(true) {
            let gw = thai_words::cell_width(g);
            if used + gw > width && used > indent {
                rows.push(std::mem::replace(&mut row, " ".repeat(hang)));
                (used, indent) = (hang, hang);
            }
            row.push_str(g);
            used += gw;
        }
    }
    rows.push(row);
    rows
}

fn flush_chunk(row: &mut Vec<Span<'static>>, chunk: &mut String, like: &Span<'static>) {
    if !chunk.is_empty() {
        row.push(Span::styled(std::mem::take(chunk), like.style));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use unicode_width::UnicodeWidthStr;

    fn text(rows: &[Line<'static>]) -> Vec<String> {
        rows.iter()
            .map(|l| l.spans.iter().map(|s| s.content.as_ref()).collect())
            .collect()
    }

    #[test]
    fn thai_cluster_never_splits() {
        // "น้ำ" = น + ้ + ำ : one grapheme, display width 2 (ำ is spacing).
        let rows = wrap(&[Span::raw("น้ำน้ำน้ำ")], 8);
        for r in text(&rows) {
            assert!(
                !r.starts_with('\u{0E49}'),
                "row starts with a bare tone mark: {r:?}"
            );
        }
    }

    #[test]
    fn combining_marks_take_no_columns() {
        assert_eq!("ที่".width(), 1);
        assert_eq!("ผู้ใหญ่".width(), 4);
    }

    #[test]
    fn wrap_words_breaks_at_spaces_and_hangs_the_continuation() {
        let text =
            "  ctrl+t               work panel: sub-agents, skills, tasks, MCP servers (1-4 tab)";
        for width in [40usize, 60, 80] {
            let rows = wrap_words(text, width, 23);
            assert!(
                rows.iter().all(|r| thai_words::width(r) <= width),
                "{rows:?}"
            );
            let words: Vec<&str> = rows.iter().flat_map(|r| r.split_whitespace()).collect();
            assert_eq!(
                words,
                text.split_whitespace().collect::<Vec<_>>(),
                "{rows:?}"
            );
            assert!(rows.iter().skip(1).all(|r| r.starts_with(&" ".repeat(23))));
        }
        assert_eq!(wrap_words(text, 200, 23), vec![text.to_string()]);
        let long = wrap_words("  aaaaaaaaaaaaaaaaaaaaaaaaa", 12, 2);
        assert!(long.iter().all(|r| r.len() <= 12), "{long:?}");
    }

    #[test]
    fn newline_breaks_rows() {
        assert_eq!(text(&wrap(&[Span::raw("a\nb")], 20)), vec!["a", "b"]);
    }

    #[test]
    fn thai_word_wraps_as_a_whole_not_split_across_the_line() {
        // A width-based (not word-based) wrap would have room for the word's first
        // grapheme cluster after "AAAA" but not the rest of it, splitting the word
        // across two rows. The word-aware wrap must keep it whole on row 2 instead.
        let word = "ประเทศ"; // in thai_words.txt verbatim
                             // The width must hold the whole word (6 cells), or it is hard-broken: with
                             // "AAAA" the test ran at width 5 and passed only through the old floor of 8.
        let prefix = "AAAAAA";
        let first_cluster_w = word.graphemes(true).next().unwrap().width() as u16;
        let width = prefix.width() as u16 + first_cluster_w;
        let rows = wrap(&[Span::raw(format!("{prefix}{word}"))], width);
        let rendered = text(&rows);
        assert_eq!(
            rendered[0], prefix,
            "row 1 must not contain any part of the word"
        );
        assert_eq!(rendered[1], word, "row 2 must contain the whole word");
    }
}
