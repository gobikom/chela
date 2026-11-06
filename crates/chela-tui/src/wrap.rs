//! Grapheme-aware hard wrap of styled spans into terminal rows.
//!
//! Width comes from `unicode-width`, which gives Thai combining vowels and tone
//! marks width 0. Whether the terminal agrees is exactly what spike S1 checks.

use ratatui::text::{Line, Span};
use unicode_segmentation::UnicodeSegmentation;
use unicode_width::UnicodeWidthStr;

/// Split one logical line (spans, may contain '\n') into rows no wider than `width`.
pub fn wrap(spans: &[Span<'static>], width: u16) -> Vec<Line<'static>> {
    let width = width.max(8) as usize;
    let mut rows: Vec<Line<'static>> = Vec::new();
    let mut row: Vec<Span<'static>> = Vec::new();
    let mut used = 0usize;
    for span in spans {
        let mut chunk = String::new();
        for g in span.content.graphemes(true) {
            if g == "\n" {
                flush_chunk(&mut row, &mut chunk, span);
                rows.push(Line::from(std::mem::take(&mut row)));
                used = 0;
                continue;
            }
            let w = g.width();
            if used + w > width && used > 0 {
                flush_chunk(&mut row, &mut chunk, span);
                rows.push(Line::from(std::mem::take(&mut row)));
                used = 0;
            }
            chunk.push_str(g);
            used += w;
        }
        flush_chunk(&mut row, &mut chunk, span);
    }
    rows.push(Line::from(row));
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
    fn newline_breaks_rows() {
        assert_eq!(text(&wrap(&[Span::raw("a\nb")], 20)), vec!["a", "b"]);
    }
}
