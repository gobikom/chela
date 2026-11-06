//! Display-only Thai fix-ups (chela#649 S1).
//!
//! macOS Terminal.app (470, SF Mono + fallback font) DRAWS precomposed sara am
//! U+0E33 wider than the one cell its cell model gives it, so everything after it on
//! the row — box borders included — is painted shifted right. DSR and the text buffer
//! both report the cell model, so neither probe sees it; นุด saw it by eye.
//! Decomposing to nikhahit U+0E4D (Mn, 0 cells) + sara aa U+0E32 (1 cell) keeps the
//! cell count identical and renders aligned.
//!
//! Applied ONLY to what is painted. Prompts sent to the model and anything written
//! to disk keep U+0E33. Trade-off: text copied off the screen is decomposed, so a
//! search for "น้ำ" won't match it.

use std::borrow::Cow;
use std::sync::atomic::{AtomicBool, Ordering};

static SARA_AM_FIX: AtomicBool = AtomicBool::new(true);

pub fn set_sara_am_fix(on: bool) {
    SARA_AM_FIX.store(on, Ordering::Relaxed);
}

pub fn sara_am_fix() -> bool {
    SARA_AM_FIX.load(Ordering::Relaxed)
}

pub fn display(s: &str) -> Cow<'_, str> {
    if sara_am_fix() && s.contains('\u{0E33}') {
        Cow::Owned(s.replace('\u{0E33}', "\u{0E4D}\u{0E32}"))
    } else {
        Cow::Borrowed(s)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use unicode_width::UnicodeWidthStr;

    #[test]
    fn decomposition_keeps_cell_count() {
        for s in ["น้ำ", "กำ", "ต่ำ", "กล้ำกลืน", "น้ำท่วมที่นี่"]
        {
            assert_eq!(display(s).width(), s.width(), "{s}");
            assert!(!display(s).contains('\u{0E33}'));
        }
    }

    #[test]
    fn text_without_sara_am_is_untouched() {
        assert!(matches!(display("ที่นี่ abc"), Cow::Borrowed(_)));
    }
}
