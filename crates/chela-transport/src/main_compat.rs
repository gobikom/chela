//! PR #1353 r11: FROZEN copies of the be86f77b (origin/main before BUX-3) helpers that
//! main's display redaction reaches: `display_safe`, `redact_separated`, `label_safe`,
//! `redacted_warning` (crates/chela/src/main.rs) and `display_label`
//! (crates/chela-tools/src/monitor.rs). Each item below is copied byte for byte from
//! `git show be86f77b:crates/chela-transport/src/text.rs` (in source order there), with one
//! deviation: `emoji_tag_len` uses `wrapping_sub`, which is what main's `-` does in a
//! release build (in a debug build main panics there, review r11 S2).
//!
//! Used ONLY by the superset union of `SecretRedactor` (every display redaction masks what
//! main's masks) and by its differential test. Never change this module to follow a change
//! in `text.rs`: its purpose is to stay main.

use unicode_width::UnicodeWidthChar;

/// chela#1053 M1: [`sanitize_one_line`], then every remaining zero-width character
/// dropped (ZWJ/ZWNJ, combining and other width-0 marks; U+FE0F kept after a base).
/// What is left is exactly what the terminal shows, so a redactor run on the result
/// sees a secret that zero-width characters had split.
#[must_use]
pub fn visible_one_line(text: &str) -> String {
    let mut visible = String::with_capacity(text.len());
    let mut after_base = false;
    for ch in sanitize_one_line(text).chars() {
        let keep = ch.width().is_some_and(|w| w > 0) || (ch == '\u{FE0F}' && after_base);
        if keep {
            visible.push(ch);
        }
        after_base = keep && ch != '\u{FE0F}';
    }
    visible
}

/// Tab, CR, U+2028 and U+2029. [`separator_forms`] folds each of these to one space
/// on the display form and deletes them on the joined form, so a split token can
/// still be found. [`sanitize_one_line`] folds them, and newlines, to a space. A
/// complete RGI subdivision flag is the other difference: sanitize keeps one, strip
/// drops its tag characters with the rest of Cf.
fn is_token_separator(c: char) -> bool {
    matches!(c, '\t' | '\r' | '\u{2028}' | '\u{2029}')
}

/// Strips control characters (ANSI escapes, bell, null, ...) except
/// \n / \r / \t — same semantics as the old char-by-char filter.
fn sanitize_line(line: &str) -> String {
    line.chars()
        .filter(|c| !c.is_control() || *c == '\n' || *c == '\r' || *c == '\t')
        .collect()
}

/// chela#877: [`sanitize_line`] folded onto one line — `\n`, `\r`, `\t` and the
/// Unicode line/paragraph separators (U+2028/9) become spaces, so off-process text (a
/// provider error body, a hook reason) can neither drive the terminal nor overwrite or
/// forge a line of its own. chela#1014: bidi controls and every invisible format
/// character (Unicode Cf) are dropped too, so the text cannot reorder or hide what the
/// line shows. ZWNJ/ZWJ (U+200C/D) stay — scripts and emoji sequences need them and they
/// reorder nothing. Other non-ASCII text is kept.
#[must_use]
pub fn sanitize_one_line(text: &str) -> String {
    let chars: Vec<char> = sanitize_line(text).chars().collect();
    let mut out = String::with_capacity(text.len());
    let mut i = 0;
    while i < chars.len() {
        let c = chars[i];
        i += 1;
        match c {
            c if c == '\n' || is_token_separator(c) => out.push(' '),
            // chela#1075 (N8): a subdivision-flag emoji tag sequence is kept whole; any other
            // tag character is dropped below, as it can smuggle hidden ASCII.
            '\u{1F3F4}' => {
                out.push(c);
                if let Some(n) = emoji_tag_len(&chars[i..]) {
                    out.extend(&chars[i..i + n]);
                    i += n;
                }
            }
            c if is_bidi_or_invisible(c) => {}
            c => out.push(c),
        }
    }
    out
}

/// Spaced form and separator-deleted form. `joined_at[i]` maps joined byte `i` onto `spaced`.
pub struct SeparatorForms {
    pub spaced: String,
    pub joined: String,
    pub joined_at: Vec<usize>,
}

#[must_use]
pub fn separator_forms(text: &str) -> SeparatorForms {
    let mut spaced = String::with_capacity(text.len());
    let mut joined = String::with_capacity(text.len());
    let mut joined_at = Vec::with_capacity(text.len() + 1);
    let mut end_at = 0usize;
    for c in sanitize_line(text).chars() {
        if is_token_separator(c) {
            spaced.push(' ');
            continue;
        }
        if is_bidi_or_invisible(c) {
            continue;
        }
        let start = spaced.len();
        spaced.push(c);
        joined.push(c);
        end_at = spaced.len();
        joined_at.extend((0..c.len_utf8()).map(|i| start + i));
    }
    joined_at.push(end_at);
    SeparatorForms {
        spaced,
        joined,
        joined_at,
    }
}

/// chela#1075 (N8): length of an emoji tag sequence body at the start of `rest` — the tag
/// characters then the cancel tag (U+E007F) — when it spells one of the three RGI subdivision
/// flags (England, Scotland, Wales), else `None`. Any other tag run is a hidden-ASCII
/// channel and is dropped. The lookahead is 8 characters, so a long run of black flags with no
/// cancel tag stays linear.
fn emoji_tag_len(rest: &[char]) -> Option<usize> {
    const RGI: [&str; 3] = ["gbeng", "gbsct", "gbwls"];
    let head = &rest[..rest.len().min(8)];
    let end = head.iter().position(|&c| c == '\u{E007F}')?;
    let payload: String = head[..end]
        .iter()
        .map(|&c| char::from_u32((c as u32).wrapping_sub(0xE0000)).unwrap_or('?'))
        .collect();
    RGI.contains(&payload.as_str()).then_some(end + 1)
}

/// chela#1014: the Unicode Cf (format) category — bidi embeddings, overrides, isolates
/// and marks, zero-width and invisible operators, the soft hyphen, the BOM, tag
/// characters — plus the combining grapheme joiner (U+034F), minus ZWNJ/ZWJ. The Arabic
/// number signs (U+0600-0605, U+06DD) are Cf but visible and meaningful (they enclose the
/// digits after them), so they stay (chela#1075, N8).
pub fn is_bidi_or_invisible(c: char) -> bool {
    matches!(
        c,
        '\u{00AD}'
            | '\u{034F}'
            | '\u{061C}'
            | '\u{070F}'
            | '\u{0890}'..='\u{0891}'
            | '\u{08E2}'
            | '\u{180E}'
            | '\u{200B}'
            | '\u{200E}'..='\u{200F}'
            | '\u{202A}'..='\u{202E}'
            | '\u{2060}'..='\u{206F}'
            | '\u{FEFF}'
            | '\u{FFF9}'..='\u{FFFB}'
            | '\u{110BD}'
            | '\u{110CD}'
            | '\u{13430}'..='\u{1343F}'
            | '\u{1BCA0}'..='\u{1BCA3}'
            | '\u{1D173}'..='\u{1D17A}'
            | '\u{E0001}'
            | '\u{E0020}'..='\u{E007F}'
    )
}
