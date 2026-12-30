//! Thai word-boundary segmentation for the transcript wrap (AC-651-I, spike F4).
//!
//! ICU (`icu_segmenter`, compiled_data) was measured against a small longest-match
//! dictionary: linking it added 2,404,904 bytes (~2.29 MiB) to a stripped release
//! binary (baseline 1,008,040 -> 3,412,944 bytes with ICU), over the plan's 1.5 MB
//! threshold, so this dictionary is used instead (`thai_words.txt`, loaded via
//! `include_str!` — data, not LOC).

use std::sync::OnceLock;

use ratatui::buffer::CellWidth;
use unicode_segmentation::UnicodeSegmentation;

static DICTIONARY: &str = include_str!("thai_words.txt");

fn words() -> &'static [&'static str] {
    static WORDS: OnceLock<Vec<&'static str>> = OnceLock::new();
    WORDS.get_or_init(|| {
        let mut v: Vec<&str> = DICTIONARY
            .lines()
            .map(str::trim)
            .filter(|l| !l.is_empty() && !l.starts_with('#'))
            .collect();
        // Longest match first: a dictionary containing both "ประเทศ" and
        // "ประเทศไทย" must try the longer one first or the shorter always wins.
        v.sort_unstable_by_key(|w| std::cmp::Reverse(w.graphemes(true).count()));
        v
    })
}

fn is_thai(g: &str) -> bool {
    g.chars()
        .next()
        .is_some_and(|c| ('\u{0E00}'..='\u{0E7F}').contains(&c))
}

/// The grapheme clusters of `s`, except that sara am painted as U+0E4D U+0E32 is one unit: a row
/// is never cut between the two.
pub fn units(s: &str) -> Vec<&str> {
    let mut out: Vec<&str> = Vec::new();
    for (at, g) in s.grapheme_indices(true) {
        match out.last_mut() {
            Some(p) if g == "\u{E32}" && p.ends_with('\u{E4D}') => {
                *p = &s[at - p.len()..at + g.len()]
            }
            _ => out.push(g),
        }
    }
    out
}

/// Split `s` into word-sized grapheme-cluster groups. A contiguous Thai run is
/// segmented by longest dictionary match, falling back to one grapheme cluster per
/// unmatched position; every other character is its own group (unchanged from the
/// plain per-grapheme wrap this replaces for non-Thai text).
pub fn segment(s: &str) -> Vec<String> {
    let graphemes = units(s);
    let mut out = Vec::new();
    let mut i = 0;
    while i < graphemes.len() {
        if !is_thai(graphemes[i]) {
            out.push(graphemes[i].to_string());
            i += 1;
            continue;
        }
        let start = i;
        while i < graphemes.len() && is_thai(graphemes[i]) {
            i += 1;
        }
        out.extend(segment_thai_run(&graphemes[start..i]));
    }
    out
}

fn segment_thai_run(graphemes: &[&str]) -> Vec<String> {
    let mut out = Vec::new();
    let mut i = 0;
    'outer: while i < graphemes.len() {
        for word in words() {
            let wlen = word.graphemes(true).count();
            if i + wlen <= graphemes.len() && graphemes[i..i + wlen].join("") == *word {
                out.push((*word).to_string());
                i += wlen;
                continue 'outer;
            }
        }
        out.push(graphemes[i].to_string());
        i += 1;
    }
    out
}

/// Cells one grapheme cluster occupies as ratatui paints it. This is ratatui's own
/// `CellWidth`, not `unicode-width`: the two disagree (halfwidth dakuten U+FF9E/U+FF9F
/// are 0 in `unicode-width` but 1 cell when painted), and a width measured smaller
/// than the paint makes a row "fit" that the terminal then clips with no sign
/// (#968 R2, security). A lone ASCII control byte is never painted, so it is 0 here
/// (ratatui's `cell_width` debug-asserts on one).
pub fn cell_width(grapheme: &str) -> usize {
    match grapheme.as_bytes() {
        [b] if b.is_ascii_control() => 0,
        [_] => 1,
        _ => grapheme.cell_width() as usize,
    }
}

/// Widest grapheme cluster a terminal draws as one unit: a wide CJK or emoji cell.
pub const MAX_UNIT_CELLS: usize = 2;

/// Most chars a cluster may carry and still be painted as is on the approval card:
/// a Thai consonant, at most one mark from each `ThaiMark` class, and sara am
/// (`ผู้`, `น้ำ`).
pub const MAX_UNIT_CHARS: usize = 4;

/// A cluster ratatui paints whole into 1..=`MAX_UNIT_CELLS` cells. A wider one is
/// dropped by the painter (#968 R3) and a zero-width one is never drawn (#968 R4).
fn paints_whole(g: &str) -> bool {
    (1..=MAX_UNIT_CELLS).contains(&cell_width(g))
}

/// A spacing char of the action allowlist, drawn as one cell by ratatui, macOS libc
/// and glibc alike (xterm, VTE, tmux): printable ASCII, the ASCII space, and the
/// assigned Thai letters, vowels, digits and signs that take a cell of their own.
/// Every other char is escaped on the approval card (#968 R7, นุด option C): rounds
/// 3-7 each found a script whose width some terminal measures differently (format
/// chars, extra jamo, wide marks, spacing marks such as Tamil U+0BBE that glibc
/// gives a cell and macOS none), so the card no longer trusts per-script tables.
/// Look-alike blanks (U+00A0, U+3000), format chars, private-use and unassigned
/// chars are outside this set by construction. Sara am (U+0E33) is not in it: it is
/// shown only after a consonant (`shown_as_is`). On its own it has no base, and
/// `thai::display` paints it as U+0E4D U+0E32, whose ring the painter drops, so a lone
/// sara am would show as sara aa (#969).
pub(crate) fn spacing_char(c: char) -> bool {
    matches!(c, ' '..='~' | '\u{E01}'..='\u{E30}' | '\u{E32}' | '\u{E3F}'..='\u{E46}' | '\u{E4F}'..='\u{E5B}')
}

/// The three stacking positions of a Thai combining mark (general category Mn,
/// bidi NSM, 0 cells everywhere). Two marks of one class draw on top of each
/// other, so a cluster holding two of a class would show one mark for two chars.
#[derive(PartialEq, Clone, Copy)]
enum ThaiMark {
    /// Mai han-akat, sara i/ii/ue/uee, mai taikhu, nikhahit (the ring of sara am,
    /// which `thai::display` splits out as U+0E4D U+0E32).
    Above,
    /// Sara u/uu, phinthu.
    Below,
    /// Tone marks, thanthakhat, yamakkan.
    Top,
}

fn thai_mark(c: char) -> Option<ThaiMark> {
    match c {
        '\u{E31}' | '\u{E34}'..='\u{E37}' | '\u{E47}' | '\u{E4D}' => Some(ThaiMark::Above),
        '\u{E38}'..='\u{E3A}' => Some(ThaiMark::Below),
        '\u{E48}'..='\u{E4C}' | '\u{E4E}' => Some(ThaiMark::Top),
        _ => None,
    }
}

/// The strict display test for the approval card and action transcript: an
/// allowlist of printable ASCII and Thai, whose widths every terminal agrees on.
/// A cluster is shown as is only when:
/// - it is one `spacing_char` on its own; or
/// - it is a Thai consonant (U+0E01..=U+0E2E), then at most one `ThaiMark` of each
///   class, then optionally sara am (`น้ำ`), at most `MAX_UNIT_CHARS` chars;
/// - and ratatui paints it in exactly one cell per spacing char, so the card, a
///   macOS terminal and a glibc terminal measure the row alike.
fn shown_as_is(g: &str) -> bool {
    let mut chars = g.chars();
    let Some(first) = chars.next() else {
        return true;
    };
    if !spacing_char(first) {
        return false;
    }
    let rest: Vec<char> = chars.collect();
    if rest.is_empty() {
        return cell_width(g) == 1;
    }
    if !('\u{E01}'..='\u{E2E}').contains(&first) || g.chars().count() > MAX_UNIT_CHARS {
        return false;
    }
    let (marks, tail) = match rest.split_last() {
        Some((&'\u{E33}', marks)) => (marks, 1),
        _ => (&rest[..], 0),
    };
    // Sara am carries the nikhahit ring in the Above position (#968 R8): with an
    // Above mark before it the two would draw on top of each other, and
    // `thai::display` splits it into U+0E4D U+0E32 for painting.
    let mut seen: Vec<ThaiMark> = if tail == 1 {
        vec![ThaiMark::Above]
    } else {
        Vec::new()
    };
    for &c in marks {
        match thai_mark(c) {
            Some(class) if !seen.contains(&class) => seen.push(class),
            _ => return false,
        }
    }
    cell_width(g) == 1 + tail
}

/// `s` with every cluster that fails `keep` written as escaped runs of its chars,
/// `⟨U+FF9E×100⟩` (ASCII `<U+FF9E x100>`). `\n` is kept: it is a row break, not text.
///
/// With `strict`, a literal `<` that opens `<U+` is escaped too in ASCII mode, where
/// `<U+…>` is the escape form: typed text could otherwise pass for an escaped char
/// (#973). In Unicode mode `⟨` is never `shown_as_is`, so the action cannot forge it.
/// Also with `strict`, a cluster holding a nikhahit (U+0E4D) directly before sara
/// aa (U+0E32) is escaped: the pair paints exactly like sara am (U+0E33), so `กํา`
/// would read as `กำ`, and with a tone mark after the nikhahit `กํ้า` as `ก้ำ` (#972).
/// `strict` input is raw text: `thai::display` makes that pair out of
/// every sara am, so it runs after this, never before.
fn escape_where(
    s: &str,
    keep: impl Fn(&str) -> bool,
    strict: bool,
    mut escaped: impl FnMut(std::ops::Range<usize>),
) -> std::borrow::Cow<'_, str> {
    let ascii = crate::events::ascii();
    let forged = |i: usize, g: &str| strict && ascii && g == "<" && s[i + 1..].starts_with("U+");
    let confusable = |i: usize, g: &str| {
        strict && g.contains('\u{E4D}') && s[i + g.len()..].starts_with('\u{E32}')
    };
    let kept = |i: usize, g: &str| keep(g) && !confusable(i, g);
    if s.grapheme_indices(true)
        .all(|(i, g)| g == "\n" || (kept(i, g) && !forged(i, g)))
    {
        return std::borrow::Cow::Borrowed(s);
    }
    let (open, times, close) = if ascii {
        ("<", " x", ">")
    } else {
        ("⟨", "×", "⟩")
    };
    let mut out = String::with_capacity(s.len());
    for (i, g) in s.grapheme_indices(true) {
        if forged(i, g) {
            out.push_str("<U+003C>");
            continue;
        }
        if g == "\n" || kept(i, g) {
            out.push_str(g);
            continue;
        }
        // The first char stays readable when it passes on its own (`e⟨U+FF9E×100⟩`);
        // the rest of the cluster is escaped.
        let mut chars = g.chars().peekable();
        if let Some(&first) = chars.peek() {
            let mut buf = [0; 4];
            if keep(first.encode_utf8(&mut buf)) {
                out.push(first);
                chars.next();
            }
        }
        while let Some(c) = chars.next() {
            let mut n = 1;
            while chars.peek() == Some(&c) {
                chars.next();
                n += 1;
            }
            let start = out.len();
            out.push_str(&format!("{open}U+{:04X}", c as u32));
            if n > 1 {
                out.push_str(&format!("{times}{n}"));
            }
            out.push_str(close);
            escaped(start..out.len());
        }
    }
    std::borrow::Cow::Owned(out)
}

/// Display form of an approval's action and card fields: every cluster that is not
/// `shown_as_is` is escaped, so each painted unit takes 1..=2 cells and no char of
/// the action is invisible (#968 R3/R4, security). Display only: the action that is
/// answered and hashed is never rewritten.
///
/// Look-alikes inside the allowlist are a known limit (#972, นุด option A): Latin
/// pairs such as `O`/`0` and `l`/`1` are shown as typed, since escaping them would
/// make every ordinary command unreadable. The one Thai pair that paints
/// identically, nikhahit + sara aa vs sara am, is escaped (`escape_where`). The
/// card shows the action; the policy (#663) is the security boundary.
pub fn action_display(s: &str) -> std::borrow::Cow<'_, str> {
    escape_where(s, shown_as_is, true, |_| {})
}

/// `action_display` on one row, for an approval's tool, tier, rule and reason: a
/// `\n`, which `action_display` keeps as a row break, is escaped as `⟨U+000A⟩` too,
/// so every char of the raw field is shown or named (#1006 R1).
pub fn field_display(s: &str) -> String {
    let nl = if crate::events::ascii() {
        "<U+000A>"
    } else {
        "⟨U+000A⟩"
    };
    action_display(s).replace('\n', nl)
}

/// The TUI's own glyphs (gutter, ellipsis, status icons) and the escape brackets.
/// Never part of an action as shown: `action_display` escapes them in the action.
const UI_GLYPHS: &[&str] = &[
    "·", "…", "∴", "⎿", "│", "■", "▲", "◆", "○", "●", "⚠", "✓", "✗", "❯", "⟲", "⟨", "⟩", "×", "↑",
    "↓", "▸",
];

/// Display form of a whole card row: `action_display` plus the TUI's own glyphs. The
/// action, the approval's fields and the edit buffer are passed through
/// `action_display` first, so a glyph here can only come from the TUI itself.
pub fn card_display(s: &str) -> std::borrow::Cow<'_, str> {
    // Not strict: its input is already `action_display` form, escapes included.
    escape_where(
        s,
        |g| shown_as_is(g) || UI_GLYPHS.contains(&g),
        false,
        |_| {},
    )
}

/// Painter-safe form for every transcript row: only clusters ratatui would drop
/// (wider than `MAX_UNIT_CELLS`, or zero width) and bidi controls are escaped, so
/// ordinary chat text, emoji with variation selectors and ZWJ sequences included,
/// renders unchanged.
///
/// Not the strict `action_display` form, on purpose (#974, นุด option A): no
/// transcript row is answered. An approval is decided only on the card, which uses
/// `action_display`, and the action transcript line uses it too. Chat text may hold
/// a command the user copies, but copying runs nothing without a new approval, so
/// chat stays readable in every script instead of turning into `⟨U+…⟩` escapes.
/// Bidi controls are escaped even here, since they can reorder what is shown (#975).
/// Each is a zero-width cluster of its own today, so `paints_whole` already rejects
/// it; the explicit check is defence in depth, so a later change to `paints_whole`
/// cannot let one through.
pub fn paint_safe(s: &str) -> std::borrow::Cow<'_, str> {
    paint_safe_tracking(s, |_| {})
}

pub fn paint_safe_tracking(
    s: &str,
    escaped: impl FnMut(std::ops::Range<usize>),
) -> std::borrow::Cow<'_, str> {
    escape_where(
        s,
        |g| paints_whole(g) && !g.chars().any(bidi_control),
        false,
        escaped,
    )
}

/// The invisible chars that reorder the text around them (Trojan Source,
/// CVE-2021-42574): embeddings, overrides and isolates, plus the three marks.
fn bidi_control(c: char) -> bool {
    matches!(c, '\u{61C}' | '\u{200E}' | '\u{200F}' | '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}')
}

/// Display width of a word as ratatui paints it: grapheme by grapheme (`cell_width`).
pub fn width(word: &str) -> usize {
    word.graphemes(true).map(cell_width).sum()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// #968 R3-R7: the strict display form keeps ASCII and Thai as is and escapes, in
    /// both glyph modes, every other char: oversized and zero-width clusters, invisible
    /// chars, other scripts, emoji, and Thai marks that would draw on top of each other.
    #[test]
    fn action_display_escapes_everything_not_shown_as_is() {
        let _guard = crate::events::display_test_lock();
        for plain in [
            "echo ok",
            "ผู้ใหญ่ที่",
            "a\nb",
            "น้ำ ๑๒",
            "กำ ฿100 ๆ",
            "a-b_c ~/x.sh | $(y) \\ ;",
        ] {
            assert!(
                matches!(action_display(plain), std::borrow::Cow::Borrowed(_)),
                "{plain:?}"
            );
        }
        let cases = [
            (format!("e{}c", "\u{FF9E}".repeat(100)), "e⟨U+FF9E×100⟩c"),
            (format!("{}x", "\u{FF9E}".repeat(5)), "⟨U+FF9E×5⟩x"),
            ("'\u{1161}\u{1162}'".to_string(), "'⟨U+1161⟩⟨U+1162⟩'"),
            ("a\u{3164}b".to_string(), "a⟨U+3164⟩b"),
            ("\u{345}\u{352}x".to_string(), "⟨U+0345⟩⟨U+0352⟩x"),
            ("a\u{FE01}b".to_string(), "a⟨U+FE01⟩b"),
            ("ab\u{200B}".to_string(), "ab⟨U+200B⟩"),
            ("ab\u{200D}c".to_string(), "ab⟨U+200D⟩c"),
            ("\u{202E}x".to_string(), "⟨U+202E⟩x"),
            // #968 R5 security Critical: format chars ratatui counts as a cell but
            // terminals draw as nothing, and blanks that only look like a space.
            (
                "'\u{FFF9}\u{FFFA}\u{13430}'".to_string(),
                "'⟨U+FFF9⟩⟨U+FFFA⟩⟨U+13430⟩'",
            ),
            ("\u{600}x".to_string(), "⟨U+0600⟩⟨U+0078⟩"),
            ("a\u{6DD}b".to_string(), "a⟨U+06DD⟩⟨U+0062⟩"),
            ("a\u{2028}b".to_string(), "a⟨U+2028⟩b"),
            (
                "a\u{A0}\u{2003}\u{3000}b".to_string(),
                "a⟨U+00A0⟩⟨U+2003⟩⟨U+3000⟩b",
            ),
            ("a\u{2800}b".to_string(), "a⟨U+2800⟩b"),
            ("\u{2D7F}x".to_string(), "⟨U+2D7F⟩x"),
            ("a\u{E000}\u{378}b".to_string(), "a⟨U+E000⟩⟨U+0378⟩b"),
            ("a\u{2FFC}\u{1B4E}b".to_string(), "a⟨U+2FFC⟩⟨U+1B4E⟩b"),
            // #968 R6 security: extra jamo after a syllable, and wide marks.
            (
                "\u{AC00}\u{1161}\u{1161}\u{1161}".to_string(),
                "⟨U+AC00⟩⟨U+1161×3⟩",
            ),
            ("\u{AC00}\u{302E}\u{302E}".to_string(), "⟨U+AC00⟩⟨U+302E×2⟩"),
            ("a\u{16FF0}b".to_string(), "a⟨U+16FF0⟩b"),
            ("a\u{4DC0}b".to_string(), "a⟨U+4DC0⟩b"),
            ("a\u{17A4}b".to_string(), "a⟨U+17A4⟩b"),
            // #968 R7 security: a spacing mark glibc gives a cell and macOS none, an
            // emoji modifier, and every other script outside ASCII and Thai.
            ("\u{B95}\u{BBE}".to_string(), "⟨U+0B95⟩⟨U+0BBE⟩"),
            ("\u{1F44D}\u{1F3FB}".to_string(), "⟨U+1F44D⟩⟨U+1F3FB⟩"),
            ("日本".to_string(), "⟨U+65E5⟩⟨U+672C⟩"),
            ("e\u{301}".to_string(), "e⟨U+0301⟩"),
            // Thai marks that would draw on top of each other, or with no consonant.
            ("\u{E01}\u{E48}\u{E48}".to_string(), "ก⟨U+0E48×2⟩"),
            ("\u{E01}\u{E34}\u{E35}".to_string(), "ก⟨U+0E34⟩⟨U+0E35⟩"),
            ("a\u{E48}".to_string(), "a⟨U+0E48⟩"),
            ("\u{E48}x".to_string(), "⟨U+0E48⟩x"),
            ("x\u{E3B}".to_string(), "x⟨U+0E3B⟩"),
            // #968 R8: an Above mark before sara am, whose ring is Above too.
            ("\u{E01}\u{E34}\u{E33}".to_string(), "ก⟨U+0E34⟩⟨U+0E33⟩"),
            ("\u{E01}\u{E4D}\u{E33}".to_string(), "ก⟨U+0E4D⟩⟨U+0E33⟩"),
            ("\u{E01}\u{E31}\u{E33}".to_string(), "ก⟨U+0E31⟩⟨U+0E33⟩"),
            (
                "\u{E01}\u{E49}\u{E4D}\u{E33}".to_string(),
                "ก⟨U+0E49⟩⟨U+0E4D⟩⟨U+0E33⟩",
            ),
            // #969: sara am with no consonant before it, painted as sara aa.
            ("\u{E33}; rm".to_string(), "⟨U+0E33⟩; rm"),
            (" \u{E33}".to_string(), " ⟨U+0E33⟩"),
        ];
        for (input, want) in &cases {
            let shown = action_display(input);
            assert_eq!(shown, *want, "{input:?}");
            assert!(
                shown
                    .graphemes(true)
                    .all(|g| shown_as_is(g) || matches!(g, "⟨" | "⟩" | "×")),
                "{shown:?}"
            );
        }
        crate::events::set_ascii(true);
        let ascii = action_display(&cases[0].0).into_owned();
        // #973: typed text shaped like the ASCII escape form cannot pass for one.
        let forged = action_display("echo <U+0E01> <b").into_owned();
        let chat = paint_safe("<U+0E01>").into_owned();
        crate::events::set_ascii(false);
        assert_eq!(ascii, "e<U+FF9E x100>c");
        assert_eq!(forged, "echo <U+003C>U+0E01> <b");
        assert_eq!(chat, "<U+0E01>", "chat text is not an approval");
        assert_eq!(
            action_display("<U+0E01>"),
            "<U+0E01>",
            "not the escape form here"
        );
    }

    /// The allowlist is printable ASCII and the Thai block only: every spacing char
    /// is one cell and every Thai mark 0 cells in ratatui (as in macOS libc and
    /// glibc), the two sets do not overlap, and look-alike blanks are left out.
    #[test]
    fn allowlist_is_ascii_and_thai_with_agreeing_widths() {
        let all = || (0u32..=0x10FFFF).filter_map(char::from_u32);
        let char_cells = |c: char| cell_width(c.encode_utf8(&mut [0; 4]));
        let spacing: Vec<char> = all().filter(|&c| spacing_char(c)).collect();
        assert_eq!(spacing.len(), 95 + 48 + 1 + 8 + 13);
        assert!(spacing
            .iter()
            .all(|&c| c.is_ascii() || ('\u{E01}'..='\u{E5B}').contains(&c)));
        assert!(spacing.iter().all(|&c| char_cells(c) == 1), "{spacing:?}");
        let marks: Vec<char> = all().filter(|&c| thai_mark(c).is_some()).collect();
        assert_eq!(marks.len(), 7 + 3 + 6);
        assert!(marks
            .iter()
            .all(|&c| char_cells(c) == 0 && !spacing_char(c)));
        assert!(!spacing_char('\u{A0}') && !spacing_char('\u{3000}') && !spacing_char('\t'));
    }

    /// The transcript-wide form only escapes what the painter would drop: emoji with a
    /// variation selector or ZWJ are chat text and stay as they are.
    #[test]
    fn paint_safe_keeps_chat_text_and_escapes_only_painter_drops() {
        let _guard = crate::events::display_test_lock();
        for plain in ["❤\u{FE0F}", "👨\u{200D}👩\u{200D}👧", "ผู้ใหญ่", "line\nnext"]
        {
            assert!(
                matches!(paint_safe(plain), std::borrow::Cow::Borrowed(_)),
                "{plain:?}"
            );
        }
        assert_eq!(paint_safe("x\u{1161}y"), "x⟨U+1161⟩y");
        assert_eq!(
            paint_safe(&format!("e{}", "\u{FF9E}".repeat(3))),
            "e⟨U+FF9E×3⟩"
        );
    }

    /// #975: a bidi control reorders what is shown around it, so even chat escapes
    /// every one of them; ZWJ and ZWNJ, which join emoji and words, stay.
    /// #987 R2 L1: `bidi_control` directly. Embeddings/overrides U+202A–202E and
    /// isolates U+2066–2069 are positives, and so are the three marks (ALM U+061C,
    /// LRM U+200E, RLM U+200F: #975 escapes them too). ZWJ/ZWNJ (they join emoji and
    /// words, kept per #975), the neighbours of each range and plain text are not.
    #[test]
    fn bidi_control_table() {
        let positives = ('\u{202A}'..='\u{202E}')
            .chain('\u{2066}'..='\u{2069}')
            .chain(['\u{61C}', '\u{200E}', '\u{200F}']);
        for c in positives {
            assert!(bidi_control(c), "U+{:04X} is a bidi control", c as u32);
        }
        for c in [
            '\u{200D}', // ZWJ
            '\u{200C}', // ZWNJ
            '\u{2029}', // just below U+202A
            '\u{202F}', // just above U+202E
            '\u{2065}', // just below U+2066
            '\u{206A}', // just above U+2069
            '\u{61B}', '\u{200B}', 'a', '\u{E01}',
        ] {
            assert!(!bidi_control(c), "U+{:04X} is not a bidi control", c as u32);
        }
    }

    #[test]
    fn paint_safe_escapes_every_bidi_control() {
        let _guard = crate::events::display_test_lock();
        for c in ['\u{61C}', '\u{200E}', '\u{200F}']
            .into_iter()
            .chain('\u{202A}'..='\u{202E}')
            .chain('\u{2066}'..='\u{2069}')
        {
            assert_eq!(
                paint_safe(&format!("a{c}b")),
                format!("a⟨U+{:04X}⟩b", c as u32)
            );
        }
        // Trojan Source shape: the override cannot flip the text after it.
        assert_eq!(paint_safe("ok\u{202E}fdp.exe"), "ok⟨U+202E⟩fdp.exe");
        assert_eq!(paint_safe("👨\u{200D}👩"), "👨\u{200D}👩");
    }

    /// #972: nikhahit + sara aa paints exactly like sara am, so the strict form
    /// escapes the nikhahit; real sara am, and the non-strict forms, are unchanged.
    #[test]
    fn nikhahit_before_sara_aa_is_escaped_on_the_card_only() {
        let _guard = crate::events::display_test_lock();
        assert_eq!(action_display("ก\u{E4D}\u{E32}"), "ก⟨U+0E4D⟩า");
        assert_eq!(
            action_display("rm ก\u{E4D}\u{E32}.txt"),
            "rm ก⟨U+0E4D⟩า.txt"
        );
        assert_eq!(
            action_display("น\u{E49}\u{E4D}\u{E32}"),
            "น⟨U+0E49⟩⟨U+0E4D⟩า"
        );
        // A tone mark after the nikhahit stacks the same way (R1 High).
        assert_eq!(
            action_display("ก\u{E4D}\u{E49}\u{E32}"),
            "ก⟨U+0E4D⟩⟨U+0E49⟩า"
        );
        assert_eq!(
            action_display("น\u{E4D}\u{E48}\u{E32}"),
            "น⟨U+0E4D⟩⟨U+0E48⟩า"
        );
        assert_eq!(
            action_display("ก\u{E4D}\u{E38}\u{E32}"),
            "ก⟨U+0E4D⟩⟨U+0E38⟩า"
        );
        assert!(matches!(
            action_display("กำ น้ำ"),
            std::borrow::Cow::Borrowed(_)
        ));
        // A nikhahit not followed by sara aa is not the look-alike.
        assert!(matches!(
            action_display("ก\u{E4D}"),
            std::borrow::Cow::Borrowed(_)
        ));
        assert!(matches!(
            paint_safe("ก\u{E4D}\u{E32}"),
            std::borrow::Cow::Borrowed(_)
        ));
        assert!(matches!(
            card_display("ก\u{E4D}\u{E32}"),
            std::borrow::Cow::Borrowed(_)
        ));
    }

    #[test]
    fn known_word_segments_as_one_unit() {
        assert_eq!(segment("สวัสดี"), vec!["สวัสดี".to_string()]);
    }

    #[test]
    fn longer_dictionary_entry_wins_over_a_shorter_prefix() {
        assert_eq!(segment("ประเทศไทย"), vec!["ประเทศไทย".to_string()]);
    }

    #[test]
    fn unmatched_run_falls_back_to_one_grapheme_cluster_per_word() {
        let out = segment("ๆๆ");
        assert_eq!(out.len(), 2);
    }

    #[test]
    fn mixed_thai_and_ascii_keeps_ascii_per_grapheme() {
        let out = segment("ok สวัสดี");
        assert_eq!(out, vec!["o", "k", " ", "สวัสดี"]);
    }

    #[test]
    fn segmenting_never_loses_or_reorders_bytes() {
        let s = "สวัสดีok ขอบคุณ";
        assert_eq!(segment(s).join(""), s);
    }
}
