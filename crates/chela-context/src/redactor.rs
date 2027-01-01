use chela_transport::main_compat;
pub use chela_transport::scrub::pattern_scrub;
use chela_transport::scrub::{
    credential_prefix_tail, current_only, flat_block_spans, hidden_split_spans, is_marker_label,
    is_pattern_label, only_rules, place_by_alignment, replace_spans, spans_by_alignment,
    withhold_split, Only, Span,
};
#[cfg(not(test))]
use chela_transport::scrub::{credential_spans, pattern_spans};
use chela_transport::text::{joined_keeps, sanitize_one_line, separator_forms, Preview};
#[cfg(test)]
use counted::{credential_spans, pattern_spans};
use std::cell::Cell;
use std::collections::HashMap;
use std::sync::Arc;

const REDACTION_MARKER_PREFIX: &str = "[REDACTED:";
const REDACTION_MARKER_SUFFIX: &str = "]";
pub const INCOMPLETE_GUARD_NOTICE: &str = "[output truncated — potential secret boundary]";
/// chela#1142: rows a tool-result preview shows.
pub const PREVIEW_LINES: usize = 3;
/// chela#1142: a larger source is not previewed (`Preview::Unavailable`), bounding the
/// display redaction's CPU per call.
pub const PREVIEW_SOURCE_MAX: usize = 1 << 20;

/// BUX-3 #1114 item 1: `text` with one level of JSON string escapes decoded, plus `at[i]`,
/// the raw byte offset of view byte `i` (`at[view.len()] == text.len()`). `None` when
/// `text` holds no `\`. A malformed escape or a lone surrogate is copied literally.
fn json_unescaped(text: &str) -> Option<(String, Vec<usize>)> {
    fn hex4(raw: &str, at: usize) -> Option<u32> {
        let digits = raw.get(at + 2..at + 6)?;
        let ok = raw[at..].starts_with("\\u") && digits.chars().all(|c| c.is_ascii_hexdigit());
        ok.then(|| u32::from_str_radix(digits, 16).ok()).flatten()
    }
    if !text.contains('\\') {
        return None;
    }
    let mut view = String::with_capacity(text.len());
    let mut at = Vec::with_capacity(text.len() + 1);
    let mut push = |view: &mut String, c: char, raw_at: usize| {
        view.push(c);
        at.extend(std::iter::repeat_n(raw_at, c.len_utf8()));
    };
    let mut i = 0;
    while let Some(c) = text[i..].chars().next() {
        let (decoded, len) = if c == '\\' {
            match text.as_bytes().get(i + 1) {
                Some(b'"') => (Some('"'), 2),
                Some(b'\\') => (Some('\\'), 2),
                Some(b'/') => (Some('/'), 2),
                Some(b'b') => (Some('\u{8}'), 2),
                Some(b'f') => (Some('\u{c}'), 2),
                Some(b'n') => (Some('\n'), 2),
                Some(b'r') => (Some('\r'), 2),
                Some(b't') => (Some('\t'), 2),
                Some(b'u') => match hex4(text, i) {
                    Some(hi @ 0xD800..=0xDBFF) => match hex4(text, i + 6) {
                        Some(lo @ 0xDC00..=0xDFFF) => {
                            let code = 0x10000 + ((hi - 0xD800) << 10) + (lo - 0xDC00);
                            (char::from_u32(code), 12)
                        }
                        _ => (None, 1),
                    },
                    Some(code) => (char::from_u32(code), 6),
                    None => (None, 1),
                },
                _ => (None, 1),
            }
        } else {
            (None, c.len_utf8())
        };
        match decoded {
            Some(d) => push(&mut view, d, i),
            // A plain char, a malformed escape or a lone surrogate: copied literally.
            None => {
                for (k, ch) in text[i..i + len].char_indices() {
                    push(&mut view, ch, i + k);
                }
            }
        }
        i += len;
    }
    at.push(text.len());
    Some((view, at))
}

/// chela#1371 r2 S1: the exclusive end in `text` of the char containing byte `last`.
/// `last` may be a UTF-8 continuation byte (a line that ends in a multibyte char maps its
/// last byte onto itself), so clamp it down to a char boundary before slicing.
fn char_end_at(text: &str, last: usize) -> usize {
    let mut last = last.min(text.len());
    while !text.is_char_boundary(last) {
        last -= 1;
    }
    last + text[last..].chars().next().map_or(0, char::len_utf8)
}

/// PR #1353 r10: `spans` found on a view of `text` (`at[i]`: the byte of `text` view byte
/// `i` came from), as ranges of `text`: the first matched char's start through the last
/// matched char's end, so a char the view dropped between them is covered too.
fn spans_back(text: &str, at: &[usize], spans: Vec<Span>) -> Vec<Span> {
    let char_end = |i: usize| i + text[i..].chars().next().map_or(0, char::len_utf8);
    spans
        .into_iter()
        .filter(|span| !span.range.is_empty())
        .map(|span| Span {
            range: at[span.range.start]..char_end(at[span.range.end - 1]),
            ..span
        })
        .collect()
}

thread_local! {
    static ALIGN_MISMATCH_OK: Cell<bool> = const { Cell::new(false) };
}

/// `at[i]` is the byte of `text` byte `i` of `shown` came from (a [`main_compat`] helper:
/// chars kept in order, a line break or separator folded to a space). chela#1357: a char
/// that matches nothing is a bug (`debug_assert`); the `Option` is where the remainder starts,
/// and callers mask it instead of dropping the span.
fn align_map(text: &str, shown: &str) -> (Vec<usize>, Option<usize>) {
    let mut source = text.char_indices().peekable();
    let (mut at, mut fail) = (Vec::with_capacity(shown.len()), None);
    let folds = |s: char| matches!(s, '\n' | '\t' | '\r' | '\u{2028}' | '\u{2029}');
    for c in shown.chars() {
        let start = source.peek().map_or(text.len(), |&(i, _)| i);
        let hit = fail.is_none().then(|| {
            source
                .find(|&(_, s)| s == c || (c == ' ' && folds(s)))
                .map(|(i, _)| i)
        });
        let i = match hit {
            Some(Some(i)) => i,
            _ => {
                if fail.is_none() {
                    debug_assert!(ALIGN_MISMATCH_OK.with(Cell::get), "aligned_at at {start}");
                    fail = Some(start);
                }
                text.len()
            }
        };
        at.extend(std::iter::repeat_n(i, c.len_utf8()));
    }
    (at, fail)
}

#[cfg(test)]
fn aligned_at(text: &str, shown: &str) -> Vec<usize> {
    align_map(text, shown).0
}

/// chela#1357 seam: spans of `shown` on `text`. A mismatch masks the unmatched remainder.
fn spans_from_aligned(text: &str, shown: &str, spans: Vec<Span>) -> Vec<Span> {
    let (at, fail) = align_map(text, shown);
    let mut out = spans_back(text, &at, spans);
    if let Some(from) = fail.filter(|from| *from < text.len()) {
        out.push(Span {
            range: from..text.len(),
            label: "unaligned".into(),
            known: false,
        });
    }
    out
}

/// PR #1353 r10: [`replace_spans`] plus `at[i]`, the byte of `text` output byte `i` came
/// from (every byte of a marker maps to the start of the span it replaced).
fn replaced_at(text: &str, mut spans: Vec<Span>) -> (String, Vec<usize>) {
    spans.sort_by_key(|s| (s.range.start, std::cmp::Reverse(s.range.end)));
    let (mut out, mut at) = (String::with_capacity(text.len()), Vec::new());
    let (mut cursor, mut i) = (0, 0);
    while i < spans.len() {
        let (start, mut end, mut j) = (spans[i].range.start, spans[i].range.end, i + 1);
        while j < spans.len() && spans[j].range.start < end {
            end = end.max(spans[j].range.end);
            j += 1;
        }
        let group = spans[i..j].iter().map(|s| Span {
            range: s.range.start - start..s.range.end - start,
            ..s.clone()
        });
        let marker = replace_spans(&text[start..end], group.collect());
        out.push_str(&text[cursor..start]);
        at.extend(cursor..start);
        out.push_str(&marker);
        at.extend(std::iter::repeat_n(start, marker.len()));
        (cursor, i) = (end, j);
    }
    out.push_str(&text[cursor..]);
    at.extend(cursor..text.len());
    (out, at)
}

// chela#545: work counts, so a test of cost does not compare timings (per test thread).
#[cfg(test)]
thread_local! {
    /// Passes of a credential matcher, whoever in this file asked for one.
    static MATCHER_PASSES: Cell<usize> = const { Cell::new(0) };
    /// Cover ranges [`SecretRedactor::opener_hid`] sorted or merged.
    static COVER_STEPS: Cell<usize> = const { Cell::new(0) };
    /// Ranges or fold joints examined by a lookup.
    static LOOKUP_STEPS: Cell<usize> = const { Cell::new(0) };
    /// Bytes asked of the allocator: a copy made for each item shows here, wherever it is
    /// written.
    static ALLOCATED: Cell<usize> = const { Cell::new(0) };
    /// Bytes the folded-form scans read, and the bytes [`lone_opener`] skipped over.
    static FOLD_READ: Cell<usize> = const { Cell::new(0) };
    /// The [`FOLD_READ`] of the stream's own scans, not of the redactions it asks for.
    static STREAM_READ: Cell<usize> = const { Cell::new(0) };
    /// Value prefixes [`held_value_start`] tried.
    static HOLD_TRIES: Cell<usize> = const { Cell::new(0) };
}

#[cfg(test)]
#[global_allocator]
static TEST_ALLOCATOR: counted::CountingAllocator = counted::CountingAllocator;

/// chela#545: in a test build every matcher call of this file goes through here, so a pass
/// added anywhere in it is counted.
#[cfg(test)]
mod counted {
    use super::{Span, ALLOCATED, MATCHER_PASSES};
    use std::alloc::{GlobalAlloc, Layout, System};

    pub(super) struct CountingAllocator;

    fn count(bytes: usize) {
        // `try_with`: a thread that is ending still allocates.
        let _ = ALLOCATED.try_with(|a| a.set(a.get().wrapping_add(bytes)));
    }

    // SAFETY: every call goes to the system allocator unchanged; counting allocates nothing.
    unsafe impl GlobalAlloc for CountingAllocator {
        unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
            count(layout.size());
            System.alloc(layout)
        }

        unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
            count(layout.size());
            System.alloc_zeroed(layout)
        }

        unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, size: usize) -> *mut u8 {
            count(size);
            System.realloc(ptr, layout, size)
        }

        unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
            System.dealloc(ptr, layout);
        }
    }

    /// The least of up to five runs' bytes, done at the first under `bound`. The regex crate
    /// lends its caches between threads, so a test beside this one can make a run build one
    /// again (8 MB more, seen on CI). That only adds bytes, and not each time; work the
    /// code itself does is there in every run.
    pub(super) fn least_until(bound: usize, run: impl Fn() -> usize) -> usize {
        let mut least = usize::MAX;
        for _ in 0..5 {
            least = least.min(run());
            if least < bound {
                break;
            }
        }
        least
    }

    pub(super) fn credential_spans(text: &str) -> Vec<Span> {
        MATCHER_PASSES.set(MATCHER_PASSES.get() + 1);
        chela_transport::scrub::credential_spans(text)
    }

    pub(super) fn pattern_spans(text: &str) -> Vec<Span> {
        MATCHER_PASSES.set(MATCHER_PASSES.get() + 1);
        chela_transport::scrub::pattern_spans(text)
    }
}

/// chela#436: a line break, CR, TAB, VT, FF, NEL or U+2028/9: deleted from the folded form
/// only while the text before it ends in an incomplete credential ([`open_credential_start`]).
fn is_break(c: char) -> bool {
    matches!(
        c,
        '\n' | '\r' | '\t' | '\u{b}' | '\u{c}' | '\u{85}' | '\u{2028}' | '\u{2029}'
    )
}

/// chela#436: where an incomplete credential (an opener that does not match yet, as
/// [`chela_transport::scrub::credential_prefix_tail`] reads it) starts at the end of `text`.
/// An incomplete token is at most 30 bytes (`github_pat_` plus 19), so only the last 32
/// bytes of the trailing token run are tried, glued to a word or not.
fn open_credential_start(text: &str) -> Option<usize> {
    let token = |b: &u8| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-');
    let run = text.bytes().rev().take(32).take_while(token).count();
    let b = text.as_bytes();
    // Only a suffix whose first two bytes can begin a credential can be one (the pairs
    // `credential_prefix_tail` itself reports, plus `-` for a cut `-----BEGIN`); text
    // without one costs no matcher pass.
    let from = text.len() - run;
    let mut starts = (from..text.len().saturating_sub(1))
        .filter(|&k| b[k] == b'-' || opener_pairs()[usize::from(b[k]) << 8 | usize::from(b[k + 1])])
        .peekable();
    let first = *starts.peek()?;
    // The answer depends on the run alone: a run seen before (a line of openers repeated)
    // costs a lookup, not a matcher pass.
    let scope = current_only().map(|o| o == Only::Main);
    let mut last = [0u8; 32];
    last[..run].copy_from_slice(&b[from..]);
    let last = (scope, run, last);
    if let Some((_, found)) = LAST_OPENER.get().filter(|(seen, _)| *seen == last) {
        return found.map(|k| from + k);
    }
    let key = (scope, text[from..].to_string());
    if let Some(found) = OPENER_MEMO.with(|m| m.borrow().get(&key).copied()) {
        LAST_OPENER.set(Some((last, found)));
        return found.map(|k| from + k);
    }
    // A suffix that holds a whole match is not incomplete: start one past the last match.
    let past = credential_spans(&text[first..])
        .iter()
        .map(|s| first + s.range.start + 1)
        .max()
        .unwrap_or(first);
    let found = starts.find(|&k| k >= past && credential_prefix_tail(&text[k..]) == Some(0));
    OPENER_MEMO.with(|m| {
        let mut m = m.borrow_mut();
        if m.len() >= 4096 {
            m.clear();
        }
        m.insert(key, found.map(|k| k - from));
    });
    LAST_OPENER.set(Some((last, found.map(|k| k - from))));
    found
}

thread_local! {
    /// [`open_credential_start`] by rule scope and trailing token run (at most 32 bytes).
    static OPENER_MEMO: std::cell::RefCell<HashMap<(Option<bool>, String), OpenerFound>> =
        std::cell::RefCell::new(HashMap::new());
    /// The last run [`open_credential_start`] answered (a repeated line costs a compare).
    static LAST_OPENER: Cell<Option<OpenerRun>> = const { Cell::new(None) };
}

/// [`open_credential_start`]'s answer, relative to the token run's start.
type OpenerFound = Option<usize>;

/// A rule scope, a token run's length and bytes, and the run-relative answer.
type OpenerRun = ((Option<bool>, usize, [u8; 32]), Option<usize>);

/// The byte pairs (`b0 << 8 | b1`) a credential opener can start with, read once from
/// [`credential_prefix_tail`] over every pair of token bytes.
fn opener_pairs() -> &'static [bool] {
    static PAIRS: std::sync::OnceLock<Vec<bool>> = std::sync::OnceLock::new();
    PAIRS.get_or_init(|| {
        let token: Vec<u8> = (0..=255u8)
            .filter(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
            .collect();
        let mut pairs = vec![false; 1 << 16];
        for &x in &token {
            for &y in &token {
                let pair = [x, y];
                let text = std::str::from_utf8(&pair).expect("ascii");
                pairs[usize::from(x) << 8 | usize::from(y)] =
                    credential_prefix_tail(text) == Some(0);
            }
        }
        pairs
    })
}

/// chela#485: whether the folded text before a break ends in a token byte that, with the
/// first byte after the break (line breaks, terminal sequences and the chars the folded form
/// deletes skipped), can begin a credential opener: `g` + `\n` + `hp_…`, which
/// [`open_credential_start`] (two bytes at least) does not see. `next` keeps the last skip
/// (from, to): a break inside a run already skipped reuses it, so a run of breaks is read
/// once, not once a break (PR #566 review I1).
fn lone_opener(
    fold: &str,
    text: &str,
    j: usize,
    bel: bool,
    memo: &mut [Memo; 2],
    next: &mut Option<(usize, usize)>,
) -> bool {
    let b = text.as_bytes();
    let Some(&x) = fold.as_bytes().last() else {
        return false;
    };
    if !(x.is_ascii_alphanumeric() || matches!(x, b'_' | b'-')) {
        return false;
    }
    let at = match *next {
        Some((from, to)) if from <= j && j <= to => to,
        _ => {
            let mut k = j;
            while k < b.len() {
                if let Some((len, _)) = sequence_len(b, k, bel, memo) {
                    k += len;
                    continue;
                }
                match text[k..].chars().next() {
                    Some(c) if is_break(c) || !joined_keeps(c) => k += c.len_utf8(),
                    _ => break,
                }
            }
            #[cfg(test)]
            FOLD_READ.set(FOLD_READ.get() + (k - j));
            *next = Some((j, k));
            k
        }
    };
    at < b.len() && opener_pairs()[usize::from(x) << 8 | usize::from(b[at])]
}

/// chela#485: whether a BEL follows a DCS/SOS/PM/APC introducer (ESC `P` `X` `^` `_` or its
/// C1 form) somewhere in `text`: only then do the two readings of [`sequence_len`] differ.
fn bel_after_string_introducer(text: &str) -> bool {
    let b = text.as_bytes();
    b.windows(2)
        .position(|w| {
            matches!(
                (w[0], w[1]),
                (0x1b, b'P' | b'X' | b'^' | b'_') | (0xc2, 0x90 | 0x98 | 0x9e | 0x9f)
            )
        })
        .is_some_and(|at| b[at..].contains(&0x07))
}

/// chela#485: a span that masks the introducer of a string sequence whose body (read to ST,
/// an OSC to BEL or ST) runs past the span is stretched to that body's end, or to the end of
/// `text` when it is unterminated: masked, the introducer no longer hides the rest of its
/// body, which a terminal did not show. Over-masks only text a strict terminal hides.
fn cover_swallowed_strings(text: &str, spans: &mut [Span]) {
    let b = text.as_bytes();
    let mut memo = [None; 2];
    spans.sort_by_key(|span| span.range.start);
    for span in spans.iter_mut() {
        let mut j = span.range.start;
        while j < span.range.end {
            if !matches!(b[j], 0x1b | 0xc2) {
                j += 1;
                continue;
            }
            match sequence_len(b, j, false, &mut memo) {
                Some((_, true)) => {
                    span.range.end = b.len();
                    break;
                }
                Some((len, false)) => {
                    span.range.end = span.range.end.max(j + len);
                    j += len;
                }
                None => j += 1,
            }
        }
    }
}

/// chela#436: the end of the terminal string sequence (OSC to BEL or ST, DCS/SOS/PM/APC to
/// ST, or with `bel` to BEL or ST too) whose body starts at `from`, or `None` when it is
/// unterminated. `memo` keeps the last search, so a run of unterminated introducers stays
/// linear without a length cap.
fn string_end(b: &[u8], from: usize, bel: bool, memo: &mut Memo) -> Option<usize> {
    if let Some((searched, found)) = *memo {
        if searched <= from && found.is_none_or(|(start, _)| from <= start) {
            return found.map(|(_, end)| end);
        }
    }
    let found = (from..b.len()).find_map(|j| match (b[j], b.get(j + 1)) {
        (0x07, _) if bel => Some((j, j + 1)),
        (0x1b, Some(b'\\')) | (0xc2, Some(0x9c)) => Some((j, j + 2)),
        _ => None,
    });
    *memo = Some((from, found));
    found.map(|(_, end)| end)
}

/// [`string_end`]'s last search: where it started, and the terminator it found.
type Memo = Option<(usize, Option<(usize, usize)>)>;

/// chela#436: the byte length of the terminal control sequence at `i` (ESC or a C1
/// introducer, ECMA-48 shapes) and whether it runs to the end of `b` unfinished (more text
/// could still finish it); `None` when none starts there. An unfinished sequence is its
/// introducer alone, so the text after it stays in the folded form. `bel`: DCS/SOS/PM/APC
/// end at BEL too (chela#485, the reading terminals that end them as an OSC follow).
fn sequence_len(b: &[u8], i: usize, bel: bool, memo: &mut [Memo; 2]) -> Option<(usize, bool)> {
    let (kind, body) = match (b[i], b.get(i + 1).copied()) {
        (0x1b, None) => return Some((1, true)),
        (0x1b, Some(b'[')) | (0xc2, Some(0x9b)) => (b'[', i + 2),
        (0x1b, Some(b']')) | (0xc2, Some(0x9d)) => (b']', i + 2),
        (0x1b, Some(b'P' | b'X' | b'^' | b'_')) | (0xc2, Some(0x90 | 0x98 | 0x9e | 0x9f)) => {
            (b'P', i + 2)
        }
        (0x1b, Some(0x20..=0x7e)) => (b' ', i + 1),
        _ => return None,
    };
    let at = |j: usize, lo: u8, hi: u8| b.get(j).is_some_and(|c| (lo..=hi).contains(c));
    let (end, open) = match kind {
        b'[' | b' ' => {
            let mut j = body;
            while kind == b'[' && at(j, 0x30, 0x3f) {
                j += 1;
            }
            while at(j, 0x20, 0x2f) {
                j += 1;
            }
            let lo = if kind == b'[' { 0x40 } else { 0x30 };
            (at(j, lo, 0x7e).then_some(j + 1), j >= b.len())
        }
        b']' => {
            let end = string_end(b, body, true, &mut memo[0]);
            (end, end.is_none())
        }
        _ => {
            let end = string_end(b, body, bel, &mut memo[1]);
            (end, end.is_none())
        }
    };
    Some((end.unwrap_or(body) - i, open))
}

/// chela#436: where a known value that the folded text before a cut (`fold`, mapped back by
/// `at`) ends with a proper prefix of starts, or `None`. Only a value the text already read
/// after the cut (`after`, then the folded rest, `tail`, read once on demand) still continues
/// counts: one the next line already breaks off is not held, so holds do not cascade.
fn held_value_start(
    forms: &[String],
    fold: &str,
    at: &[usize],
    after: &str,
    tail: impl FnOnce() -> String,
) -> Option<usize> {
    let (fb, ab) = (fold.as_bytes(), after.as_bytes());
    let last = *fb.last()?;
    let (mut start, mut tail, mut rest) = (None::<usize>, Some(tail), None::<String>);
    for form in forms {
        let vb = form.as_bytes();
        let mut len = vb.len().saturating_sub(1).min(fb.len()) + 1;
        // Longest first, trying only the lengths whose last byte is the fold's last byte.
        while let Some(i) = vb[..len - 1].iter().rposition(|c| *c == last) {
            len = i + 1;
            #[cfg(test)]
            HOLD_TRIES.set(HOLD_TRIES.get() + 1);
            let from = fb.len() - len;
            if !form.is_char_boundary(len)
                || !fold.is_char_boundary(from)
                || fb[from..] != vb[..len]
            {
                continue;
            }
            let more = &vb[len..];
            let k = more.len().min(ab.len());
            let continues = more[..k] == ab[..k]
                && (k == more.len() || {
                    let rest =
                        rest.get_or_insert_with(|| tail.take().map_or_else(String::new, |f| f()));
                    let t = (more.len() - k).min(rest.len());
                    more[k..k + t] == rest.as_bytes()[..t]
                });
            if continues {
                start = Some(start.map_or(at[from], |s| s.min(at[from])));
                break;
            }
        }
    }
    start
}

/// chela#436: the terminal-folded form of a text and where each of its bytes came from.
#[derive(Debug, Clone, Default)]
pub(crate) struct Folded {
    pub(crate) text: String,
    /// `at[i]`: the source byte of folded byte `i`.
    pub(crate) at: Vec<usize>,
    /// Folded offsets where a control, format or zero-width char (not a line break, not a
    /// terminal sequence) was deleted.
    joints: Vec<usize>,
    /// Whether a break followed a one-char opener ([`lone_opener`]; deleted with `lone`).
    lone_joins: bool,
    /// chela#485: whether a break was deleted after an incomplete credential.
    opener_joins: bool,
}

/// chela#436: a [`folded_form`] scan that can resume (a [`StreamingRedactor`] folds each
/// delta once): the form so far, the source bytes read, and the last line-break decision.
#[derive(Debug, Clone, Default)]
struct FoldScan {
    f: Folded,
    pos: usize,
    /// `(folded length, open credential start)` at the last line break read.
    open: Option<(usize, Option<usize>)>,
    /// Source ranges of the sequences read that hold a line break (a cut never falls inside).
    lines_in: Vec<(usize, usize)>,
    /// The first unfinished sequence read as finished past [`OPEN_SEQUENCE_MAX`].
    forced: Option<usize>,
    /// DCS/SOS/PM/APC end at BEL too ([`sequence_len`]).
    bel: bool,
    /// A break after a one-char opener is deleted too ([`lone_opener`]).
    lone: bool,
    /// chela#485: no break is deleted (`all_breaks` aside).
    keep_breaks: bool,
}

/// An unfinished sequence with more than this many bytes after it is read as finished.
const OPEN_SEQUENCE_MAX: usize = 4096;

impl FoldScan {
    /// A scan that ends DCS/SOS/PM/APC at BEL too.
    fn bel() -> Self {
        Self {
            bel: true,
            ..Self::default()
        }
    }

    /// Read `text` from where the last call stopped up to `upto` (a sequence may run past
    /// it). With `hold`, stop before a sequence that `text` ends inside of, unless more than
    /// [`OPEN_SEQUENCE_MAX`] bytes follow it, and return where it starts.
    fn run(&mut self, text: &str, upto: usize, all_breaks: bool, hold: bool) -> Option<usize> {
        let b = text.as_bytes();
        let (mut memo, mut next) = ([None; 2], None);
        let (f, mut open) = (&mut self.f, self.open);
        let mut i = self.pos;
        let mut stop = None;
        while i < upto {
            let Some(c) = text[i..].chars().next() else {
                break;
            };
            let (len, kept, joint) = match sequence_len(b, i, self.bel, &mut memo) {
                Some((_, true)) if hold && text.len() - i <= OPEN_SEQUENCE_MAX => {
                    stop = Some(i);
                    break;
                }
                Some((len, open)) => {
                    if hold && open {
                        self.forced = self.forced.or(Some(i));
                    }
                    if b[i..i + len].contains(&b'\n') {
                        self.lines_in.push((i, i + len));
                    }
                    (len, false, false)
                }
                None if is_break(c) => {
                    let joins = all_breaks
                        || !self.keep_breaks && {
                            let n = f.text.len();
                            let start = match open {
                                Some((at, start)) if at == n => start,
                                _ => open_credential_start(&f.text),
                            };
                            open = Some((n, start));
                            f.opener_joins |= start.is_some();
                            start.is_some()
                        }
                        || {
                            let at = i + c.len_utf8();
                            let lone =
                                lone_opener(&f.text, text, at, self.bel, &mut memo, &mut next);
                            f.lone_joins |= lone;
                            lone && self.lone
                        };
                    (c.len_utf8(), !joins, false)
                }
                None => (c.len_utf8(), joined_keeps(c), true),
            };
            if kept {
                f.text.push_str(&text[i..i + len]);
                f.at.extend(i..i + len);
            } else if joint {
                #[cfg(test)]
                LOOKUP_STEPS.set(LOOKUP_STEPS.get() + 1);
                if f.joints.last() != Some(&f.text.len()) {
                    f.joints.push(f.text.len());
                }
            }
            i += len;
        }
        #[cfg(test)]
        FOLD_READ.set(FOLD_READ.get() + (i - self.pos));
        (self.pos, self.open) = (i, open);
        stop
    }

    /// Keep only the last `keep` bytes or so of the form (whole chars).
    fn trim(&mut self, keep: usize) {
        if self.f.text.len() > 2 * keep {
            let mut cut = self.f.text.len() - keep;
            while !self.f.text.is_char_boundary(cut) {
                cut += 1;
            }
            self.f.text.drain(..cut);
            self.f.at.drain(..cut);
            self.f.joints.clear();
            self.open = None;
            let first = self.f.at.first().copied().unwrap_or(0);
            self.lines_in.retain(|(_, end)| *end > first);
        }
    }

    /// The start of the sequence read that holds the line break before `end`, if one does.
    fn sequence_around(&self, end: usize) -> Option<usize> {
        let n = self.lines_in.partition_point(|(start, _)| *start < end);
        n.checked_sub(1)
            .map(|n| self.lines_in[n])
            .filter(|(_, stop)| end < *stop)
            .map(|(start, _)| start)
    }

    /// The form of the source before `end`, and where each byte came from.
    fn before(&self, end: usize) -> (&str, &[usize]) {
        let n = self.f.at.partition_point(|at| *at < end);
        (&self.f.text[..n], &self.f.at[..n])
    }
}

/// chela#436 (#52 ANSI/TAB splits): `text` as a terminal shows it joined: every terminal
/// control sequence (CSI, OSC, DCS/SOS/PM/APC, two-byte ESC, their C1 forms) and every char
/// [`joined_keeps`] drops are deleted; a line break ([`is_break`]) is deleted when
/// `all_breaks`, else only while the text before it ends in an incomplete credential.
pub(crate) fn folded_form(text: &str, all_breaks: bool, bel: bool, lone: bool) -> Folded {
    folded_form_with(text, all_breaks, bel, lone, false)
}

/// [`folded_form`]; with `keep_breaks`, no line break is deleted (chela#485).
fn folded_form_with(
    text: &str,
    all_breaks: bool,
    bel: bool,
    lone: bool,
    keep_breaks: bool,
) -> Folded {
    let mut scan = FoldScan {
        bel,
        lone,
        keep_breaks,
        ..FoldScan::default()
    };
    scan.f.text.reserve(text.len());
    scan.f.at.reserve(text.len());
    scan.run(text, text.len(), all_breaks, false);
    scan.f
}

/// Remove terminal escape sequences and invisible controls, leaving line breaks intact.
#[must_use]
pub fn strip_terminal_sequences(text: &str) -> String {
    folded_form_with(text, false, true, false, true).text
}

/// chela#440: [`Sink`] and [`Sink::ALL`] from one variant list, so `ALL` names every sink.
macro_rules! sinks {
    ($($sink:ident),+ $(,)?) => {
        /// Every display sink of [`SecretRedactor`]; see [`SecretRedactor::run`].
        #[derive(Clone, Copy, PartialEq, Eq, Debug)]
        pub enum Sink {
            $($sink),+
        }

        impl Sink {
            /// Every sink, for the test that holds each to main's.
            pub const ALL: [Sink; [$(Sink::$sink),+].len()] = [$(Sink::$sink),+];
        }
    };
}

sinks!(Display, DisplayJson, DisplaySafe, OneLineSafe, Separated);

/// Pure matching engine for exact-value secret redaction.
///
/// Holds loaded secret values sorted longest-first so a secret that is a
/// substring of another is replaced by the more specific match. Thread-safe
/// via `Arc` — the entries never change after construction.
#[derive(Clone, Default)]
pub struct SecretRedactor {
    entries: Arc<Vec<(String, String)>>,
}

/// chela#1356: a `]` farther than this is not a marker. Floor 64, else the longest key or
/// pattern label (`github-token`, 12) plus a little slack.
const MARKER_LABEL_FLOOR: usize = 64;

fn marker_window(key_max: usize) -> usize {
    key_max.max(12).saturating_add(16).max(MARKER_LABEL_FLOOR)
}

/// chela#541: every start of `v`, overlapping ones too if `all`, in linear time: the next at `p`
/// (the smallest period) costs `p` bytes; any other overlap is over `|v| / 2` on (Fine-Wilf).
fn starts<'a>(text: &'a str, v: &'a str, all: bool) -> impl Iterator<Item = usize> + 'a {
    let (b, m, first) = (v.as_bytes(), v.len(), text.find(v));
    let p = first.map_or(m, |_| {
        (1..m).find(|&d| all && b[d..] == b[..m - d]).unwrap_or(m)
    });
    std::iter::successors(first, move |&q| {
        (text.as_bytes()[q + m..].starts_with(&b[m - p..]))
            .then_some(q + p)
            .or_else(|| text[q + p..].find(v).map(|j| q + p + j))
    })
}

/// `[REDACTED:<label>]` ranges `is_label` accepts. A forged prefix, or one whose `]` is
/// outside `window`, is not a marker and cannot shield a value (chela#1075 C1, chela#1356).
fn marker_ranges(
    text: &str,
    window: usize,
    is_label: impl Fn(&str) -> bool,
) -> Vec<std::ops::Range<usize>> {
    let window = window.max(MARKER_LABEL_FLOOR);
    let mut out = Vec::new();
    let mut from = 0;
    while let Some(at) = text[from..].find(REDACTION_MARKER_PREFIX) {
        let start = from + at;
        let body = start + REDACTION_MARKER_PREFIX.len();
        // r1 I1: the window end must fall on a char boundary, or slicing `text[body..]`
        // below panics on multibyte text (chela#1356/#1357). Clamp DOWN, never above
        // `body + window`; `body` is itself a boundary, so this always terminates.
        let mut window_end = (body + window).min(text.len());
        while !text.is_char_boundary(window_end) {
            window_end -= 1;
        }
        match text[body..window_end].find(REDACTION_MARKER_SUFFIX) {
            Some(len) if is_label(&text[body..body + len]) => {
                let end = body + len + REDACTION_MARKER_SUFFIX.len();
                out.push(start..end);
                from = end;
            }
            _ => from = body,
        }
    }
    out
}

impl SecretRedactor {
    pub fn new(secrets: &HashMap<String, String>) -> Self {
        Self::default().with_more(secrets.iter().map(|(k, v)| (k.clone(), v.clone())))
    }

    /// The same redactor with more known values. A name may come again with another value.
    #[must_use]
    pub fn with_more(&self, more: impl IntoIterator<Item = (String, String)>) -> Self {
        let mut entries: Vec<_> = more.into_iter().filter(|(_, v)| !v.is_empty()).collect();
        // chela#601: a tool result is JSON text, where such a value stands as JSON writes it.
        let written = entries.iter().filter_map(|(k, v)| {
            let json = serde_json::to_string(v).ok()?;
            let inner = &json[1..json.len() - 1];
            (inner != v).then(|| (k.clone(), inner.to_string()))
        });
        entries.extend(written.collect::<Vec<_>>());
        entries.extend(self.entries.iter().cloned());
        entries.sort_by(|a, b| (b.1.len(), a).cmp(&(a.1.len(), b)));
        entries.dedup();
        Self {
            entries: Arc::new(entries),
        }
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Whether display replacement labels can introduce line breaks of their own.
    pub fn has_multiline_labels(&self) -> bool {
        self.entries.iter().any(|(label, _)| label.contains('\n'))
    }

    /// chela#1330: the byte length of the longest configured secret value (0 when
    /// none). A text cut anywhere leaves at most this many bytes minus one of a
    /// value on one side, so a scan window that reaches this far past the cut
    /// still sees any value that straddles it.
    pub fn max_value_len(&self) -> usize {
        self.entries.iter().map(|(_, v)| v.len()).max().unwrap_or(0)
    }

    fn marker_label_window(&self) -> usize {
        marker_window(
            self.entries
                .iter()
                .map(|(key, _)| key.len())
                .max()
                .unwrap_or(0),
        )
    }

    /// Replace every known secret value in `text` with `[REDACTED:<key>]`, all matches joined (#541).
    pub fn redact(&self, text: &str) -> String {
        replace_spans(text, self.known_spans(text, false))
    }

    /// [`Self::redact`], plus the byte ranges of the markers in the result: those it
    /// inserted and those an earlier masking left there.
    pub fn redact_marked(&self, text: &str) -> (String, Vec<std::ops::Range<usize>>) {
        let (out, mut marks) =
            chela_transport::scrub::replace_spans_marked(text, self.known_spans(text, false));
        marks.extend(marker_ranges(&out, self.marker_label_window(), |label| {
            is_pattern_label(label) || self.entries.iter().any(|(k, _)| k == label)
        }));
        (out, marks)
    }

    /// The one way a display sink runs (chela#66 round 2). `Sink` lists every sink; each match
    /// on it below is exhaustive, so a new sink cannot be added without both halves.
    /// 1. Main's rules alone run the sink's whole pipeline on the original ([`Self::main_sink`]).
    ///    Every stage after the first mask is in there, and none ever reads a new mask.
    /// 2. The new rules then find their spans on the original and on that output
    ///    ([`Self::new_spans`]), those of the original placed on the output by origin, and
    ///    join it in one replacement. They only add masks, so no byte main hides can show.
    ///
    /// Inside an [`only_rules`] scope the sink is just what step 1 or 2 asks for.
    fn run(&self, sink: Sink, text: &str) -> String {
        self.withhold(text, &|t| {
            let out = self.run_with(sink, t, true);
            if matches!(sink, Sink::Display | Sink::DisplayJson) {
                return out;
            }
            let extra = hidden_split_spans(t, |view| self.known_spans(view, true));
            if extra.is_empty() {
                return out;
            }
            replace_spans(&out, place_by_alignment(t, &out, extra))
        })
    }

    /// chela#601: `sink(text)`, or one marker for all of it when a value of this redactor or a
    /// vendor token that something hidden splits still shows there ([`withhold_split`]).
    #[must_use]
    pub fn withhold(&self, text: &str, sink: &dyn Fn(&str) -> String) -> String {
        withhold_split(
            text,
            sink,
            &|view, at| {
                let mut found = self.known_on_fold(view, at, chela_transport::text::shown_or_break);
                // A value with hidden or combining chars of its own that stands there as it is, is
                // not split: the sink masks it (chela#601).
                found.retain(|s| {
                    let rest = &text[s.range.start..];
                    let whole =
                        |v: &String| v.len() >= s.range.len() && rest.starts_with(v.as_str());
                    !self.entries.iter().any(|(_, v)| whole(v))
                });
                found
            },
            &|label| self.entries.iter().any(|(name, _)| name == label),
        )
    }

    /// [`Self::run`]; `fold` off is the sink as it was before chela#436 (no [`folded_form`]).
    fn run_with(&self, sink: Sink, text: &str, fold: bool) -> String {
        match current_only() {
            Some(Only::Main) => return self.main_sink(sink, text),
            Some(Only::New) => return replace_spans(text, self.new_spans(sink, text, true)),
            None => {}
        }
        // One text, no stage after the masks: both rule sets find their spans on the original
        // and one replacement applies the union (the identity case of the overlay).
        if matches!(sink, Sink::Display | Sink::DisplayJson) {
            return self.main_sink(sink, text);
        }
        self.staged(sink, text, fold).1
    }

    /// A staged sink: its output without the PR 567 producers (only with `fold` off; else
    /// empty, unused) and with them. chela#485 class B: the chela#436 fold choice is made on
    /// the spans without those producers, exactly as before them, and the producers' spans
    /// then join the result that is kept, so they only ever add masks to it.
    fn staged(&self, sink: Sink, text: &str, fold: bool) -> (String, String) {
        let main = only_rules(Only::Main, || self.main_sink(sink, text));
        // The new rules read the original, where the line breaks and the keys are as written,
        // and their spans are placed on main's output by origin; they read that output too, for
        // what only it shows (a json view, a joined form).
        let (spans, on_main) = only_rules(Only::New, || {
            (
                self.new_sink_spans(sink, text, true),
                self.new_sink_spans(sink, &main, false),
            )
        });
        let (mut spans, extra) = spans_by_alignment(text, &main, spans);
        spans.extend(on_main);
        let folded = if fold {
            only_rules(Only::New, || self.fold_spans(text, true, None))
        } else {
            Vec::new()
        };
        if folded.is_empty() {
            let without = (!fold && !extra.is_empty()).then(|| replace_spans(&main, spans.clone()));
            spans.extend(extra);
            let with = replace_spans(&main, spans);
            return (
                without.unwrap_or_else(|| if fold { String::new() } else { with.clone() }),
                with,
            );
        }
        // chela#436: the folded spans mask the original, and the sink runs on that (`masked`).
        // Kept only when it shows nothing the sink without them shows not (`shows_no_more`);
        // else they are placed on main's output by alignment (`placed`), which masks more where
        // it cannot place. chela#485 class B: that choice reads the spans without the PR 567
        // producers, as before them; `x` and `y` are its two results with those producers.
        let before = replace_spans(&main, spans.clone());
        let (masked, x) = self.staged(sink, &replace_spans(text, folded.clone()), false);
        let main_keeps = self.shows_no_more(&masked, &before);
        // No producer span on either text: the choice read with them is the same one.
        let with_keeps = if extra.is_empty() && x == masked {
            main_keeps
        } else {
            spans.extend(extra);
            self.shows_no_more(&x, &replace_spans(&main, spans.clone()))
        };
        if main_keeps && with_keeps {
            return (String::new(), x);
        }
        let (placed, more) = spans_by_alignment(text, &main, folded);
        spans.extend(placed.into_iter().chain(more));
        let y = replace_spans(&main, spans);
        if main_keeps == with_keeps {
            return (String::new(), y);
        }
        (String::new(), self.fold_pick(main_keeps, x, y))
    }

    /// chela#485: the fold choice read with the PR 567 producers' spans differs from the one
    /// read without them (`main_keeps`: the masked re-run `x`, else the placed `y`). The result
    /// that shows nothing the other shows not is kept, and when neither is, nothing is shown:
    /// the output hides every byte either choice hides.
    fn fold_pick(&self, main_keeps: bool, x: String, y: String) -> String {
        let (kept, other) = if main_keeps { (x, y) } else { (y, x) };
        if self.shows_no_more(&other, &kept) {
            other
        } else if self.shows_no_more(&kept, &other) {
            kept
        } else {
            format!("{REDACTION_MARKER_PREFIX}unaligned{REDACTION_MARKER_SUFFIX}")
        }
    }

    /// chela#436: whether every char `new` shows outside a marker this redactor writes is,
    /// in order, a char `old` shows outside one.
    pub fn shows_no_more(&self, new: &str, old: &str) -> bool {
        let bare = |text: &str| {
            let markers = marker_ranges(text, self.marker_label_window(), |label| {
                is_pattern_label(label)
                    || label == "unaligned"
                    || self.entries.iter().any(|(k, _)| k == label)
            });
            let mut out = String::with_capacity(text.len());
            let mut from = 0;
            for m in markers {
                out.push_str(&text[from..m.start]);
                from = m.end;
            }
            out.push_str(&text[from..]);
            out
        };
        let old = bare(old);
        let mut rest = old.chars();
        bare(new).chars().all(|c| rest.any(|d| d == c))
    }

    fn main_sink(&self, sink: Sink, text: &str) -> String {
        match sink {
            Sink::Display => {
                let mut spans = self.display_spans(text);
                spans.extend(self.fold_spans(text, false, Some(&spans)));
                spans.extend(hidden_split_spans(text, |view| {
                    self.known_spans(view, true)
                }));
                replace_spans(text, spans)
            }
            Sink::DisplayJson => replace_spans(text, self.display_json_sink_spans(text)),
            Sink::DisplaySafe => self.display_safe_stages(text),
            Sink::OneLineSafe => self.one_line_safe_stages(text),
            Sink::Separated => self.separated_stages(text),
        }
    }

    /// The new rules' spans over `out`, a sink's output (main's markers in it are text).
    fn new_spans(&self, sink: Sink, out: &str, on_original: bool) -> Vec<Span> {
        let mut spans = self.new_sink_spans(sink, out, on_original);
        if on_original {
            spans.extend(self.fold_spans(out, sink != Sink::Display, None));
        }
        spans
    }

    fn new_sink_spans(&self, sink: Sink, out: &str, on_original: bool) -> Vec<Span> {
        match sink {
            Sink::Display => self.display_spans(out),
            Sink::DisplayJson => self.display_json_spans(out),
            Sink::DisplaySafe | Sink::OneLineSafe | Sink::Separated => {
                let mut spans = self.display_json_spans(out);
                // The forms with the separators deleted are for text the sink has already
                // made control-free; on the original they would join a token to the next
                // word across a tab or CR that main shows as a blank.
                if !on_original {
                    spans.extend(self.json_joined_spans(out));
                    spans.extend(self.joined_spans(out));
                }
                if sink == Sink::OneLineSafe {
                    // The line breaks are gone: a block scalar's end cannot be told.
                    spans.extend(flat_block_spans(out));
                }
                spans
            }
        }
    }

    /// Spans [`redact_for_display`] replaces: pattern shapes plus known values, on `text`.
    #[must_use]
    pub fn display_spans(&self, text: &str) -> Vec<Span> {
        let mut spans = pattern_spans(text);
        spans.extend(self.known_spans(text, true));
        spans
    }

    /// chela#436 (#52 ANSI/TAB splits): spans of credential shapes and known values found on
    /// the [`folded_form`] of `text` (and, with `json`, of its JSON-unescaped view), as ranges
    /// of `text` from the first to the last matched byte, the deleted sequences between them
    /// included. A shape's span stops at a deleted control, format or zero-width char its
    /// left part already matches whole up to (main shows the word after `ghp_<36>\0`); a
    /// terminal sequence never stops it, as the terminal shows both sides joined. New rules
    /// only: empty inside an [`Only::Main`] scope.
    fn fold_spans(&self, text: &str, json: bool, found: Option<&[Span]>) -> Vec<Span> {
        if current_only() == Some(Only::Main) {
            return Vec::new();
        }
        let (mut spans, mut hid) = self.fold_spans_on(text, found);
        if let Some((view, at)) = json.then(|| json_unescaped(text)).flatten() {
            let (more, more_hid) = self.fold_spans_on(&view, None);
            hid |= more_hid;
            spans.extend(
                more.into_iter()
                    .map(|span| Span {
                        range: at[span.range.start]..at[span.range.end],
                        ..span
                    })
                    .filter(|span| !span.range.is_empty()),
            );
        }
        cover_swallowed_strings(text, &mut spans);
        if hid {
            // chela#485: an opener join hid a credential. The whole text is masked (fail
            // closed): any mask that ends inside it changes what a later stage of a sink or
            // chain reads around it, and can let that stage show what it hid before.
            spans.push(Span {
                range: 0..text.len(),
                label: "auth".to_string(),
                known: false,
            });
        }
        spans
    }

    /// `found`: spans already found on `text` (else they are found here when needed).
    /// chela#485: a text with a BEL after a DCS/SOS/PM/APC introducer is read both ways
    /// (strings to ST only, and to BEL or ST), and the spans of both are kept: terminals
    /// differ, and either reading alone shows what the other hides.
    /// A break after a one-char opener (`g` + `\n` + `hp_…`) is deleted in one more form,
    /// whose shapes are added to the others' (joining can also break a match up).
    /// chela#485: and whether the form that keeps every break found a credential no other
    /// form nor the text as written covers (an opener join hid it).
    fn fold_spans_on(&self, text: &str, found: Option<&[Span]>) -> (Vec<Span>, bool) {
        let (mut spans, lone, mut kept) = self.fold_spans_read(text, found, false, false);
        let mut lone_bel = false;
        if bel_after_string_introducer(text) {
            let (more, seen, more_kept) = self.fold_spans_read(text, found, true, false);
            spans.extend(more);
            kept.extend(more_kept);
            lone_bel = seen;
        }
        for (bel, seen) in [(false, lone), (true, lone_bel)] {
            if seen {
                spans.extend(self.fold_spans_read(text, found, bel, true).0);
            }
        }
        let hid = !kept.is_empty() && self.opener_hid(text, found, &spans, &kept);
        (spans, hid)
    }

    /// chela#485: whether a span of the form that keeps every break (`kept`) is not covered
    /// by the other forms' spans nor by the spans on the text as written.
    fn opener_hid(
        &self,
        text: &str,
        found: Option<&[Span]>,
        spans: &[Span],
        kept: &[Span],
    ) -> bool {
        let mut cover: Vec<std::ops::Range<usize>> =
            spans.iter().map(|s| s.range.clone()).collect();
        match found {
            Some(found) => cover.extend(found.iter().map(|s| s.range.clone())),
            None => cover.extend(self.display_spans(text).into_iter().map(|s| s.range)),
        }
        // Merged once, then one binary search per kept span: linear-log, not K x C.
        cover.sort_by_key(|r| {
            #[cfg(test)]
            COVER_STEPS.set(COVER_STEPS.get() + 1);
            r.start
        });
        let mut merged: Vec<std::ops::Range<usize>> = Vec::with_capacity(cover.len());
        for c in cover {
            #[cfg(test)]
            COVER_STEPS.set(COVER_STEPS.get() + 1);
            match merged.last_mut() {
                Some(m) if c.start <= m.end => m.end = m.end.max(c.end),
                _ => merged.push(c),
            }
        }
        kept.iter().any(|k| {
            let i = merged.partition_point(|m| {
                #[cfg(test)]
                LOOKUP_STEPS.set(LOOKUP_STEPS.get() + 1);
                m.start <= k.range.start
            });
            k.range.start < k.range.end && (i == 0 || merged[i - 1].end < k.range.end)
        })
    }

    /// [`Self::fold_spans_on`] for one reading of BEL in a string sequence (`bel`), or the
    /// shapes alone on the form that joins one-char openers too (`lone`); and whether a
    /// break followed a one-char opener.
    fn fold_spans_read(
        &self,
        text: &str,
        found: Option<&[Span]>,
        bel: bool,
        lone: bool,
    ) -> (Vec<Span>, bool, Vec<Span>) {
        let back = |at: &[usize], span: Span| Span {
            range: at[span.range.start]..at[span.range.end - 1] + 1,
            ..span
        };
        let mut spans = Vec::new();
        let f = folded_form(text, false, bel, lone);
        let lone_seen = f.lone_joins;
        // chela#485: a break deleted after an incomplete credential (`gh` + `\n`) glues the
        // next line to it, and that line's own key rule then no longer matches. The form
        // that keeps every break is read too, and its shapes are added (fail closed).
        let kept =
            (!lone && f.opener_joins).then(|| folded_form_with(text, false, bel, false, true));
        let mut whole: Option<Vec<(usize, String)>> = None;
        let mut kept_spans = Vec::new();
        for (f, spans) in [(Some(&f), &mut spans), (kept.as_ref(), &mut kept_spans)] {
            let Some(f) = f else { continue };
            if f.text.len() != text.len() {
                // A span stops at a deleted control, format or zero-width char where the same
                // rule already matches whole on the text as written (main shows the word after
                // `ghp_<36>\0`): `token: ghp_<16>` + ZWSP cuts the `token:` match there, never the
                // token's own shape. Found once on `text`, so the cut is one lookup a joint.
                for mut span in pattern_spans(&f.text) {
                    let lo = f.joints.partition_point(|j| {
                        #[cfg(test)]
                        LOOKUP_STEPS.set(LOOKUP_STEPS.get() + 1);
                        *j <= span.range.start
                    });
                    let hi = f.joints.partition_point(|j| {
                        #[cfg(test)]
                        LOOKUP_STEPS.set(LOOKUP_STEPS.get() + 1);
                        *j < span.range.end
                    });
                    if lo < hi {
                        let whole = whole.get_or_insert_with(|| {
                            let found = match found {
                                Some(found) => found.to_vec(),
                                None => pattern_spans(text),
                            };
                            let mut ends: Vec<_> =
                                found.into_iter().map(|s| (s.range.end, s.label)).collect();
                            ends.sort_unstable();
                            ends
                        });
                        let cut = f.joints[lo..hi].iter().copied().find(|&joint| {
                            let at = f.at[joint - 1] + 1;
                            let from = whole.partition_point(|(end, _)| *end < at);
                            whole[from..]
                                .iter()
                                .take_while(|(end, _)| *end == at)
                                .any(|(_, label)| *label == span.label)
                        });
                        span.range.end = cut.unwrap_or(span.range.end);
                    }
                    if !span.range.is_empty() {
                        spans.push(back(&f.at, span));
                    }
                }
            }
        }
        if !lone && !self.entries.is_empty() {
            let f = folded_form(text, true, bel, false);
            if f.text.len() != text.len() {
                let keeps = |c: char| !is_break(c) && joined_keeps(c);
                spans.extend(self.known_on_fold(&f.text, &f.at, keeps));
            }
        }
        (spans, lone_seen, kept_spans)
    }

    /// The known-value half of [`Self::display_spans`]; `exempt`: not inside a genuine marker.
    fn known_spans(&self, text: &str, exempt: bool) -> Vec<Span> {
        let mut spans = Vec::new();
        let markers = if exempt {
            marker_ranges(text, self.marker_label_window(), |label| {
                is_marker_label(label)
                    && (is_pattern_label(label) || self.entries.iter().any(|(k, _)| k == label))
            })
        } else {
            Vec::new()
        };
        for (key, value) in self.entries.iter() {
            spans.extend(
                starts(text, value, !exempt)
                    .map(|at| at..at + value.len())
                    // A forged marker that only overlaps the value cannot shield it.
                    .filter(|r| {
                        let i = markers.partition_point(|m| m.start <= r.start);
                        i == 0 || markers[i - 1].end < r.end
                    })
                    .map(|range| Span {
                        range,
                        label: key.clone(),
                        known: true,
                    }),
            );
        }
        spans
    }

    /// chela#1012: the redaction for text shown on a terminal — known values and
    /// well-known credential shapes ([`pattern_scrub`]), including matches across hidden forms,
    /// with overlapping spans merged and replaced once. A known value's name wins when it covers
    /// the whole merged span; a short known value inside a token can no longer hide the
    /// token's remainder from the pattern pass. The pattern pass runs even when no secret
    /// is loaded. Callers redact the whole text BEFORE any truncation, so no prefix of a
    /// secret survives a cut.
    #[must_use]
    pub fn redact_for_display(&self, text: &str) -> String {
        self.run(Sink::Display, text)
    }

    /// BUX-3 #1114 item 1: spans of `text` found on its one-level JSON-unescaped view
    /// (known values and credential shapes), mapped back onto `text`. Empty when `text`
    /// holds no `\\`.
    fn json_view_spans(&self, text: &str) -> Vec<Span> {
        let Some((view, at)) = json_unescaped(text) else {
            return Vec::new();
        };
        self.display_spans(&view)
            .into_iter()
            .map(|span| Span {
                range: at[span.range.start]..at[span.range.end],
                ..span
            })
            .filter(|span| !span.range.is_empty())
            .collect()
    }

    /// BUX-3 r1: spans found on the separator- and zero-width-deleted form of `text`
    /// ([`joined_keeps`]; `\n` stays), as ranges of `text`. Empty when nothing is deleted.
    /// B65 #1358: the known-value half matches each value with the same chars removed
    /// ([`Self::known_spans_folded`]), so a registered value that itself holds a zero-width
    /// char or a separator is found. Credential shapes stay on the joined text.
    fn joined_spans(&self, text: &str) -> Vec<Span> {
        let mut spans = self.spans_on_joined(text, joined_keeps, pattern_spans);
        spans.extend(self.known_spans_folded(text, joined_keeps));
        spans
    }

    /// BUX-3 tester r2: known values (never credential shapes) found on the [`joined_keeps`]
    /// form with every line break deleted too, so a value a raw tab, CR, VT, FF, `\n` or
    /// CRLF splits is masked across it. B65 #1358: the value is folded the same way.
    fn line_joined_known_spans(&self, text: &str) -> Vec<Span> {
        let keeps = |c: char| c != '\n' && joined_keeps(c);
        self.known_spans_folded(text, keeps)
    }

    /// B65 #1358: known-value spans of `text`, matching each registered value with the chars
    /// `keeps` rejects removed from both the value and `text`. A fold shorter than 4 chars is
    /// skipped only when folding CHANGED the value (review r1 I1): a short registered value
    /// that folding leaves as itself (`q7z`) is still matched, so a raw separator splitting it
    /// does not leak. A char `keeps` drops between the first and last matched char is covered;
    /// one before or after is not.
    fn known_spans_folded(&self, text: &str, keeps: impl Fn(char) -> bool) -> Vec<Span> {
        let (mut folded, mut at) = (String::new(), Vec::new());
        for (i, c) in text.char_indices().filter(|(_, c)| keeps(*c)) {
            folded.push(c);
            at.extend(i..i + c.len_utf8());
        }
        self.known_on_fold(&folded, &at, keeps)
    }

    /// [`Self::known_spans_folded`] on a form already folded (`at[i]`: the source byte of
    /// folded byte `i`); each value is folded by `keeps`.
    fn known_on_fold(&self, folded: &str, at: &[usize], keeps: impl Fn(char) -> bool) -> Vec<Span> {
        if folded.is_empty() {
            return Vec::new();
        }
        let markers = marker_ranges(folded, self.marker_label_window(), |label| {
            is_marker_label(label)
                && (is_pattern_label(label) || self.entries.iter().any(|(k, _)| k == label))
        });
        let mut spans = Vec::new();
        for (key, value) in self.entries.iter() {
            let form: String = value.chars().filter(|c| keeps(*c)).collect();
            // Review r1 I1: skip only a fold that CHANGED the value and came out short.
            // A short value folding did not change is still a known value.
            if form.chars().count() < 4 && form != *value {
                continue;
            }
            spans.extend(
                folded
                    .match_indices(form.as_str())
                    .map(|(start, _)| start..start + form.len())
                    .filter(|r| !markers.iter().any(|m| m.start <= r.start && r.end <= m.end))
                    .map(|range| Span {
                        range: at[range.start]..at[range.end - 1] + 1,
                        label: key.clone(),
                        known: true,
                    }),
            );
        }
        spans
    }

    /// Spans `find` returns on the form of `text` that keeps only the chars `keeps`
    /// accepts, as ranges of `text`. Empty when nothing is deleted.
    fn spans_on_joined(
        &self,
        text: &str,
        keeps: impl Fn(char) -> bool,
        find: impl Fn(&str) -> Vec<Span>,
    ) -> Vec<Span> {
        let (mut joined, mut joined_at) = (String::new(), Vec::new());
        for (i, c) in text.char_indices().filter(|(_, c)| keeps(*c)) {
            joined.push(c);
            joined_at.extend(i..i + c.len_utf8());
        }
        if joined.len() == text.len() {
            return Vec::new();
        }
        // BUX-3 r3 (I1): the end maps through the last matched byte, so the chars deleted
        // after the value (a line break, a tab) stay outside the span.
        find(&joined)
            .into_iter()
            .filter(|span| !span.range.is_empty())
            .map(|span| Span {
                range: joined_at[span.range.start]..joined_at[span.range.end - 1] + 1,
                ..span
            })
            .collect()
    }

    /// BUX-3 r1 (I2): [`Self::joined_spans`] of the JSON-unescaped view (a value split by
    /// an escaped `\u200b` or `\t`), mapped back onto `text`. Empty when `text` holds no `\\`.
    /// PR #1353 r7 (I1): plus [`Self::line_joined_known_spans`] of the view, so a known
    /// value split by an escaped `\n`, `\u000a` or `\r\n` is masked too (known values only).
    fn json_joined_spans(&self, text: &str) -> Vec<Span> {
        let Some((view, at)) = json_unescaped(text) else {
            return Vec::new();
        };
        let mut spans = self.joined_spans(&view);
        spans.extend(self.line_joined_known_spans(&view));
        spans
            .into_iter()
            .map(|span| Span {
                range: at[span.range.start]..at[span.range.end],
                ..span
            })
            .filter(|span| !span.range.is_empty())
            .collect()
    }

    /// BUX-3 #1114 item 1: [`Self::redact_for_display`], plus the spans a JSON-escaped
    /// spelling (`\"`, `\\`, `\t`, `\n`, `\uXXXX`, …) of a known value or a credential
    /// shape takes in `text`, a value split by an escaped separator or zero-width char
    /// included (BUX-3 r1). For display sinks that show JSON-rendered text.
    #[must_use]
    pub fn redact_for_display_json(&self, text: &str) -> String {
        self.run(Sink::DisplayJson, text)
    }

    /// chela#601: every span [`Self::redact_for_display_json`] masks in `text` (ranges of it).
    #[must_use]
    pub fn display_json_sink_spans(&self, text: &str) -> Vec<Span> {
        let mut spans = self.display_json_spans(text);
        spans.extend(self.fold_spans(text, true, Some(&spans)));
        let extra = hidden_split_spans(text, |view| self.known_spans(view, true));
        spans.extend(extra);
        spans
    }

    /// The spans [`Self::redact_for_display_json`] replaces.
    fn display_json_spans(&self, text: &str) -> Vec<Span> {
        let mut spans = self.display_spans(text);
        spans.extend(self.json_view_spans(text));
        spans.extend(self.json_joined_spans(text));
        // BUX-3 tester r2: a known value a RAW tab, CR, VT, FF, zero-width char or line
        // break splits, found on the raw text before cleaning folds it into a space. Known
        // values only: a credential shape would run on into the next word. Review r1 I2:
        // `line_joined_known_spans` already deletes `\n` as well as the separators and
        // zero-width chars `joined_keeps` drops, so a second `known_spans_folded` on the
        // same text would find nothing more.
        spans.extend(self.line_joined_known_spans(text));
        spans
    }

    /// PR #1353 r10 (I1), the superset rule: the spans main's `display_safe` (be86f77b)
    /// masks in `text` — redact, sanitise every line, join, redact the joined text once —
    /// as ranges of `text`. `first` is that first redaction's spans
    /// ([`Self::display_spans`] of `text`); they are not repeated in the result. r11: lines
    /// are sanitised by main's own [`main_compat::sanitize_one_line`].
    fn main_display_spans(&self, text: &str, first: &[Span]) -> Vec<Span> {
        let (r1, r1_at) = replaced_at(text, first.to_vec());
        let (mut shown, mut at, mut masked) =
            (String::with_capacity(r1.len()), Vec::new(), Vec::new());
        for (k, line) in r1.lines().enumerate() {
            let base = line.as_ptr() as usize - r1.as_ptr() as usize;
            if k > 0 {
                shown.push('\n');
                at.push(r1_at[base - 1]);
            }
            let clean = main_compat::sanitize_one_line(line);
            let (clean_at, fail) = align_map(line, &clean);
            if let Some(from) = fail.filter(|from| *from < line.len()) {
                let raw = r1_at[base + from];
                let last = r1_at[base + line.len() - 1];
                let end = char_end_at(text, last);
                if raw < end {
                    masked.push(Span {
                        range: raw..end,
                        label: "unaligned".into(),
                        known: false,
                    });
                }
            }
            shown.push_str(&clean);
            let last = line.len().saturating_sub(1);
            at.extend(clean_at.iter().map(|i| r1_at[base + (*i).min(last)]));
        }
        let mut spans = spans_back(text, &at, self.display_spans(&shown));
        spans.extend(masked);
        spans
    }

    /// [`Self::main_display_spans`] with main's rules alone, from main's own first redaction.
    /// chela#66 round 1: with the new rules in that first redaction the text it rewrites is not
    /// the text main rewrites, and main's later rules would read a different one (a block
    /// mask swallowing the key `x-api-key:` main's header rule needs). The new rules join in
    /// the caller's union on the original text, never inside this replay of main.
    fn main_only_display_spans(&self, text: &str) -> Vec<Span> {
        only_rules(Only::Main, || {
            self.main_display_spans(text, &self.display_spans(text))
        })
    }

    /// Main's `redact_separated` (be86f77b) spans: on the spaced form, and on the
    /// separator-deleted form mapped onto it (`joined_at`).
    fn separated_spans(&self, spaced: &str, joined: &str, joined_at: &[usize]) -> Vec<Span> {
        let mut spans = self.display_spans(spaced);
        if joined != spaced {
            for span in self.display_spans(joined) {
                let range = joined_at[span.range.start]..joined_at[span.range.end];
                if !range.is_empty() {
                    spans.push(Span { range, ..span });
                }
            }
        }
        spans
    }

    /// chela#1261: show the spaced form, with spans from it, from the separator- and
    /// zero-width-deleted form (BUX-3), and from its JSON-unescaped view (#1114 item 1).
    /// BUX-3: the raw text is redacted first, so a known value holding a tab or a newline
    /// (which the spaced form turns into a space) is still found. PR #1353 r10: that first
    /// redaction also masks every span main's `redact_separated` finds, mapped onto `text`;
    /// r11 (I1): on main's own forms ([`main_compat::separator_forms`], whose joined form
    /// keeps the zero-width chars a BUX-3 joined form drops).
    #[must_use]
    pub fn redact_separated(&self, text: &str) -> String {
        self.run(Sink::Separated, text)
    }

    /// Main's [`Self::redact_separated`] stages (see [`Self::run`]).
    fn separated_stages(&self, text: &str) -> String {
        let main = main_compat::separator_forms(text);
        let main_spans = self.separated_spans(&main.spaced, &main.joined, &main.joined_at);
        let mut spans = self.display_json_spans(text);
        spans.extend(spans_from_aligned(text, &main.spaced, main_spans));
        let forms = separator_forms(&replace_spans(text, spans));
        let mut spans = self.separated_spans(&forms.spaced, &forms.joined, &forms.joined_at);
        spans.extend(self.json_view_spans(&forms.spaced));
        replace_spans(&forms.spaced, spans)
    }

    /// chela#1012 + chela#1014: tool output as the terminal may show it — redacted (JSON
    /// spellings included), each line made control/bidi-free, then each line redacted
    /// again on its shown and its separator/zero-width-deleted forms (B11 r2: the result
    /// is a fixed point of the redaction), then the shown lines joined once more (BUX-3
    /// r1, as main did). Line breaks stay. PR #1353 r10 (I1): the first redaction also
    /// masks every span main's algorithm finds ([`Self::main_display_spans`]), so what
    /// main masks is never shown (a key whose header a NUL or a ZWSP splits included).
    #[must_use]
    pub fn display_safe(&self, text: &str) -> String {
        self.run(Sink::DisplaySafe, text)
    }

    /// Main's [`Self::display_safe`] stages (see [`Self::run`]).
    fn display_safe_stages(&self, text: &str) -> String {
        let mut spans = self.display_json_spans(text);
        spans.extend(self.main_only_display_spans(text));
        let redacted = replace_spans(text, spans);
        let lines: Vec<String> = redacted
            .lines()
            .map(|line| self.redact_separated(&sanitize_one_line(line)))
            .collect();
        // BUX-3 r1 (I1): once more over the shown lines joined, as main did, and on their
        // zero-width-deleted form, so a value spanning a line break the source spelled
        // differently (CRLF, an escape or a zero-width char before it) is still found.
        let shown = lines.join("\n");
        let mut spans = self.display_spans(&shown);
        spans.extend(self.json_view_spans(&shown));
        spans.extend(self.json_joined_spans(&shown));
        spans.extend(self.joined_spans(&shown));
        replace_spans(&shown, spans)
    }

    /// BUX-3 tester r2: a one-line label or message (`label_safe`, a provider warning):
    /// redacted on the raw text first, then made one control-free line, then
    /// [`Self::display_safe`] again, so no separator is folded into a space unredacted.
    /// PR #1353 r10: the first redaction also masks, mapped onto `text`, every span main's
    /// one-line paths find: `label_safe` (main `display_safe` of the cleaned line) and
    /// `display_label` (`redact_for_display` of the visible line). r11: on main's own
    /// [`main_compat`] forms of the line.
    #[must_use]
    pub fn one_line_safe(&self, text: &str) -> String {
        self.run(Sink::OneLineSafe, text)
    }

    /// Main's [`Self::one_line_safe`] stages (see [`Self::run`]).
    fn one_line_safe_stages(&self, text: &str) -> String {
        let mut spans = self.display_json_spans(text);
        let clean = main_compat::sanitize_one_line(text);
        let mut main = only_rules(Only::Main, || self.display_spans(&clean));
        main.extend(self.main_only_display_spans(&clean));
        let visible = main_compat::visible_one_line(text);
        spans.extend(spans_from_aligned(text, &clean, main));
        let visible_spans = only_rules(Only::Main, || self.display_spans(&visible));
        spans.extend(spans_from_aligned(text, &visible, visible_spans));
        self.display_safe(&sanitize_one_line(&replace_spans(text, spans)))
    }

    /// chela#545: the views of `text` [`Self::one_line_safe`] searches, each with the byte of
    /// `text` every byte of it came from: the text, the line [`sanitize_one_line`] makes of it
    /// (all [`Self::display_safe`] then reads), and the JSON-unescaped view of each, as the
    /// sanitize step can make a written escape whole. The other forms the stages search leave
    /// out only what [`folded_form`] leaves out of these too. A new stage that unescapes a text,
    /// or drops more from one, needs its view here. A line that cannot be mapped maps to 0.
    pub(crate) fn one_line_views(text: &str) -> Vec<(String, Vec<usize>)> {
        let line = sanitize_one_line(text);
        let (mut line_at, unmapped) = align_map(text, &line);
        if unmapped.is_some() {
            line_at.fill(0);
        }
        let mut views = vec![
            (text.to_string(), (0..text.len()).collect()),
            (line, line_at),
        ];
        for k in 0..2 {
            if let Some((view, at)) = json_unescaped(&views[k].0) {
                let at = at.iter().filter_map(|i| views[k].1.get(*i).copied());
                let at = at.collect();
                views.push((view, at));
            }
        }
        views
    }

    /// chela#1142: the preview of a tool's COMPLETE output: [`Self::display_safe`] over the
    /// whole source first, only then the first [`PREVIEW_LINES`] non-blank lines are
    /// picked (ends trimmed) and the rest counted. A source over [`PREVIEW_SOURCE_MAX`]
    /// bytes is `Unavailable`.
    #[must_use]
    pub fn preview(&self, source: &str) -> Preview {
        if source.len() > PREVIEW_SOURCE_MAX {
            return Preview::Unavailable;
        }
        let safe = self.display_safe(source);
        let mut rest = safe
            .lines()
            .map(str::trim_end)
            .filter(|line| !line.trim().is_empty());
        let lines = rest
            .by_ref()
            .take(PREVIEW_LINES)
            .map(str::to_string)
            .collect();
        Preview::Lines {
            lines,
            more: rest.count(),
        }
    }

    /// Mask split registered values after the monitor's ordinary scrub.
    #[must_use]
    pub fn redact_monitor_splits(&self, text: &str) -> String {
        let mut spans = hidden_split_spans(text, |view| self.known_spans(view, true));
        spans.retain(|s| s.known);
        replace_spans(text, spans)
    }

    /// Redact, then — if the capture is incomplete — conservatively truncate
    /// any trailing text that could be the prefix of a known secret value.
    pub fn redact_with_incomplete_guard(&self, text: &str, is_incomplete: bool) -> String {
        let redacted = self.redact(text);
        if !is_incomplete {
            return redacted;
        }
        // chela#541: the tail on the original too (no marker hides its head there): no cut if it is
        // masked to the end (`m`); else `c` leaves any match it is in (one pass, by falling end).
        let mut spans = self.known_spans(text, false);
        spans.sort_by_key(|s| std::cmp::Reverse(s.range.end));
        let tail = self.longest_suffix_prefix_overlap(text);
        let (mut c, mut m) = (tail.unwrap_or(text.len()), text.len());
        for r in spans.iter().map(|s| &s.range) {
            c = if r.contains(&c) { r.start } else { c };
            m = if r.end >= m { m.min(r.start) } else { m };
        }
        let known = (m > c).then(|| self.redact(&text[..c]).len());
        let old = self.longest_suffix_prefix_overlap(&redacted);
        let shape = chela_transport::scrub::credential_prefix_tail(&redacted);
        match known.into_iter().chain(old).chain(shape).min() {
            Some(end) => format!("{}\n{INCOMPLETE_GUARD_NOTICE}", &redacted[..end]),
            None => redacted,
        }
    }

    /// chela#404: [`Self::redact_with_incomplete_guard`] for a capture with no secret loaded
    /// (no exact-value pass; only the credential-opener tail is cut).
    pub fn incomplete_credential_guard(text: &str) -> String {
        match chela_transport::scrub::credential_prefix_tail(text) {
            Some(end) => format!("{}\n{INCOMPLETE_GUARD_NOTICE}", &text[..end]),
            None => text.to_string(),
        }
    }

    /// Check if `text` contains any known secret value.
    pub fn contains_secret(&self, text: &str) -> bool {
        self.entries
            .iter()
            .any(|(_, value)| text.contains(value.as_str()))
    }

    /// chela#157 138.6: `contains_secret` on `text`, then once more on the text with every
    /// NUL removed whenever it holds a NUL. ASCII written as BOM-less UTF-16 (LE or BE), as
    /// UTF-32, or with NUL padding is valid UTF-8 with NULs between the letters, so the plain
    /// scan misses it. Removing every NUL (not only those in a UTF-16-shaped run) is the
    /// fail-closed form chosen in review (r546a): no shape heuristic to slip past, and a
    /// value straddling a UTF-8 / UTF-16 edge is joined up too. A false hit needs the NUL-less
    /// text to spell a configured value. Two O(n) passes at most; not a UTF-16 decode, so a
    /// non-ASCII value in UTF-16 is not matched here.
    pub fn contains_secret_nul_aware(&self, text: &str) -> bool {
        self.contains_secret(text)
            || (text.as_bytes().contains(&0) && self.contains_secret(&text.replace('\0', "")))
    }

    /// Redact designated content fields in a `serde_json::Value` tree.
    ///
    /// Walks the structure and redacts string values under keys named in
    /// `content_keys`. Preserves JSON structure, protocol fields, and
    /// non-content values.
    pub fn redact_value(&self, val: &mut serde_json::Value, content_keys: &[&str]) {
        if self.entries.is_empty() {
            return;
        }
        match val {
            serde_json::Value::String(s) => {
                *s = self.redact(s);
            }
            serde_json::Value::Array(arr) => {
                for item in arr.iter_mut() {
                    self.redact_value(item, content_keys);
                }
            }
            serde_json::Value::Object(map) => {
                for (key, child) in map.iter_mut() {
                    if content_keys.contains(&key.as_str()) || child.is_object() || child.is_array()
                    {
                        self.redact_value(child, content_keys);
                    }
                }
            }
            _ => {}
        }
    }

    /// chela#386: where the tail of `text` that could still grow into a known value starts,
    /// matched as display redaction matches: line breaks, separators and zero-width chars
    /// deleted from the text and from each value. `None` when no tail can. A caller that
    /// releases text before it must keep everything from here on back.
    #[must_use]
    pub fn folded_overlap_start(&self, text: &str) -> Option<usize> {
        if self.entries.is_empty() {
            return None;
        }
        // chela#436: terminal sequences are deleted too ([`folded_form`]).
        let f = folded_form(text, true, false, false);
        self.overlap_on_fold(&f.text, &f.at)
    }

    /// [`Self::folded_overlap_start`] on a form already folded with every break deleted.
    fn overlap_on_fold(&self, folded: &str, at: &[usize]) -> Option<usize> {
        let keeps = |c: char| !is_break(c) && joined_keeps(c);
        let mut start: Option<usize> = None;
        for (_, value) in self.entries.iter() {
            let form: String = value.chars().filter(|c| keeps(*c)).collect();
            // A whole value is masked, not held: only a proper prefix can still grow.
            let max = form.len().saturating_sub(1).min(folded.len());
            for len in (1..=max).rev() {
                let from = folded.len() - len;
                if folded.is_char_boundary(from)
                    && form.is_char_boundary(len)
                    && folded[from..] == form[..len]
                {
                    start = Some(start.map_or(at[from], |s| s.min(at[from])));
                    break;
                }
            }
        }
        start
    }

    /// Find the longest tail of `text` that is a prefix of any secret value.
    /// Returns `Some(safe_end)` — the byte index to truncate at — if found.
    pub(crate) fn longest_suffix_prefix_overlap(&self, text: &str) -> Option<usize> {
        let b = text.as_bytes();
        let heads = self.entries.iter().flat_map(|(_, v)| {
            (1..=v.len().min(b.len())).filter(move |&k| b.ends_with(&v.as_bytes()[..k]))
        });
        heads.max().map(|k| b.len() - k)
    }
}

impl PartialEq for SecretRedactor {
    fn eq(&self, other: &Self) -> bool {
        self.entries == other.entries
    }
}

impl Eq for SecretRedactor {}

impl std::fmt::Debug for SecretRedactor {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SecretRedactor")
            .field("entry_count", &self.entries.len())
            .finish()
    }
}

/// chela#386: what a `bash_progress` hold-back probe appends to a cut: blank lines (none, a
/// few, many) then a credential-looking value bare, indented, quoted or after an auth scheme.
pub const PROBE_GAPS: [&str; 4] = [
    "",
    "\n",
    "\n\n   \n",
    "\n\n\n\n\n\n\n\n\n\n\n\n\n\n\n\n\n\n\n\n\n\n\n\n\n\n\n\n\n\n\n\n",
];
pub const PROBE_VALUES: [&str; 6] = [
    "Aq7Zk3Wm9Xc2Vb5Nt8Ry4Lp6Hd1Jf0Gs",
    "  Aq7Zk3Wm9Xc2Vb5Nt8Ry4Lp6Hd1Jf0Gs",
    "\tAq7Zk3Wm9Xc2Vb5Nt8Ry4Lp6Hd1Jf0Gs",
    "\"Aq7Zk3Wm9Xc2Vb5Nt8Ry4Lp6Hd1Jf0Gs\"",
    "Bearer Aq7Zk3Wm9Xc2Vb5Nt8Ry4Lp6Hd1Jf0Gs",
    "  Basic Aq7Zk3Wm9Xc2Vb5Nt8Ry4Lp6Hd1Jf0Gs==",
];
/// How many trailing lines a stability probe may hold back.
pub const PROBE_LINES: usize = 8;

/// chela#1192 K1: line-granular display redaction of a text stream. Raw provider deltas go
/// in; only text that is a prefix of `redact_for_display(<everything pushed>)` comes out, so a
/// preview can never show a byte the final `message` redacts. Emission stops at the last `\n`,
/// before any unclosed `-----BEGIN`, and before a tail that could still become a known value.
/// If a later chunk changes an already-emitted span, it latches and stops emitting until
/// [`Self::finish`] or [`Self::reset`].
#[derive(Debug, Clone)]
pub struct StreamingRedactor {
    redactor: SecretRedactor,
    raw: String,
    emitted: String,
    safe_seen: usize,
    latched: bool,
    /// chela#436: the folded forms of the whole lines read so far, line breaks joined after
    /// an incomplete credential only (`opener`) and all of them (`known`).
    opener: FoldScan,
    known: FoldScan,
    /// chela#485 (PR #566 review M1): the `opener` and `known` forms with DCS/SOS/PM/APC
    /// ended at BEL too, so what the one-shot's BEL reading joins is held as well (the known
    /// one read only when values are registered).
    opener_bel: FoldScan,
    known_bel: FoldScan,
    /// Each known value as the folded form reads it, built once.
    forms: Arc<Vec<String>>,
}

impl StreamingRedactor {
    #[must_use]
    pub fn new(redactor: SecretRedactor) -> Self {
        Self {
            raw: String::new(),
            emitted: String::new(),
            safe_seen: 0,
            latched: false,
            opener: FoldScan::default(),
            known: FoldScan::default(),
            opener_bel: FoldScan::bel(),
            known_bel: FoldScan::bel(),
            forms: Arc::new(
                redactor
                    .entries
                    .iter()
                    .map(|(_, value)| {
                        value
                            .chars()
                            .filter(|c| !is_break(*c) && joined_keeps(*c))
                            .collect()
                    })
                    .collect(),
            ),
            redactor,
        }
    }

    #[must_use]
    pub fn latched(&self) -> bool {
        self.latched
    }

    /// Whether any text has been handed out since the last reset.
    #[must_use]
    pub fn has_emitted(&self) -> bool {
        !self.emitted.is_empty()
    }

    /// Drop the buffered text (a failed or retried stream) without emitting it.
    pub fn reset(&mut self) {
        self.raw.clear();
        self.emitted.clear();
        self.safe_seen = 0;
        self.latched = false;
        self.opener = FoldScan::default();
        self.known = FoldScan::default();
        self.opener_bel = FoldScan::bel();
        self.known_bel = FoldScan::bel();
    }

    /// Add a raw delta; returns the newly safe redacted text, if any.
    pub fn push(&mut self, raw: &str) -> Option<String> {
        self.raw.push_str(raw);
        if self.latched {
            return None;
        }
        #[cfg(test)]
        let read = FOLD_READ.get();
        let (end, forced) = self.safe_end();
        #[cfg(test)]
        STREAM_READ.set(STREAM_READ.get() + (FOLD_READ.get() - read));
        if forced {
            // chela#436: the 4 KiB bound read an unfinished sequence as finished, but its end
            // can still join a token across it: mask its line on and stop (fail closed).
            let mut redacted = self.redactor.redact_for_display(&self.raw[..end]);
            redacted.push_str(&format!(
                "{REDACTION_MARKER_PREFIX}unterminated{REDACTION_MARKER_SUFFIX}"
            ));
            let out = self.advance(redacted);
            self.latched = true;
            return out;
        }
        if end <= self.safe_seen {
            return None;
        }
        self.safe_seen = end;
        let redacted = self.redactor.redact_for_display(&self.raw[..end]);
        self.advance(redacted)
    }

    /// The stream ended: emit the rest of `redact_for_display(everything)` and reset, so the
    /// emitted deltas add up to exactly the `message` text. `None` when latched or nothing is left.
    pub fn finish(&mut self) -> Option<String> {
        let out = if self.latched {
            None
        } else {
            let redacted = self.redactor.redact_for_display(&self.raw);
            self.advance(redacted)
        };
        self.reset();
        out
    }

    fn advance(&mut self, redacted: String) -> Option<String> {
        if !redacted.starts_with(self.emitted.as_str()) {
            self.latched = true;
            return None;
        }
        let tail = redacted[self.emitted.len()..].to_string();
        self.emitted = redacted;
        (!tail.is_empty()).then_some(tail)
    }

    fn safe_end(&mut self) -> (usize, bool) {
        let lines = self.raw.rfind('\n').map_or(0, |at| at + 1);
        let mut end = lines;
        // An unclosed `-----BEGIN` (case-insensitive, like the scrub pattern) holds the rest back.
        let lower = self.raw.to_ascii_lowercase();
        let mut from = 0;
        while let Some(at) = lower[from..].find("-----begin") {
            let begin = from + at;
            if lower[begin..].contains("-----end") {
                from = begin + "-----begin".len();
            } else {
                end = end.min(begin);
                break;
            }
        }
        if let Some(keep) = self
            .redactor
            .longest_suffix_prefix_overlap(&self.raw[..end])
        {
            end = keep;
        }
        // chela#436: each delta is folded once. A terminal sequence the text ends inside of
        // (an OSC with no BEL yet) can still hide what follows it: it is held back too.
        let keep = 4096.max(2 * self.redactor.max_value_len() + 64);
        for (scan, all) in [(&mut self.opener, false), (&mut self.known, true)] {
            if let Some(open) = scan.run(&self.raw, lines, all, true) {
                end = end.min(open);
            }
            scan.trim(keep);
        }
        // The BEL readings' open sequences start no earlier than the strict ones': a string
        // with no BEL or ST yet is open in both, from where the strict reading opened it.
        let known_bel = (!self.forms.is_empty()).then_some((&mut self.known_bel, true));
        for (scan, all) in std::iter::once((&mut self.opener_bel, false)).chain(known_bel) {
            scan.run(&self.raw, lines, all, true);
            scan.trim(keep);
        }
        let forced = self.opener.forced.filter(|start| *start < end);
        end = forced.unwrap_or(end);
        // What follows the known scan's form (the last, partial line), folded on demand; a
        // form cut short (an open sequence) leaves it empty, so a value there is held.
        let raw = &self.raw;
        let tail = |known: &FoldScan| {
            let mut scan = FoldScan {
                bel: known.bel,
                ..FoldScan::default()
            };
            if known.pos >= lines {
                scan.run(&raw[known.pos..], raw.len() - known.pos, true, true);
            }
            // chela#485: a sequence read as finished past the bound is cut short here too,
            // or the text after it would release a value prefix it still continues.
            if let Some(forced) = scan.forced {
                let n = scan.before(forced).0.len();
                scan.f.text.truncate(n);
            }
            scan.f.text
        };
        // Release whole lines only: a credential pattern can match once the rest of its line
        // arrives, starting inside text a mid-line cut already sent. chela#436: and not from a
        // credential opener on (a break after it joins the next line), nor from a known
        // value's start a break or a sequence split from its rest; each cut is checked again
        // after the others until none moves it. Past 64 rounds everything is held.
        for _ in 0..64 {
            end = self.raw[..end].rfind('\n').map_or(0, |at| at + 1);
            let line = end;
            for opener in [&self.opener, &self.opener_bel] {
                let (fold, at) = opener.before(end);
                if let Some(open) = open_credential_start(fold) {
                    end = end.min(at[open]);
                }
            }
            let bel = (!self.forms.is_empty()).then_some(&self.known_bel);
            for known in std::iter::once(&self.known).chain(bel) {
                let (fold, at) = known.before(end);
                let after = &known.f.text[fold.len()..];
                if let Some(start) = held_value_start(&self.forms, fold, at, after, || tail(known))
                {
                    end = end.min(start);
                }
            }
            // A cut never falls inside a sequence a line break is part of.
            if let Some(start) = self.opener.sequence_around(end) {
                end = end.min(start);
            }
            if end == line {
                return (end, forced.is_some());
            }
        }
        (0, forced.is_some())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn secrets(pairs: &[(&str, &str)]) -> HashMap<String, String> {
        pairs
            .iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect()
    }

    #[test]
    fn replaces_exact_values() {
        let r = SecretRedactor::new(&secrets(&[("GH_TOKEN", "ghp_abc123")]));
        assert_eq!(
            r.redact("token is ghp_abc123 here"),
            "token is [REDACTED:GH_TOKEN] here"
        );
    }

    #[test]
    fn longest_first() {
        let r = SecretRedactor::new(&secrets(&[("SHORT", "abc"), ("LONG", "abcdef")]));
        let result = r.redact("value: abcdef");
        assert!(result.contains("[REDACTED:LONG]"));
        assert!(!result.contains("[REDACTED:SHORT]"));
    }

    #[test]
    fn incomplete_guard_truncates_partial_match() {
        let r = SecretRedactor::new(&secrets(&[("SECRET", "supersecretvalue")]));
        let partial = "some output super";
        let result = r.redact_with_incomplete_guard(partial, true);
        assert!(result.contains(INCOMPLETE_GUARD_NOTICE));
        assert!(!result.contains("super"));
    }

    #[test]
    fn complete_output_no_guard() {
        let r = SecretRedactor::new(&secrets(&[("SECRET", "supersecretvalue")]));
        let partial = "some output super";
        let result = r.redact_with_incomplete_guard(partial, false);
        assert!(!result.contains(INCOMPLETE_GUARD_NOTICE));
        assert!(result.contains("super"));
    }

    #[test]
    fn redact_value_preserves_json_structure() {
        let r = SecretRedactor::new(&secrets(&[("KEY", "secret_val")]));
        let mut val = serde_json::json!({
            "text": "has secret_val inside",
            "model": "claude-3",
            "content": [{"text": "also secret_val"}]
        });
        r.redact_value(&mut val, &["text", "content"]);
        assert_eq!(val["model"], "claude-3");
        assert!(val["text"].as_str().unwrap().contains("[REDACTED:KEY]"));
    }

    #[test]
    fn secret_containing_quote_preserves_json() {
        let r = SecretRedactor::new(&secrets(&[("Q", "val\"with\"quotes")]));
        let mut val = serde_json::json!({"text": "pre val\"with\"quotes post"});
        r.redact_value(&mut val, &["text"]);
        let s = serde_json::to_string(&val).unwrap();
        serde_json::from_str::<serde_json::Value>(&s).expect("valid JSON after redaction");
    }

    /// chela#601: a value with characters JSON escapes is masked in JSON text too, and the
    /// text stays valid JSON; a value without them adds no second spelling.
    #[test]
    fn a_value_json_escapes_is_masked_in_json_text() {
        for value in [
            "qu\"ote-value",
            "back\\slash-value",
            "line\nbreak-value",
            "ta\tb-\u{1}",
        ] {
            let r = SecretRedactor::new(&secrets(&[("V", value)]));
            let text = serde_json::json!({"out": format!("pre {value} post")}).to_string();
            assert_eq!(r.redact(&text), r#"{"out":"pre [REDACTED:V] post"}"#);
            assert_eq!(
                r.redact(&format!("pre {value} post")),
                "pre [REDACTED:V] post"
            );
        }
        let plain = SecretRedactor::new(&secrets(&[("V", "plain-value-\u{e01}")]));
        assert_eq!(plain.entries.len(), 1);
    }

    #[test]
    fn secret_containing_backslash_preserves_json() {
        let r = SecretRedactor::new(&secrets(&[("BS", "back\\slash")]));
        let mut val = serde_json::json!({"text": "has back\\slash inside"});
        r.redact_value(&mut val, &["text"]);
        let s = serde_json::to_string(&val).unwrap();
        serde_json::from_str::<serde_json::Value>(&s).expect("valid JSON after redaction");
    }

    #[test]
    fn short_word_secret_in_non_content_field_preserved() {
        let r = SecretRedactor::new(&secrets(&[("TINY", "gpt")]));
        let mut val = serde_json::json!({
            "model": "gpt-4",
            "text": "gpt is here"
        });
        r.redact_value(&mut val, &["text"]);
        assert_eq!(val["model"], "gpt-4");
    }

    #[test]
    fn idempotent() {
        let r = SecretRedactor::new(&secrets(&[("TOKEN", "abc123")]));
        let once = r.redact("value abc123");
        let twice = r.redact(&once);
        assert_eq!(once, twice);
    }

    /// chela#1075: a known value that is, or sits inside, the marker text must not nest a
    /// second marker in one already printed.
    #[test]
    fn known_value_containing_redacted_does_not_nest() {
        let r = SecretRedactor::new(&secrets(&[("K", "REDACTED"), ("G", "ghp_x")]));
        let once = r.redact_for_display("a [REDACTED:G] b");
        assert_eq!(once, "a [REDACTED:G] b");
        assert_eq!(r.redact_for_display(&once), once);
        // Outside a marker the value is still found.
        assert_eq!(
            r.redact_for_display("say REDACTED now"),
            "say [REDACTED:K] now"
        );
    }

    /// chela#1075 C1: a forged `[REDACTED:` never unmasks a known value.
    #[test]
    fn forged_marker_does_not_unmask_a_known_value() {
        let r = SecretRedactor::new(&secrets(&[
            ("DB", "hunter2value"),
            ("G", "]hunter2"),
            ("P", "SECRET"),
        ]));
        for (input, leaked) in [
            ("[REDACTED:hunter2value]", "hunter2value"),
            ("[REDACTED:x SECRET ]", "SECRET"),
            ("PR=[REDACTED:\nDB=hunter2value\nFOO=[1,2]", "hunter2value"),
            ("[REDACTED:G]hunter2", "]hunter2"),
            ("[REDACTED:G]hunter2 [REDACTED:", "]hunter2"),
        ] {
            let out = r.redact_for_display(input);
            assert!(!out.contains(leaked), "{input:?} -> {out:?}");
        }
    }

    /// chela#54: a marker exempts its own bytes and nothing glued to it, whoever wrote it. The
    /// credential-shape pass masks the bytes after marker-shaped text (a pattern label or a
    /// registered key), and a known value that lies inside the marker is still the only
    /// exemption: it cannot shield what follows.
    /// chela#66 rounds 1 and 2: every public sink hides every byte main's rules hide. Main's
    /// rules run alone over the sink's whole pipeline for the reference; the new rules only add
    /// masks to it. The alphabet holds the characters the stages rewrite (NBSP, FF, VT, NEL,
    /// U+2028/9, CR, tabs, quotes, literal `\n` and `\r`), because a stage that reads a mask
    /// instead of main's text shows only there.
    #[test]
    fn every_public_sink_hides_every_byte_main_hides() {
        use chela_transport::scrub::{pattern_scrub, scrub_one_line};
        let redactor = SecretRedactor::new(&HashMap::from([(
            "DB".to_string(),
            "hunter2value".to_string(),
        )]));
        let v = "Zq8Zq8Zq8Zq8Zq8Zq8Zq8";
        let bare = |t: &str| {
            let mut out = String::new();
            let mut rest = t;
            while let Some(i) = rest.find("[REDACTED:") {
                out.push_str(&rest[..i]);
                rest = rest[i..].find(']').map_or("", |j| &rest[i + j + 1..]);
            }
            out + rest
        };
        let hides = |main: &str, new: &str| {
            let mut m = bare(main).chars().collect::<Vec<_>>().into_iter();
            bare(new).chars().all(|c| m.any(|d| d == c))
        };
        let call = |name: &str, text: &str| -> String {
            match name {
                "pattern_scrub" => pattern_scrub(text),
                "scrub_one_line" => scrub_one_line(text),
                "redact_for_display" => redactor.redact_for_display(text),
                "redact_for_display_json" => redactor.redact_for_display_json(text),
                "display_safe" => redactor.display_safe(text),
                "one_line_safe" => redactor.one_line_safe(text),
                "redact_separated" => redactor.redact_separated(text),
                "preview" => match redactor.preview(text) {
                    Preview::Lines { lines, .. } => lines.join("\n"),
                    Preview::Unavailable => String::new(),
                },
                other => panic!("unknown sink {other}"),
            }
        };
        // Every `Sink` must be one of these, so a new one is named here.
        let names = [
            "pattern_scrub",
            "scrub_one_line",
            "redact_for_display",
            "redact_for_display_json",
            "display_safe",
            "one_line_safe",
            "redact_separated",
            "preview",
        ];
        for sink in Sink::ALL {
            let name = match sink {
                Sink::Display => "redact_for_display",
                Sink::DisplayJson => "redact_for_display_json",
                Sink::DisplaySafe => "display_safe",
                Sink::OneLineSafe => "one_line_safe",
                Sink::Separated => "redact_separated",
            };
            assert!(names.contains(&name));
        }
        // Inputs on which each sink's output differs from main's: the new rules ran.
        let differs = std::cell::RefCell::new(HashMap::<&str, usize>::new());
        let check = |text: &str| {
            for name in names {
                // `preview` keeps a few lines; its reference is main's whole display_safe.
                let reference = if name == "preview" {
                    "display_safe"
                } else {
                    name
                };
                let main = only_rules(Only::Main, || call(reference, text));
                let new = call(name, text);
                assert!(hides(&main, &new), "{name} {text:?}: {main:?} / {new:?}");
                if main != new {
                    *differs.borrow_mut().entry(name).or_default() += 1;
                }
            }
        };
        for text in [
            // Reviewer A, delta review: each shows a secret on round 1.
            "secret:\n\\nx-api-key:\":\nM7G49VHM".to_string(),
            "token:>\\n password:|\u{2029}s:\nM7G49VHM".to_string(),
            "secret:\\n\u{a0}x-api-key:'V'\u{c}-Token=\\nM7G49VHM".to_string(),
            format!("client_secret : |\\n  a\\npassword: |\u{2029}\u{200b}credentials:\n\t{v}\nSet-Cookie: x"),
            // Round 1, review B.
            format!("x\\\\npassword:\\nx-api-key:'abc\\\\n{v}\"}}"),
            format!("password: |\n  a\nprivate_key = {v}"),
            format!("password:\nx-api-key:'abc\nAuthorization: Basic {v}"),
            format!("Authorization: [REDACTED:auth-header]{v}"),
            // Delta review B: each shows a secret on round 1.
            format!("secret:\n\\nx-api-key:'c\n{v}"),
            format!("\\nprivate-token:'secret:| #\\\\n \\\\n{v}"),
            format!("x\\npassword:\nx-api-key:'abc\\n{v}\"}}"),
            format!("\\nsecret:\nAuthorization:'r\\n{v}"),
            format!("password:\\n\nx-api-key:'abc\\n{v}"),
            // chela#436: B1, B3, B9 split tokens.
            format!("ghp_{J18}\u{1b}[31m{K20}"),
            format!("ghp_{J18}\u{1b}]8;;h\u{7}{K20}"),
            format!("ghp_{J18}\n{K20}"),
        ] {
            check(&text);
            // chela#436: a token split by a colour, a hyperlink or a line break is hidden by
            // every redactor sink (the scrub.rs helpers are not display sinks of this type).
            if text.contains(J18) {
                for name in &names[2..] {
                    let out = call(name, &text);
                    assert!(!out.contains("JJJJJJ") && !out.contains("KKKKKK"), "{name} {out:?}");
                }
            }
            // Main hides the secret in each of these, so the sink must too.
            for name in names {
                let reference = if name == "preview" { "display_safe" } else { name };
                if !only_rules(Only::Main, || call(reference, &text)).contains(v) {
                    assert!(!call(name, &text).contains(v), "{name} {text:?}");
                }
            }
        }
        let mut x = 0x2545_f491_4f6c_dd1du64;
        let mut next = move |n: usize| {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            (x % n as u64) as usize
        };
        let parts = [
            "password: |",
            "password:",
            "secret:",
            "token:>",
            "token: >-",
            "api_key: &a |",
            "client_secret : |",
            "credentials:",
            "s:",
            "Authorization: ",
            "x-api-key:",
            "X-Api-Key: ",
            "-Token=",
            "Bearer ",
            "Foo ",
            "\n",
            "\r\n",
            "\r",
            "\\n",
            "\\r",
            "\\\\n",
            "\\r\\n",
            "\t",
            "  ",
            " ",
            "\u{a0}",
            "\u{c}",
            "\u{b}",
            "\u{2028}",
            "\u{2029}",
            "\u{85}",
            "\u{200b}",
            "\u{1b}[0m",
            "\"",
            "'",
            "[REDACTED:auth-header]",
            "#",
            "secret:|",
            "'secret:| #",
            "x-api-key:'",
            "Authorization:'",
            "private-token:'",
            "\\n \\n",
            v,
            "V",
            "M7G49VHM",
            "private_key = ",
            "session_cookie=",
            "api-key=",
            ",",
            ":",
            "=",
            "a,b:c",
            "hunter2value",
            "{\"",
            "curl -H ",
            "|",
            ">",
        ];
        let total = 10_000;
        for _ in 0..total {
            let text: String = (0..1 + next(12))
                .map(|_| parts[next(parts.len())])
                .collect();
            check(&text);
        }
        // Not vacuous: the new rules changed the output of each sink on a fair share of inputs.
        // chela#440: a floor against a vacuous loop, not a correctness bound. With this seed
        // each sink differs from main on 21% (redact_for_display_json, 2125 of 10 000) to 50%
        // (one_line_safe) of the inputs; 2% sits ten times below the lowest, so a rule change
        // that only moves a share does not trip it, and a sink the new rules no longer reach
        // (a handful of inputs or none) does.
        let differs = differs.borrow();
        for name in names {
            let n = differs.get(name).copied().unwrap_or(0);
            assert!(
                n >= total / 50,
                "{name}: the new rules ran on {n} of {total} inputs only"
            );
        }
    }

    /// chela#66 round 3: text with no credential key and no credential shape comes out of
    /// every sink exactly as main's rules leave it (review B2 I1: a word after a token and a
    /// control char was masked). Fixed rows for a token, a control char and a word, then a
    /// seeded loop over words, blanks, control chars, quotes and breaks.
    #[test]
    fn text_without_credentials_is_main_s_exactly() {
        use chela_transport::scrub::{pattern_scrub, scrub_one_line};
        let redactor = SecretRedactor::new(&HashMap::new());
        let call = |name: &str, text: &str| -> String {
            match name {
                "pattern_scrub" => pattern_scrub(text),
                "scrub_one_line" => scrub_one_line(text),
                "redact_for_display" => redactor.redact_for_display(text),
                "redact_for_display_json" => redactor.redact_for_display_json(text),
                "display_safe" => redactor.display_safe(text),
                "one_line_safe" => redactor.one_line_safe(text),
                "redact_separated" => redactor.redact_separated(text),
                "preview" => match redactor.preview(text) {
                    Preview::Lines { lines, .. } => lines.join("\n"),
                    Preview::Unavailable => String::new(),
                },
                other => panic!("unknown sink {other}"),
            }
        };
        let names = [
            "pattern_scrub",
            "scrub_one_line",
            "redact_for_display",
            "redact_for_display_json",
            "display_safe",
            "one_line_safe",
            "redact_separated",
            "preview",
        ];
        let same = |text: &str| {
            for name in names {
                let main = only_rules(Only::Main, || call(name, text));
                assert_eq!(call(name, text), main, "{name} {text:?}");
            }
        };
        let ghp = format!("ghp_{}", "M".repeat(36));
        let sk = format!("sk-{}", "a1".repeat(20));
        let bearer = "Bearer Zq8Zq8Zq8Zq8Zq8Zq8Zq8";
        for token in [ghp.as_str(), sk.as_str(), bearer] {
            for sep in [
                "\t", "\r", "\r\r", "\0", "\u{b}", "\u{c}", "\u{85}", "\u{2028}", "\u{2029}", " ",
            ] {
                for tail in ["X", "XY Z", "word.", "x=1"] {
                    same(&format!("{token}{sep}{tail}"));
                    same(&format!("see {token}{sep}{tail}\nnext line"));
                }
            }
        }
        let mut x = 0x9e37_79b9_7f4a_7c15u64;
        let mut next = move |n: usize| {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            (x % n as u64) as usize
        };
        let parts = [
            "hello",
            "world",
            "X",
            "the",
            "ok",
            "done",
            "12",
            "a.b",
            "-",
            "=",
            ":",
            "\n",
            "\r\n",
            "\r",
            "\t",
            " ",
            "  ",
            "\0",
            "\u{b}",
            "\u{c}",
            "\u{85}",
            "\u{2028}",
            "\u{2029}",
            "\u{a0}",
            "\u{200b}",
            "\u{1b}[0m",
            "\"",
            "'",
            "|",
            ">",
            "#",
            "\\n",
            "\\r",
            "{",
            "}",
            "[",
            "]",
            ",",
            "/",
            "ก",
            "é",
        ];
        for _ in 0..4000 {
            let text: String = (0..1 + next(14))
                .map(|_| parts[next(parts.len())])
                .collect();
            same(&text);
        }
    }

    /// chela#66 round 3: a registered value that holds a char the text repeats right after it
    /// (`-`) is placed whole; the char after it stays (the `chela` msg test).
    #[test]
    fn a_known_value_with_a_repeated_char_is_placed_whole() {
        let redactor = SecretRedactor::new(&HashMap::from([(
            "MSG_SECRET".to_string(),
            "msg-secret-value-p2c1".to_string(),
        )]));
        let ghp = format!("ghp_{}", "K".repeat(36));
        for text in [
            format!("b-msg-secret-value-p2c1-{ghp}"),
            format!("f-msg-secret-value-p2c1 b-msg-secret-value-p2c1-{ghp}-x"),
        ] {
            for sink in Sink::ALL {
                let main = only_rules(Only::Main, || redactor.main_sink(sink, &text));
                assert_eq!(redactor.run(sink, &text), main, "{sink:?} {text:?}");
            }
        }
    }

    #[test]
    fn marker_shaped_input_exempts_only_its_own_bytes() {
        let r = SecretRedactor::new(&secrets(&[("DB", "hunter2value"), ("K", "REDACTED")]));
        let v = "Zq8".repeat(8);
        for label in ["DB", "K", "auth-param", "auth-header", "unknown-label"] {
            for input in [
                format!("password=[REDACTED:{label}]{v}"),
                format!("Authorization: [REDACTED:{label}]{v}"),
                format!("x-api-key: [REDACTED:{label}]{v} tail"),
                format!(r#"{{"x-api-key":"[REDACTED:{label}]{v}"}}"#),
                format!("[REDACTED:{label}]hunter2value"),
            ] {
                for out in [r.redact_for_display(&input), r.display_safe(&input)] {
                    assert!(!out.contains(&v), "{input:?} -> {out:?}");
                    assert!(!out.contains("hunter2value"), "{input:?} -> {out:?}");
                }
            }
        }
        // The marker itself, alone or before a blank, a quote or a shell character, is untouched
        // (idempotent), and the known value inside it is not masked a second time.
        for same in [
            "password=[REDACTED:DB]",
            "password=[REDACTED:DB] tail",
            "Authorization: [REDACTED:auth-header];rm",
            r#"{"x-api-key":"[REDACTED:auth-header]"}"#,
            "say [REDACTED:K] now",
        ] {
            assert_eq!(r.redact_for_display(same), same, "{same:?}");
        }
    }

    /// chela#1371 r3: a forged `[REDACTED:` that swallows a real `[REDACTED:DB]` must still
    /// mask the secret that follows; the inner marker's label does not shield it.
    #[test]
    fn forged_opener_around_a_real_marker_still_masks_the_secret() {
        let r = SecretRedactor::new(&secrets(&[("DB", "SECRETVALUE")]));
        for text in [
            "[REDACTED:junk junk [REDACTED:DB]SECRETVALUE",
            "[REDACTED:x y z [REDACTED:DB]SECRETVALUE",
            "[REDACTED:MY[KEY [REDACTED:DB]SECRETVALUE",
        ] {
            let out = r.redact_for_display(text);
            assert!(!out.contains("SECRETVALUE"), "{text:?} -> {out:?}");
            let safe = r.display_safe(text);
            assert!(!safe.contains("SECRETVALUE"), "{text:?} -> {safe:?}");
        }
    }

    /// chela#1371 r3 / review S1: markers for `[`-bearing keys are recognised again (the
    /// `[`-rejection had stopped `marker_ranges` seeing them), so a known value entirely
    /// inside one is not re-masked. Value == key so it truly lies inside the marker.
    #[test]
    fn bracket_key_markers_are_recognised_again() {
        for key in ["MY[KEY", "[X"] {
            let r = SecretRedactor::new(&secrets(&[(key, key)]));
            let marker = format!("[REDACTED:{key}]");
            assert_eq!(r.redact_for_display(&marker), marker, "{key:?}");
        }
    }

    /// chela#1371 r3: a key holding `]` (`k[0]`) emits `[REDACTED:k[0]]`, but the marker
    /// parse ends at the first `]` (label `k[0`, not the registered key), so a value inside
    /// is still masked — never shielded (same as main; the redactor stays narrow).
    #[test]
    fn bracket_close_key_does_not_shield_a_known_value() {
        let r = SecretRedactor::new(&secrets(&[("k[0]", "k[0")]));
        let out = r.redact_for_display("[REDACTED:k[0]]");
        assert!(
            out.matches("[REDACTED:").count() >= 2,
            "a value inside `[REDACTED:k[0]` must still be masked: {out}"
        );
    }

    /// chela#1356: a registered key longer than the scan floor is still a real marker, and a
    /// forged `[REDACTED:` whose `]` sits past that window cannot hide a known value.
    #[test]
    fn long_key_marker_is_recognised_and_forged_prefix_cannot_shield() {
        let key = "N".repeat(100);
        let r = SecretRedactor::new(&secrets(&[(&key, "REDACTED"), ("DB", "hunter2value")]));
        let marker = format!("[REDACTED:{key}]");
        assert_eq!(r.redact_for_display(&marker), marker, "{marker}");
        assert_eq!(
            r.redact_for_display(&format!("{marker} REDACTED")),
            format!("{marker} [REDACTED:{key}]")
        );
        let forged = format!("[REDACTED:{}]hunter2value", "x".repeat(4_000));
        let out = r.redact_for_display(&forged);
        assert!(!out.contains("hunter2value"), "{out}");
    }

    /// chela#1356/#1357 r1 I1: the scan window must end on a char boundary. `[REDACTED:`
    /// followed by multibyte text whose `body + 64` lands mid-char must not panic in any
    /// sink, and (no `]`, no secret) every sink returns the text unchanged.
    #[test]
    fn multibyte_after_redacted_prefix_does_not_panic_in_any_sink() {
        let r = SecretRedactor::new(&HashMap::new());
        // 2-, 3- and 4-byte chars, 40 of each; 0..4 ASCII pad shifts the char phase so
        // the old `body + 64` byte offset lands mid-char for several variants.
        for c in ['é', '€', '😀'] {
            for pad in 0..4usize {
                let text = format!("[REDACTED:{}{}", "a".repeat(pad), c.to_string().repeat(40));
                assert_eq!(r.display_safe(&text), text, "{c:?} pad {pad}");
                assert_eq!(r.redact_for_display(&text), text, "{c:?} pad {pad}");
                assert_eq!(r.redact_separated(&text), text, "{c:?} pad {pad}");
                assert_eq!(r.one_line_safe(&text), text, "{c:?} pad {pad}");
                assert_eq!(r.redact_for_display_json(&text), text, "{c:?} pad {pad}");
            }
        }
    }

    /// chela#1356/#1357 r1 I1: a forged opener whose window end falls inside a multibyte
    /// char must not panic and must not shield the secret that follows it.
    #[test]
    fn forged_opener_with_multibyte_text_still_masks_the_secret() {
        let r = SecretRedactor::new(&secrets(&[("DB", "SECRETVALUE")]));
        let run = "€".repeat(40);
        let text = format!("[REDACTED:{run}SECRETVALUE");
        let want = format!("[REDACTED:{run}[REDACTED:DB]");
        assert_eq!(r.redact_for_display(&text), want);
        let safe = r.display_safe(&text);
        assert!(!safe.contains("SECRETVALUE"), "{safe}");
        assert!(safe.contains(&run), "{safe}");
    }

    /// chela#1356: a megabyte of `[REDACTED:` prefixes is linear in `display_safe`.
    /// A string with no `]` at all returns after one scan. The unbounded scan is a `]` past
    /// every label, so each opener walks the whole tail: one trailing `]` makes it quadratic.
    #[test]
    fn unclosed_redacted_prefixes_are_linear() {
        fn prefixes(n: usize) -> String {
            let unit = "[REDACTED:";
            let mut out = unit.repeat(n / unit.len());
            out.push_str(&unit[..n - out.len()]);
            out.push(']');
            out
        }
        fn once(r: &SecretRedactor, text: &str) -> std::time::Duration {
            let started = std::time::Instant::now();
            std::hint::black_box(r.display_safe(std::hint::black_box(text)));
            started.elapsed()
        }
        let r = SecretRedactor::new(&HashMap::new());
        let _ = r.display_safe("[REDACTED:");
        let n = 32 * 1024;
        // chela#164: the one shared `scales_linearly` (the same budget, floor and ratio as
        // chela-transport). An 8x larger n: a linear scan grows ~8x (measured ~8.2x here),
        // a quadratic one ~64x, so a 16x bound separates them.
        let result =
            crate::scale_budget::scales_linearly(|size| once(&r, &prefixes(size)), n, n * 8, 16);
        assert!(result.is_ok(), "{result:?}");
        let started = std::time::Instant::now();
        std::hint::black_box(
            SecretRedactor::new(&HashMap::new())
                .display_safe(std::hint::black_box(&prefixes(1 << 20))),
        );
        let elapsed = started.elapsed();
        // The scaling ratio above is the real quadratic detector. This absolute ceiling is a
        // backstop, and must not flake a loaded single-runner debug build: linear code
        // measures ~2 s per MiB debug locally (5.7 s observed on the loaded goko CI runner),
        // while main's quadratic scan takes 36-200 s for the same input. 30 s sits far above
        // every linear run so far and still fails the quadratic code.
        assert!(
            elapsed < crate::scale_budget::HANG_BOUND,
            "1 MiB of unclosed prefixes took {elapsed:?}"
        );
    }

    #[test]
    fn empty_redactor_is_noop() {
        let r = SecretRedactor::new(&HashMap::new());
        assert!(r.is_empty());
        assert_eq!(r.redact("anything"), "anything");
    }

    #[test]
    fn contains_secret_works() {
        let r = SecretRedactor::new(&secrets(&[("TOK", "s3cret")]));
        assert!(r.contains_secret("has s3cret"));
        assert!(!r.contains_secret("no match"));
    }

    #[test]
    fn empty_value_filtered() {
        let r = SecretRedactor::new(&secrets(&[("EMPTY", "")]));
        assert!(r.is_empty());
    }

    /// chela#1012 T0: every credential-shape pattern compiles.
    #[test]
    fn credential_patterns_compile() {
        assert_eq!(pattern_scrub("ghp_x"), "ghp_x");
    }

    /// chela#1012 addendum A (codex QA r1 #1): a known value equal to the first 6 chars of
    /// a token must not uncover the token's other 34 — spans are found on the original
    /// text and merged. A known value covering the whole match keeps its name.
    #[test]
    fn display_redaction_known_prefix_cannot_hide_token() {
        let tok = format!("ghp_{}", "J".repeat(36));
        let r = SecretRedactor::new(&secrets(&[("PREFIX", &tok[..6])]));
        let out = r.redact_for_display(&format!("x {tok} y"));
        assert_eq!(out, "x [REDACTED:github-token] y");
        assert!(!out.contains("JJ"), "{out}");
        assert_eq!(
            r.redact_for_display("solo ghp_JJ"),
            "solo [REDACTED:PREFIX]"
        );
    }

    /// T26 (chela#1012 review item 4): quoted header names/values and the `token` scheme.
    #[test]
    fn display_redaction_quoted_auth_headers() {
        let r = SecretRedactor::new(&HashMap::new());
        let v = "Q".repeat(40);
        let cases = [
            format!(r#"{{"x-api-key":"{v}"}}"#),
            format!("{{'X-Api-Key': '{v}'}}"),
            format!(r#"{{"private-token": "{v}"}}"#),
            format!(r#"headers={{"Authorization": "token {v}"}}"#),
            format!(r#"authorization="{v}""#),
            format!(r#"Authorization : "{v}""#),
            format!("git said: token {v}"),
        ];
        for input in cases {
            let out = r.redact_for_display(&input);
            assert!(!out.contains("QQQQ"), "{input} -> {out}");
            assert!(out.contains("[REDACTED:"), "{input} -> {out}");
        }
        // The quotes around the value stay, so the structure still reads.
        assert_eq!(
            r.redact_for_display(&format!(r#"{{"x-api-key":"{v}"}}"#)),
            r#"{"x-api-key":"[REDACTED:auth-header]"}"#
        );
    }

    /// T27 (chela#1012 review item 5): the private-key BODY goes too — multi-line, a
    /// one-line `\n`-escaped key with no END marker, and a PGP block.
    #[test]
    fn display_redaction_private_key_body() {
        let r = SecretRedactor::new(&HashMap::new());
        let body = "MHcCAQEEI".to_string() + &"b".repeat(40);
        let cases = [
            (
                format!("pre\n-----BEGIN RSA PRIVATE KEY-----\n{body}\n{body}\n-----END RSA PRIVATE KEY-----\npost"),
                "pre\n[REDACTED:private-key]\npost".to_string(),
            ),
            (
                format!(r#"PRIVATE_KEY="-----BEGIN EC PRIVATE KEY-----\n{body}\n"#),
                r#"PRIVATE_KEY="[REDACTED:private-key]"#.to_string(),
            ),
            (
                format!("-----BEGIN PGP PRIVATE KEY BLOCK-----\n\n{body}\n-----END PGP PRIVATE KEY BLOCK----- tail"),
                "[REDACTED:private-key] tail".to_string(),
            ),
        ];
        for (input, want) in cases {
            let out = r.redact_for_display(&input);
            assert_eq!(out, want, "{input}");
            assert!(!out.contains("MHcCAQ"), "{out}");
        }
    }

    /// chela#1012 T5 (B5) + B2/B3 shapes: with no secrets.yaml loaded the pattern pass
    /// still runs. Fixtures are fake shapes built at runtime, never real values.
    #[test]
    fn display_redaction_runs_patterns_with_empty_redactor() {
        let r = SecretRedactor::new(&HashMap::new());
        let a36 = "A".repeat(36);
        let cases = [
            (format!("tok ghp_{a36} x"), "tok [REDACTED:github-token] x"),
            // Glued to preceding word chars (B4): still matched.
            (format!("eeeghp_{a36}"), "eee[REDACTED:github-token]"),
            (format!("github_pat_{a36}_{a36}"), "[REDACTED:github-token]"),
            (
                format!("glpat-{}", "b".repeat(20)),
                "[REDACTED:gitlab-token]",
            ),
            (format!("key sk-ant-{a36}."), "key [REDACTED:api-key]."),
            (format!("xoxb-{}", "1".repeat(12)), "[REDACTED:slack-token]"),
            ("AKIAABCDEFGHIJKLMNOP".to_string(), "[REDACTED:aws-key-id]"),
            (
                format!("-H \"Authorization: Bearer {a36}\" next"),
                "-H \"Authorization: [REDACTED:auth-header]\" next",
            ),
            (
                format!("got bearer {a36} back"),
                "got bearer [REDACTED:auth] back",
            ),
            (
                "-----BEGIN RSA PRIVATE KEY-----".to_string(),
                "[REDACTED:private-key]",
            ),
            (
                format!("eyJ{0}.eyJ{0}.{0}", "x".repeat(10)),
                "[REDACTED:jwt]",
            ),
        ];
        for (input, want) in cases {
            assert_eq!(r.redact_for_display(&input), want, "{input}");
        }
    }

    /// chela#1012 T9 (B9): benign lines are untouched — no false positive.
    #[test]
    fn display_redaction_leaves_benign_lines() {
        let r = SecretRedactor::new(&HashMap::new());
        for line in [
            "tool `x` is not enabled",
            "invalid token",
            "Authorization required",
            "error: 401 Unauthorized — Authorization",
            "import sk-learn as skl",
            "postgres://localhost/db",
            "https://github.com/o/r.git",
            "ghp_short",
            "Bearer token missing",
            "สวัสดีครับ — em dash",
            "",
        ] {
            assert_eq!(r.redact_for_display(line), line, "{line}");
        }
    }

    /// chela#1012 T11 (B11) + T1u (B1): the known-value pass runs first, so its marker
    /// wins over a pattern; a second pass is a no-op.
    #[test]
    fn display_redaction_idempotent_and_known_marker_wins() {
        let tok = format!("ghp_{}", "Z".repeat(36));
        let r = SecretRedactor::new(&secrets(&[("GH_TOKEN", &tok), ("DB", "hunter2pw")]));
        let once = r.redact_for_display(&format!("push {tok} with hunter2pw"));
        assert_eq!(once, "push [REDACTED:GH_TOKEN] with [REDACTED:DB]");
        assert_eq!(r.redact_for_display(&once), once);
        let shaped = pattern_scrub(&format!("a ghp_{} b", "Q".repeat(30)));
        assert_eq!(pattern_scrub(&shaped), shaped);
    }

    /// chela#1012 T14 (B14): URL userinfo goes, scheme and host stay readable.
    #[test]
    fn display_redaction_url_userinfo_keeps_host() {
        let r = SecretRedactor::new(&HashMap::new());
        let pw = "b".repeat(24);
        assert_eq!(
            r.redact_for_display(&format!("https://x-access-token:{pw}@github.com/o/r")),
            "https://[REDACTED:userinfo]@github.com/o/r"
        );
        assert_eq!(
            r.redact_for_display(&format!("fatal: https://{}@github.com/o/r", "t".repeat(40))),
            "fatal: https://[REDACTED:userinfo]@github.com/o/r"
        );
        assert_eq!(
            r.redact_for_display("postgres://user:pass@localhost/db"),
            "postgres://[REDACTED:userinfo]@localhost/db"
        );
    }

    /// chela#1192 K1: after EVERY chunk the text emitted so far is a prefix of the final display
    /// redaction and holds no secret byte; at the end it equals it. A fixed-seed loop over random
    /// split points of the secret-bearing corpora.
    /// Review #1199: a cut forced mid-line (unclosed `-----BEGIN`, or the known-value overlap
    /// guard) must fall back to the line start, or a pattern that matches once the line
    /// completes starts inside text already sent.
    #[test]
    fn streaming_redactor_releases_whole_lines_only() {
        let r = SecretRedactor::new(&secrets(&[("ML", "PASSWORD1\nline2")]));
        let mut sr = StreamingRedactor::new(r.clone());
        let mut out = String::new();
        for chunk in [
            "token sk-ant-short-----beginXXXXXXXXXXXXXXXXXXXX\n",
            "ghp_ABCDEFGHIJKLMNO",
            "PASSWORD1\n",
            "line2\n",
        ] {
            out.extend(sr.push(chunk));
            assert!(
                out.is_empty() || out.ends_with('\n'),
                "mid-line release: {out:?}"
            );
        }
        out.extend(sr.finish());
        assert!(
            !out.contains("sk-ant-short") && !out.contains("ghp_"),
            "{out:?}"
        );
    }

    #[test]
    fn streaming_redactor_prefix_property() {
        let a36 = "A".repeat(36);
        let aws = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY";
        let body = "MHcCAQEEI".to_string() + &"b".repeat(40);
        let multiline = "multi-line-secret-1\nmulti-line-secret-2";
        let known = secrets(&[("API", "sk-live-0123456789SECRET"), ("ML", multiline)]);
        let corpora = [
            "intro line\nthe key is sk-live-0123456789SECRET ok\ntail line\n".to_string(),
            format!("a\n{multiline}\nb\n"),
            format!("pre\n-----BEGIN RSA PRIVATE KEY-----\n{body}\n{body}\n-----END RSA PRIVATE KEY-----\npost\n"),
            format!("pre\n-----BEGIN EC PRIVATE KEY-----\n{body}\nno end marker"),
            format!("curl -H \"Authorization: Bearer {a36}\" next\nmore text\n"),
            format!("token ghp_{a36} end\nplain\n"),
            "plain prose, no secrets at all\nsecond line\nthird".to_string(),
            // chela#1201 item 2: credential spans split across a newline never latch.
            format!("aws_secret_access_key=\n{aws}\nafter\n"),
            format!("aws_secret_access_key=\n{aws}"),
            format!("Authorization:\nBearer {a36}\n"),
        ];
        let mut seed = 0x9E37_79B9_7F4A_7C15_u64;
        let mut next = move || {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            seed
        };
        for (n, corpus) in corpora.iter().enumerate() {
            let r = SecretRedactor::new(&known);
            let want = r.redact_for_display(corpus);
            for _ in 0..600 {
                let mut sr = StreamingRedactor::new(r.clone());
                let mut out = String::new();
                let mut rest = corpus.as_str();
                while !rest.is_empty() {
                    let mut cut = 1 + (next() as usize) % rest.len().min(24);
                    while !rest.is_char_boundary(cut) {
                        cut += 1;
                    }
                    if let Some(d) = sr.push(&rest[..cut]) {
                        out.push_str(&d);
                    }
                    assert!(
                        want.starts_with(&out),
                        "corpus {n}: {out:?} not a prefix of {want:?}"
                    );
                    for secret in ["SECRET", "secret-1", "secret-2", &a36, "MHcC", "wJalrXUtnF"] {
                        assert!(!out.contains(secret), "corpus {n} leaked {secret}: {out:?}");
                    }
                    rest = &rest[cut..];
                }
                assert!(!sr.latched(), "corpus {n}: latched");
                if let Some(d) = sr.finish() {
                    out.push_str(&d);
                }
                assert_eq!(
                    out, want,
                    "corpus {n}: final deltas differ from the message"
                );
            }
        }
    }

    /// B20: an open private-key block is held back until its END marker (or `finish`).
    #[test]
    fn private_key_held_until_end() {
        let mut sr = StreamingRedactor::new(SecretRedactor::new(&HashMap::new()));
        assert_eq!(sr.push("intro\n").as_deref(), Some("intro\n"));
        assert_eq!(sr.push("-----BEGIN RSA PRIVATE KEY-----\nMHcCAQ\n"), None);
        assert_eq!(sr.push("MORE\n"), None);
        let tail = sr.push("-----END RSA PRIVATE KEY-----\nafter\n").unwrap();
        assert_eq!(tail, "[REDACTED:private-key]\nafter\n");
        assert!(!sr.latched());
    }

    /// No clean emission point yet: nothing comes out until a newline, and `finish` yields the rest.
    #[test]
    fn streaming_redactor_waits_for_newline_then_finish_flushes() {
        let mut sr = StreamingRedactor::new(SecretRedactor::new(&HashMap::new()));
        assert_eq!(sr.push("no newline yet"), None);
        assert_eq!(sr.finish().as_deref(), Some("no newline yet"));
        assert_eq!(sr.push("again\n").as_deref(), Some("again\n"));
        sr.reset();
        assert_eq!(sr.finish(), None);
    }

    /// BUX-3 T-P3: no window of `width` consecutive chars of `secret` is visible in `out`
    /// (zero-width characters removed first, so a split cannot hide a fragment).
    fn assert_no_fragment(out: &str, secret: &str, width: usize) {
        let seen = chela_transport::text::visible_one_line(out);
        let chars: Vec<char> = secret.chars().collect();
        for window in chars.windows(width.min(chars.len())) {
            let frag: String = window.iter().collect();
            assert!(!seen.contains(&frag), "{frag:?} of {secret:?} in {out:?}");
        }
    }

    /// BUX-3 #1114 item 1: each JSON spelling of a known value is masked on the display
    /// sinks; benign escapes and a trailing lone `\` are unchanged.
    #[test]
    fn redact_for_display_json_masks_escaped_spellings() {
        let r = SecretRedactor::new(&secrets(&[
            ("BUX_Q", "a\"b-sekq"),
            ("BUX_BS", "a\\b-sekbs"),
            ("BUX_TAB", "sektab\tvalue777"),
            ("BUX_NL", "seknl\nvalue888"),
            ("BUX_SL", "sek/slash777"),
            ("BUX_SECRET", "sekritvalue123456"),
            ("BUX_UP", "SEKUPPER"),
            ("BUX_AMP", "sek&amp777"),
        ]));
        for (raw, name) in [
            (r#"{"stdout": "x a\"b-sekq y"}"#, "BUX_Q"),
            (r#"{"stdout": "x a\\b-sekbs y"}"#, "BUX_BS"),
            (r#"{"stdout": "x sektab\tvalue777 y"}"#, "BUX_TAB"),
            (r#"{"stdout": "x seknl\nvalue888 y"}"#, "BUX_NL"),
            (r#"{"stdout": "x sek\/slash777 y"}"#, "BUX_SL"),
            (r#"{"stdout": "x \u0073ekritvalue123456 y"}"#, "BUX_SECRET"),
            (r#"{"stdout": "x \u0053EKUPPER y"}"#, "BUX_UP"),
            (r#"{"stdout": "x sek\u0026amp777 y"}"#, "BUX_AMP"),
        ] {
            let out = r.redact_for_display_json(raw);
            assert!(
                out.contains(&format!("[REDACTED:{name}]")),
                "{raw} -> {out}"
            );
            assert!(out.starts_with(r#"{"stdout": "x "#), "{out}");
            assert!(out.ends_with(r#" y"}"#), "{out}");
            // The spelling JSON itself writes is known to every sink; the others only here.
            let written = ["BUX_Q", "BUX_BS", "BUX_TAB", "BUX_NL"].contains(&name);
            assert_eq!(r.redact_for_display(raw) == out, written, "{raw}");
        }
        for benign in [r"C:\new\path", r"tail \", r"\uD83D lone", r"\u12 short"] {
            assert_eq!(r.redact_for_display_json(benign), benign);
        }
        // A surrogate pair is decoded as one char; the text around it maps back.
        let out = r.redact_for_display_json(r"\uD83D\uDE00 \u0073ekritvalue123456");
        assert_eq!(out, r"\uD83D\uDE00 [REDACTED:BUX_SECRET]");
    }

    /// BUX-3: a tool-call string whose known value holds a tab or a newline is masked on
    /// the call line too (the raw pass runs before the separators are folded).
    #[test]
    fn redact_separated_masks_separator_holding_values() {
        let r = SecretRedactor::new(&secrets(&[
            ("BUX_TAB", "sektab\tvalue777"),
            ("BUX_NL", "seknl\nvalue888"),
            ("BUX_SECRET", "sekritvalue123456"),
        ]));
        assert_eq!(
            r.redact_separated("tab sektab\tvalue777"),
            "tab [REDACTED:BUX_TAB]"
        );
        assert_eq!(
            r.redact_separated("nl seknl\nvalue888"),
            "nl [REDACTED:BUX_NL]"
        );
        assert_eq!(
            r.redact_separated("vs sek\u{FE0F}ritvalue123456"),
            "vs [REDACTED:BUX_SECRET]"
        );
        assert_eq!(r.redact_separated("a\tb"), "a b");
    }

    /// BUX-3 #1114 item 1: the decoded view maps every byte back to its raw escape.
    #[test]
    fn json_unescaped_maps_view_bytes_to_raw_offsets() {
        assert!(json_unescaped("plain").is_none());
        let (view, at) = json_unescaped(r#"a\tb\u00e9c"#).unwrap();
        assert_eq!(view, "a\tb\u{e9}c");
        assert_eq!(at, vec![0, 1, 3, 4, 4, 10, 11]);
    }

    /// BUX-3 T-P2: three non-blank lines and a count of the rest; a source over the cap
    /// is unavailable; a value spanning two lines is masked before any line is picked.
    #[test]
    fn preview_picks_lines_after_redacting_the_whole_source() {
        let r = SecretRedactor::new(&secrets(&[("BUX_NL", "sekrit\nvalue888")]));
        assert_eq!(
            r.preview("l1\n\nl2  \nl3\nl4\n\nl5\n"),
            Preview::Lines {
                lines: vec!["l1".into(), "l2".into(), "l3".into()],
                more: 2,
            }
        );
        assert_eq!(
            r.preview(&"a".repeat(PREVIEW_SOURCE_MAX + 1)),
            Preview::Unavailable
        );
        assert!(matches!(
            r.preview(&"a".repeat(PREVIEW_SOURCE_MAX)),
            Preview::Lines { .. }
        ));
        let Preview::Lines { lines, more } = r.preview("l1\nl2\nkey sekrit\nvalue888 end\nl5")
        else {
            panic!("lines");
        };
        assert!(lines[2].contains("[REDACTED:"), "{lines:?}");
        assert!(lines.iter().all(|l| !l.contains("sekrit")), "{lines:?}");
        assert_eq!(more, 1);
        assert_eq!(
            r.preview(""),
            Preview::Lines {
                lines: vec![],
                more: 0
            }
        );
    }

    /// BUX-3 T-P3: canaries split by U+FE0F, U+200B and U+200D, a VS16-split token, and
    /// values holding a tab or a newline: every output holds a marker and no fragment.
    #[test]
    fn display_safe_and_preview_canaries() {
        let secret = "sekritvalue123456";
        let r = SecretRedactor::new(&secrets(&[
            ("BUX_SECRET", secret),
            ("BUX_TAB", "sektab\tvalue777"),
            ("BUX_NL", "seknl\nvalue888"),
        ]));
        let token = format!("ghp_{}", "abcdefghijklmnopqrstuvwxyz0123456789");
        let cases = [
            (
                "x sek\u{FE0F}ritvalue123456 y".to_string(),
                secret.to_string(),
            ),
            (
                "x sek\u{200B}ritvalue123456 y".to_string(),
                secret.to_string(),
            ),
            (
                "x sek\u{200D}ritvalue123456 y".to_string(),
                secret.to_string(),
            ),
            (format!("x g\u{FE0F}{} y", &token[1..]), token.clone()),
            ("x sektab\tvalue777 y".to_string(), "sektabvalue777".into()),
            ("x seknl\nvalue888 y".to_string(), "seknlvalue888".into()),
        ];
        for (input, canary) in &cases {
            let safe = r.display_safe(input);
            let Preview::Lines { lines, .. } = r.preview(input) else {
                panic!("lines");
            };
            for out in [safe, lines.join("\n")] {
                assert!(out.contains("[REDACTED:"), "{input:?} -> {out:?}");
                assert_no_fragment(&out, canary, 6);
            }
        }
        // Benign Thai marks and an emoji ZWJ sequence display unchanged.
        let benign = "สวัสดี 👩\u{200D}💻 ok";
        assert_eq!(r.display_safe(benign), benign);
    }

    /// B65 S1 (#1358): a registered VALUE that itself holds a zero-width code point
    /// (Thai marks, an NFD combining mark, VS16, ZWJ) or a separator (`\r\n`, `\t`, `\r`),
    /// split by TAB, CR, U+2028 or U+2029 at every inner char boundary. The folded value
    /// is what the joined form keeps, so no 6-char fragment of it may survive.
    #[test]
    fn folded_values_split_by_separators_leave_no_fragment() {
        let values: [(&str, &str); 7] = [
            ("THAI", "รหัสที่ลับดอกไม้สายฟ้า77"),
            ("NFD", "se\u{301}kritvalue123"),
            ("VS16", "\u{2764}\u{FE0F}lovelypass42"),
            (
                "ZWJ",
                "pw\u{1F468}\u{200D}\u{1F469}\u{200D}\u{1F467}secret9",
            ),
            ("CRLF", "left13\r\nright13"),
            ("TAB", "sektab\tvalue777"),
            ("CR", "sekcr\rvalue999"),
        ];
        let r = SecretRedactor::new(&secrets(&values));
        let seps = ["\t", "\r", "\u{2028}", "\u{2029}"];
        for (name, value) in values {
            let folded: String = value.chars().filter(|c| joined_keeps(*c)).collect();
            assert!(
                folded.chars().count() >= 4,
                "{name} folded too short: {folded:?}"
            );
            for sep in seps {
                for (k, _) in value.char_indices().skip(1) {
                    let input = format!("x {}{sep}{} y", &value[..k], &value[k..]);
                    for out in [
                        r.display_safe(&input),
                        r.one_line_safe(&input),
                        r.redact_separated(&input),
                        r.redact_for_display_json(&input),
                    ] {
                        assert!(out.contains("[REDACTED:"), "{name} {input:?} -> {out:?}");
                        assert_no_fragment(&out, &folded, 6);
                    }
                    let Preview::Lines { lines, .. } = r.preview(&input) else {
                        panic!("lines");
                    };
                    let shown = lines.join("\n");
                    assert!(
                        shown.contains("[REDACTED:"),
                        "{name} {input:?} -> {shown:?}"
                    );
                    assert_no_fragment(&shown, &folded, 6);
                }
            }
        }
    }

    /// B65 review r1 I1: a registered value under 4 chars that folding does NOT change
    /// (`q7z`) is still a known value. A raw tab, newline, escaped newline or U+2028
    /// between its chars must not leak it. The short-fold guard skips only a fold that
    /// CHANGED the value and came out short.
    #[test]
    fn a_short_registered_value_split_by_a_separator_is_masked() {
        let value = "q7z";
        let r = SecretRedactor::new(&secrets(&[("Q", value)]));
        for sep in ["\t", "\n", "\\n", "\u{2028}"] {
            let input = format!("x q{sep}7z y");
            let Preview::Lines { lines, .. } = r.preview(&input) else {
                panic!("lines");
            };
            for out in [
                r.display_safe(&input),
                lines.join("\n"),
                r.one_line_safe(&input),
                r.redact_separated(&input),
                r.redact_for_display_json(&input),
            ] {
                assert!(out.contains("[REDACTED:Q]"), "{input:?} -> {out:?}");
                assert!(
                    !out.contains("q7z") && !out.contains("7z"),
                    "{input:?} -> {out:?}"
                );
            }
        }
    }

    /// B65 S1: a value whose folded form is under 4 chars must not mask unrelated text.
    #[test]
    fn a_short_fold_does_not_mask_unrelated_text() {
        let r = SecretRedactor::new(&secrets(&[("SHORT", "a\u{200B}b\u{FE0F}")]));
        let plain = "abcd efgh unrelated text stays";
        assert_eq!(r.display_safe(plain), plain);
        assert_eq!(r.redact_for_display_json(plain), plain);
        assert_eq!(r.one_line_safe(plain), plain);
        assert_eq!(r.redact_separated(plain), plain);
    }

    /// BUX-3 review r1 I1: a multi-line value whose line break the output spells
    /// differently (CRLF, an escape or a zero-width char before the newline) is masked by
    /// `display_safe` and the preview, as on main.
    #[test]
    fn display_safe_masks_a_value_across_a_respelled_line_break() {
        let r = SecretRedactor::new(&secrets(&[("ML", "seknl\nvalue888")]));
        for brk in ["\r\n", "\u{1b}\n", "\u{200B}\n", "\u{FE0F}\n"] {
            let input = format!("x seknl{brk}value888 y");
            assert_eq!(r.display_safe(&input), "x [REDACTED:ML] y", "{input:?}");
            let Preview::Lines { lines, more } = r.preview(&input) else {
                panic!("lines");
            };
            assert_eq!(lines, ["x [REDACTED:ML] y"], "{input:?}");
            assert_eq!(more, 0);
        }
    }

    /// BUX-3 tester r2: a contiguous value split by a RAW tab, CR, CRLF, VT or FF is masked
    /// by `display_safe`, the preview, `redact_separated` and the one-line label path: the
    /// separator-aware match runs on the raw text, before cleaning folds it into a space.
    #[test]
    fn raw_separator_split_values_are_masked_before_cleaning() {
        let secret = "left13right13";
        let r = SecretRedactor::new(&secrets(&[("R2", secret)]));
        for sep in ["\t", "\r", "\r\n", "\n", "\u{b}", "\u{c}", "\t\r"] {
            let input = format!("x left13{sep}right13 y");
            let Preview::Lines { lines, .. } = r.preview(&input) else {
                panic!("lines");
            };
            for out in [
                r.display_safe(&input),
                lines.join("\n"),
                r.redact_separated(&input),
                r.one_line_safe(&input),
                r.redact_for_display_json(&input),
            ] {
                assert!(out.contains("[REDACTED:R2]"), "{input:?} -> {out:?}");
                assert_no_fragment(&out, secret, 6);
            }
            assert_eq!(lines, ["x [REDACTED:R2] y"], "{input:?}");
        }
        // Text that only looks split (no registered value across it) keeps its line break.
        assert_eq!(r.display_safe("left13\nother"), "left13\nother");
    }

    /// BUX-3 review r1 I2: a value split by a JSON-escaped zero-width character or
    /// separator is masked on every display path: stream-json, `-v` and the preview.
    #[test]
    fn escaped_split_values_are_masked_on_every_path() {
        let secret = "sekritvalue123456";
        let r = SecretRedactor::new(&secrets(&[("BUX_SECRET", secret)]));
        for esc in [
            r"\u200b", r"\u200B", r"\u200d", r"\u00ad", r"\ufe0f", r"\t", r"\r",
            // PR #1353 r7 (I1): an escaped line break, as a raw one is (tester r2).
            r"\n", r"\u000a", r"\u000A", r"\r\n",
        ] {
            let input = format!("x sek{esc}ritvalue123456 y");
            let json = r.redact_for_display_json(&input);
            assert_eq!(json, "x [REDACTED:BUX_SECRET] y", "{input}");
            let safe = r.display_safe(&input);
            assert_eq!(safe, "x [REDACTED:BUX_SECRET] y", "{input}");
            let Preview::Lines { lines, .. } = r.preview(&input) else {
                panic!("lines");
            };
            assert_eq!(lines, ["x [REDACTED:BUX_SECRET] y"], "{input}");
            assert!(r.redact_separated(&input).contains("[REDACTED:"), "{input}");
        }
        // Inside pretty JSON, with a surrogate pair before it; the rest maps back.
        let out = r.redact_for_display_json(r#"{"o": "\uD83D\uDE00 sek\u200britvalue123456\n"}"#);
        assert_eq!(out, r#"{"o": "\uD83D\uDE00 [REDACTED:BUX_SECRET]\n"}"#);
        // No registered value spans the escaped newline: the text stays byte-identical.
        let benign = r"sek\nrit value123456 \r\n sekrit";
        assert_eq!(r.redact_for_display_json(benign), benign);
        assert_eq!(r.display_safe(benign), benign);
    }

    /// B65 S2 (#1352), review r1 I2: the registered VALUE itself holds a zero-width char
    /// (VS16, ZWJ) and a raw zero-width separator splits it. `line_joined_known_spans`
    /// covers this; a second `known_spans_folded` pass on the same text is redundant.
    /// Main (e8df0079) matches values raw, so this leaks there.
    #[test]
    fn json_tool_result_masks_a_raw_zero_width_split_value() {
        let values: [(&str, &str); 2] = [
            ("VS16", "\u{2764}\u{FE0F}lovelypass42"),
            ("ZWJ", "pw\u{1F468}\u{200D}\u{1F469}secret9"),
        ];
        let r = SecretRedactor::new(&secrets(&values));
        for (name, value) in values {
            let folded: String = value.chars().filter(|c| joined_keeps(*c)).collect();
            for sep in ["\u{200B}", "\u{FE0F}", "\u{200D}"] {
                let (k, _) = value.char_indices().nth(2).expect("two chars");
                let output = format!("tool said {}{sep}{} done", &value[..k], &value[k..]);
                let out = r.redact_for_display_json(&output);
                assert!(out.contains("[REDACTED:"), "{name} {output:?} -> {out:?}");
                assert_no_fragment(&out, &folded, 6);
            }
        }
    }

    /// BUX-3 review r3 I1: a value at the end of a line, contiguous or split, keeps the
    /// `\n`, `\r\n` or `\t` after it on every display sink, and the preview counts the
    /// lines after it.
    #[test]
    fn a_masked_value_keeps_the_line_break_after_it() {
        let r = SecretRedactor::new(&secrets(&[("K", "left13right13")]));
        for value in ["left13right13", "left13\tright13", "left13\u{200B}right13"] {
            let input = format!("A={value}\nB=next\nC=3\nD=4\n");
            let safe = "A=[REDACTED:K]\nB=next\nC=3\nD=4";
            assert_eq!(r.display_safe(&input), safe, "{input:?}");
            assert_eq!(
                r.preview(&input),
                Preview::Lines {
                    lines: vec!["A=[REDACTED:K]".into(), "B=next".into(), "C=3".into()],
                    more: 1,
                },
                "{input:?}"
            );
            assert_eq!(r.one_line_safe(&input), "A=[REDACTED:K] B=next C=3 D=4 ");
            assert_eq!(r.redact_separated(&input), format!("{safe}\n"));
            let json = "A=[REDACTED:K]\nB=next\nC=3\nD=4\n";
            assert_eq!(r.redact_for_display_json(&input), json, "{input:?}");

            let input = format!("A={value}\r\nB=next");
            assert_eq!(r.display_safe(&input), "A=[REDACTED:K]\nB=next");
            assert_eq!(r.one_line_safe(&input), "A=[REDACTED:K]  B=next");
            // PR #1353 r10, superset rule: main's `redact_separated` maps a joined-form
            // match's end onto the next kept char, so it masks the CR after the value too.
            assert_eq!(r.redact_separated(&input), "A=[REDACTED:K]\nB=next");
            assert_eq!(
                r.redact_for_display_json(&input),
                "A=[REDACTED:K]\r\nB=next"
            );

            let input = format!("A={value}\tB");
            for out in [r.display_safe(&input), r.one_line_safe(&input)] {
                assert_eq!(out, "A=[REDACTED:K] B", "{input:?}");
            }
            // PR #1353 r10, superset rule: main's `redact_separated` masks the tab too.
            assert_eq!(r.redact_separated(&input), "A=[REDACTED:K]B", "{input:?}");
            assert_eq!(r.redact_for_display_json(&input), "A=[REDACTED:K]\tB");
        }
    }

    /// BUX-3 review r3: across a fixed corpus (a value at the start, middle and end of a
    /// line; contiguous or split; multibyte neighbours), every sink shows exactly what it
    /// shows with a marker spliced in place of the value: no byte outside it is lost.
    #[test]
    fn every_byte_outside_a_marker_survives() {
        let r = SecretRedactor::new(&secrets(&[("K", "left13right13"), ("M", "sekré😀vé😀")]));
        let sinks = |t: &str| {
            [
                ("display_safe", r.display_safe(t)),
                ("preview", format!("{:?}", r.preview(t))),
                ("one_line_safe", r.one_line_safe(t)),
                ("redact_separated", r.redact_separated(t)),
                ("json", r.redact_for_display_json(t)),
            ]
        };
        let mut adjusted = 0;
        for (input, spliced) in survival_corpus() {
            assert_eq!(r.redact_for_display_json(&input), spliced, "{input:?}");
            let mut want = sinks(&spliced);
            // PR #1353 r10, superset rule (the only adjustment): main's `redact_separated`
            // masks a tab or CR between the value and the `\n` that ends its line (its
            // joined-form end maps onto the next kept char), so there `redact_separated`
            // shows what main shows. Every other sink, and every other input, is unchanged.
            let got = sinks(&input);
            if got[3] != want[3] {
                adjusted += 1;
                assert!(
                    input.contains("\r\n") || input.contains("\t\n"),
                    "{input:?}"
                );
                want[3].1 = main_redact_separated(&r, &input);
            }
            assert_eq!(got, want, "{input:?}");
        }
        // Trails "\r\n", "\t\n" and "\r\nB=é": 3 of 13, for each of 4 × 5 × 6 contiguous
        // or raw-split values.
        assert_eq!(adjusted, 360);
    }

    /// The byte-survival corpus: `(input, the input with a marker spliced over the value)`.
    fn survival_corpus() -> Vec<(String, String)> {
        let values = [
            ("left13right13", "[REDACTED:K]"),
            ("left13\tright13", "[REDACTED:K]"),
            ("left13\u{200B}right13", "[REDACTED:K]"),
            ("left13\nright13", "[REDACTED:K]"),
            ("left13\r\nright13", "[REDACTED:K]"),
            ("sekré😀vé😀", "[REDACTED:M]"),
            ("sekré\t😀vé😀", "[REDACTED:M]"),
            ("sekré😀v\u{200B}é😀", "[REDACTED:M]"),
            // PR #1353 r7 (I1): split by a JSON-escaped line break.
            (r"left13\nright13", "[REDACTED:K]"),
            (r"left13\u000aright13", "[REDACTED:K]"),
            (r"left13\r\nright13", "[REDACTED:K]"),
            (r"sekré😀v\né😀", "[REDACTED:M]"),
        ];
        let before = ["", "first\n", "first\r\n", "é\t"];
        let leads = ["", "x ", "é ", "ไทย", "😀"];
        let trails = [
            "",
            " y",
            "é",
            "\n",
            "\r\n",
            "\t",
            "\t\n",
            "\nB=next\nC=3",
            "\r\nB=é",
            "\u{200B}\nz",
            r"\n",
            r"\u000a",
            r"\r\nB=é",
        ];
        let mut out = Vec::new();
        for pre in before {
            for lead in leads {
                for (value, marker) in values {
                    for trail in trails {
                        let input = format!("{pre}{lead}{value}{trail}");
                        out.push((input, format!("{pre}{lead}{marker}{trail}")));
                    }
                }
            }
        }
        out
    }

    /// PR #1353 r10: main's `display_safe` (be86f77b `crates/chela/src/main.rs`), verbatim;
    /// r11: with main's own helpers ([`main_compat`]), so the oracle cannot drift with HEAD.
    fn main_display_safe(redactor: &SecretRedactor, output: &str) -> String {
        let redacted = redactor.redact_for_display(output);
        let lines: Vec<String> = redacted
            .lines()
            .map(main_compat::sanitize_one_line)
            .collect();
        // B11 r2 (N1): redact again what the terminal will show, so a secret re-joined by a
        // stripped character cannot print whole.
        redactor.redact_for_display(&lines.join("\n"))
    }

    /// Main's `redact_separated` (be86f77b `crates/chela/src/main.rs`), verbatim, with main's
    /// own `separator_forms` ([`main_compat`]).
    fn main_redact_separated(redactor: &SecretRedactor, text: &str) -> String {
        let forms = main_compat::separator_forms(text);
        let mut spans = redactor.display_spans(&forms.spaced);
        if forms.joined != forms.spaced {
            for span in redactor.display_spans(&forms.joined) {
                let range = forms.joined_at[span.range.start]..forms.joined_at[span.range.end];
                if !range.is_empty() {
                    spans.push(chela_transport::scrub::Span {
                        range,
                        label: span.label,
                        known: span.known,
                    });
                }
            }
        }
        chela_transport::scrub::replace_spans(&forms.spaced, spans)
    }

    /// `text` as compared: each genuine marker one `■`, every blank, control, format and
    /// zero-width char dropped (they differ between the paths and show nothing).
    fn normalised(text: &str) -> Vec<char> {
        let mut out = Vec::new();
        let mut rest = text;
        while !rest.is_empty() {
            let (lit, marker) = match rest.find(REDACTION_MARKER_PREFIX) {
                Some(at) => match rest[at..].find(']') {
                    Some(end) => (&rest[..at], Some(at + end + 1)),
                    None => (rest, None),
                },
                None => (rest, None),
            };
            out.extend(
                lit.chars()
                    .filter(|c| joined_keeps(*c) && !c.is_whitespace()),
            );
            match marker {
                Some(end) => {
                    out.push('■');
                    rest = &rest[end..];
                }
                None => break,
            }
        }
        out
    }

    /// The runs of `plain` (the unredacted text main shows) that `main_out` masks: its
    /// literal pieces are found in `plain` in order, and what lies under each marker is
    /// masked. An earlier match only shortens a run, so the check stays sound.
    fn main_masked_runs(plain: &str, main_out: &str) -> Vec<Vec<char>> {
        let plain = normalised(plain);
        let main = normalised(main_out);
        let mut runs = Vec::new();
        let (mut pos, mut after_marker) = (0, false);
        for piece in main.split(|c| *c == '■') {
            let at = if piece.is_empty() {
                Some(0)
            } else {
                plain[pos..].windows(piece.len()).position(|w| w == piece)
            };
            let at = at.unwrap_or_else(|| panic!("{piece:?} of {main_out:?} not in {plain:?}"));
            if after_marker && at > 0 {
                runs.push(plain[pos..pos + at].to_vec());
            }
            (pos, after_marker) = (pos + at + piece.len(), true);
        }
        if main.last() == Some(&'■') && pos < plain.len() {
            runs.push(plain[pos..].to_vec());
        }
        runs
    }

    /// The superset rule: no window (8 chars, or the whole run if shorter) of a run main
    /// masks shows in `new_out` unless main's own output shows it too. Returns the number of
    /// windows checked.
    fn assert_superset(
        what: &str,
        input: &str,
        plain: &str,
        main_out: &str,
        new_out: &str,
    ) -> usize {
        let shown = normalised(new_out);
        let main = normalised(main_out);
        let contains = |hay: &[char], w: &[char]| hay.windows(w.len()).any(|h| h == w);
        let mut checked = 0;
        for run in main_masked_runs(plain, main_out) {
            for w in run.windows(run.len().min(8)) {
                checked += 1;
                assert!(
                    !contains(&shown, w) || contains(&main, w),
                    "{what}: {:?} masked by main shows in {new_out:?} (main {main_out:?}, input {input:?})",
                    w.iter().collect::<String>()
                );
            }
        }
        checked
    }

    const PEM_BODY: &str = "MC4CAQAwBQYDK2VwBCIEIP7a0Qy1vXwqfRz3kLm9nB2cD4eF6gH8iJ0kL2mN4oP6";
    const EC_BODY: [&str; 3] = [
        "MHcCAQEEIFakeEcScalarOnlyForTests0123456789abcdefgoAoGCCqGSM49",
        "AwEHoUQDQgAEFakePublicPointOnlyForTests0123456789ABCDEFGHIJKLMN",
        "OPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/==",
    ];
    const OPENSSH_BODY: [&str; 2] = [
        "b3BlbnNzaC1rZXktdjEAAAAABG5vbmUAAAAEbm9uZQAAAAAAAAABAAAAMwAAAAtzc2gtZW",
        "QyNTUxOQAAACBGakePrivateBodyOnlyForTests0123456789abcdefghijklmn==",
    ];
    const PUTTY_PRIVATE: &str = "AAAAIFakePrivateKeyBodyForTestsOnly0123456789abcdefgh";

    /// The keys of the differential corpus, each with the body fragments that must not show.
    fn keys() -> Vec<(String, Vec<&'static str>)> {
        let pem = |kind: &str, body: &[&str]| {
            format!(
                "-----BEGIN {kind}PRIVATE KEY-----\n{}\n-----END {kind}PRIVATE KEY-----\n",
                body.join("\n")
            )
        };
        let putty = format!(
            "PuTTY-User-Key-File-3: ssh-ed25519\nEncryption: none\nComment: eddsa-key-20261211\n\
             Public-Lines: 2\nAAAAC3NzaC1lZDI1NTE5AAAAIFakePublicKeyBodyOnlyForTests00\n\
             AAAAFakeSecondPublicLine\nPrivate-Lines: 1\n{PUTTY_PRIVATE}\n\
             Private-MAC: 0123456789abcdef0123456789abcdef01234567\n"
        );
        vec![
            (pem("", &[PEM_BODY]), vec![PEM_BODY]),
            (pem("EC ", &EC_BODY), EC_BODY.to_vec()),
            (pem("RSA ", &EC_BODY), EC_BODY.to_vec()),
            (pem("OPENSSH ", &OPENSSH_BODY), OPENSSH_BODY.to_vec()),
            (putty, vec![PUTTY_PRIVATE]),
        ]
    }

    /// `text` as a UTF-16LE file reads when decoded as UTF-8 (`cat` of a PowerShell `>`
    /// file): a NUL after every ASCII char, a lossy BOM in front.
    fn utf16le(text: &str, bom: &str) -> String {
        let mut out = bom.to_string();
        for c in text.chars() {
            out.push(c);
            out.push('\0');
        }
        out
    }

    /// `key` with `ins` put into its header (after 7 chars), into its first body line,
    /// or both.
    fn split_key(key: &str, ins: &str, header: bool, body: bool) -> String {
        let mut lines: Vec<String> = key.split('\n').map(str::to_string).collect();
        if header {
            lines[0].insert_str(7, ins);
        }
        if body {
            let line = &mut lines[if key.starts_with("PuTTY") { 7 } else { 1 }];
            line.insert_str(line.len() / 2, ins);
        }
        lines.join("\n")
    }

    /// The differential corpus: keys split by NUL, ZWSP, U+00AD and U+2060 in the header
    /// and the body, UTF-16LE keys and text, multi-line tokens, the existing redactor test
    /// inputs and the byte-survival corpus. Fixed, so the run is deterministic.
    fn differential_corpus() -> Vec<String> {
        let mut corpus = Vec::new();
        for (key, _) in keys() {
            for ins in ["\0", "\u{200B}", "\u{AD}", "\u{2060}"] {
                for (header, body) in [(true, false), (false, true), (true, true)] {
                    let split = split_key(&key, ins, header, body);
                    corpus.push(format!("pre\n{split}post\n"));
                    corpus.push(split.replace('\n', "\r\n"));
                    corpus.push(split);
                }
            }
            for bom in ["", "\u{FEFF}", "\u{FFFD}\u{FFFD}"] {
                corpus.push(utf16le(&key, bom));
                corpus.push(utf16le(&format!("before\r\n{key}after\r\n"), bom));
            }
            corpus.push(key);
        }
        let a36 = "A".repeat(36);
        let aws = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY";
        let jwt = format!("eyJ{0}.eyJ{0}.{0}", "x".repeat(10));
        corpus.extend([
            utf16le(
                "plain UTF-16 text, no secret\r\nsecond line\r\n",
                "\u{FFFD}\u{FFFD}",
            ),
            utf16le(&format!("token ghp_{a36} end\r\n"), ""),
            utf16le("x sekritvalue123456 y\r\nleft13right13\r\n", "\u{FEFF}"),
            format!("ghp_{}\n{}", &a36[..18], &a36[18..]),
            format!("ghp_{}\u{200B}\n{}", &a36[..18], &a36[18..]),
            format!("x {}\n{} y", &jwt[..20], &jwt[20..]),
            format!("Authorization:\nBearer {a36}\n"),
            format!("aws_secret_access_key=\n{aws}\nafter\n"),
            "a\nmulti-line-secret-1\nmulti-line-secret-2\nb\n".into(),
            "x seknl\r\nvalue888 y".into(),
            "x seknl\u{200B}\nvalue888 y".into(),
            "x seknl\0\nvalue888 y".into(),
            "x sek\0ritvalue123456 y".into(),
            "x sek\u{2060}ritvalue123456 y".into(),
            "x sek\u{AD}ritvalue123456 y".into(),
            format!("g\0hp_{a36}"),
            format!("gh\u{200B}p_{a36}\nnext"),
            format!("sk-ant-\u{2060}{a36}"),
        ]);
        corpus.extend(existing_inputs());
        corpus.extend(survival_corpus().into_iter().map(|(input, _)| input));
        corpus.extend(width0_split_corpus());
        corpus.extend(union_pins());
        // B65 S1 (#1358): registered values that themselves hold a zero-width char or a
        // separator, split at every inner boundary, so the differential run covers the fold.
        corpus.extend(folded_value_corpus());
        corpus
    }

    /// B65 S1: the values of `folded_values_split_by_separators_leave_no_fragment`.
    fn folded_value_corpus() -> Vec<String> {
        let values = [
            "รหัสที่ลับดอกไม้สายฟ้า77",
            "se\u{301}kritvalue123",
            "\u{2764}\u{FE0F}lovelypass42",
            "pw\u{1F468}\u{200D}\u{1F469}\u{200D}\u{1F467}secret9",
            "left13\r\nright13",
            "sektab\tvalue777",
            "sekcr\rvalue999",
        ];
        let mut out = Vec::new();
        for value in values {
            for sep in ["\t", "\r", "\u{2028}", "\u{2029}"] {
                for (k, _) in value.char_indices().skip(1) {
                    out.push(format!("x {}{sep}{} y", &value[..k], &value[k..]));
                }
            }
        }
        out
    }

    /// PR #1353 r11 (I1): known values holding a zero-width char (a combining mark, VS16, a
    /// ZWJ emoji, Thai marks), each split by a TAB, CR, U+2028 or U+2029 at every char
    /// boundary inside it. Main's joined form keeps the zero-width char; a BUX-3 one drops it.
    const WIDTH0_VALUES: [(&str, &str); 4] = [
        ("NFD", "se\u{301}kritvalue123"),
        ("VS16", "\u{2764}\u{FE0F}lovelypass42"),
        (
            "ZWJ",
            "pw\u{1F468}\u{200D}\u{1F469}\u{200D}\u{1F467}secret9",
        ),
        ("THAI", "ที่ลับpass77"),
    ];

    fn width0_split_corpus() -> Vec<String> {
        let mut out = Vec::new();
        for (_, value) in WIDTH0_VALUES {
            for sep in ["\t", "\r", "\u{2028}", "\u{2029}"] {
                for (k, _) in value.char_indices().skip(1) {
                    out.push(format!("cmd {}{sep}{} end", &value[..k], &value[k..]));
                }
            }
        }
        out.push("cmd a\u{301}password=\thunter2secretXYZ end".into());
        out
    }

    /// PR #1353 r11 (S1): inputs only one union masks as main does, so the differential
    /// test fails when that union is removed. `redact_separated`: the I1 inputs above.
    /// `one_line_safe` (main `label_safe`): a raw-text match of `L_C` breaks `K_C`, which
    /// main's cleaned line holds whole. `one_line_safe` (main `display_label`): a raw match
    /// of `L_D` breaks a token main's visible line (no U+0301) holds whole.
    fn union_pins() -> Vec<String> {
        vec![
            "x la\u{301}belvalue123\u{200B}456\u{200B}tailpart y".into(),
            format!("watch ghp_{}\u{301}{} done", "A".repeat(10), "B".repeat(16)),
        ]
    }

    /// The inputs of the other redactor tests in this module.
    fn existing_inputs() -> Vec<String> {
        let a36 = "A".repeat(36);
        let v = "Q".repeat(40);
        let body = "MHcCAQEEI".to_string() + &"b".repeat(40);
        let token = format!("ghp_{}", "abcdefghijklmnopqrstuvwxyz0123456789");
        let mut out: Vec<String> = vec![
            format!("x ghp_{} y", "J".repeat(36)),
            "solo ghp_JJ".into(),
            format!(r#"{{"x-api-key":"{v}"}}"#),
            format!("{{'X-Api-Key': '{v}'}}"),
            format!(r#"{{"private-token": "{v}"}}"#),
            format!(r#"headers={{"Authorization": "token {v}"}}"#),
            format!(r#"authorization="{v}""#),
            format!(r#"Authorization : "{v}""#),
            format!("git said: token {v}"),
            format!("pre\n-----BEGIN RSA PRIVATE KEY-----\n{body}\n{body}\n-----END RSA PRIVATE KEY-----\npost"),
            format!(r#"PRIVATE_KEY="-----BEGIN EC PRIVATE KEY-----\n{body}\n"#),
            format!("-----BEGIN PGP PRIVATE KEY BLOCK-----\n\n{body}\n-----END PGP PRIVATE KEY BLOCK----- tail"),
            format!("tok ghp_{a36} x"),
            format!("eeeghp_{a36}"),
            format!("github_pat_{a36}_{a36}"),
            format!("glpat-{}", "b".repeat(20)),
            format!("key sk-ant-{a36}."),
            format!("xoxb-{}", "1".repeat(12)),
            "AKIAABCDEFGHIJKLMNOP".into(),
            format!("-H \"Authorization: Bearer {a36}\" next"),
            format!("got bearer {a36} back"),
            "-----BEGIN RSA PRIVATE KEY-----".into(),
            format!("push ghp_{} with hunter2pw", "Z".repeat(36)),
            format!("https://x-access-token:{}@github.com/o/r", "b".repeat(24)),
            format!("fatal: https://{}@github.com/o/r", "t".repeat(40)),
            "postgres://user:pass@localhost/db".into(),
            r#"{"stdout": "x a\"b-sekq y"}"#.into(),
            r#"{"stdout": "x sektab\tvalue777 y"}"#.into(),
            r#"{"stdout": "x \u0073ekritvalue123456 y"}"#.into(),
            r#"{"o": "\uD83D\uDE00 sek\u200britvalue123456\n"}"#.into(),
            r"sek\nrit value123456 \r\n sekrit".into(),
            "l1\nl2\nkey sekrit\nvalue888 end\nl5".into(),
            "x sek\u{FE0F}ritvalue123456 y".into(),
            format!("x g\u{FE0F}{} y", &token[1..]),
            "สวัสดี 👩\u{200D}💻 ok".into(),
            "left13\nother".into(),
        ];
        for line in [
            "tool `x` is not enabled",
            "invalid token",
            "Authorization required",
            "import sk-learn as skl",
            "https://github.com/o/r.git",
            "สวัสดีครับ — em dash",
        ] {
            out.push(line.into());
        }
        for sep in ["\t", "\r", "\r\n", "\n", "\u{b}", "\u{c}", "\t\r"] {
            out.push(format!("x left13{sep}right13 y"));
        }
        for esc in [
            r"\u200b", r"\u00ad", r"\ufe0f", r"\t", r"\n", r"\u000a", r"\r\n",
        ] {
            out.push(format!("x sek{esc}ritvalue123456 y"));
        }
        out
    }

    /// PR #1353 r10 (I1), the superset rule: across the fixed differential corpus, with an
    /// empty redactor and with known values loaded, no char main's algorithm masks shows in
    /// `display_safe`, the preview, `one_line_safe` (main's `label_safe` and `display_label`),
    /// `redact_separated` or `redact_for_display_json` (main's `redact_for_display`).
    #[test]
    fn display_paths_mask_everything_main_masks() {
        let known = secrets(&[
            ("K", "left13right13"),
            ("M", "sekré😀vé😀"),
            ("BUX_SECRET", "sekritvalue123456"),
            ("ML", "seknl\nvalue888"),
            ("ML2", "multi-line-secret-1\nmulti-line-secret-2"),
            ("BUX_TAB", "sektab\tvalue777"),
            ("DB", "hunter2pw"),
            ("NFD", WIDTH0_VALUES[0].1),
            ("VS16", WIDTH0_VALUES[1].1),
            ("ZWJ", WIDTH0_VALUES[2].1),
            ("THAI", WIDTH0_VALUES[3].1),
            ("K_C", "la\u{301}belvalue123456"),
            ("L_C", "456\u{200B}tailpart"),
            ("L_D", "\u{301}BBBB"),
        ]);
        // r11: 51 inner boundaries x 4 separators, plus a credential shape.
        assert_eq!(width0_split_corpus().len(), 205);
        let corpus = differential_corpus();
        let (mut inputs, mut windows) = (0, 0);
        for r in [
            SecretRedactor::new(&HashMap::new()),
            SecretRedactor::new(&known),
        ] {
            for input in &corpus {
                inputs += 1;
                let plain_lines = |t: &str| {
                    t.lines()
                        .map(main_compat::sanitize_one_line)
                        .collect::<Vec<_>>()
                        .join("\n")
                };
                let main = main_display_safe(&r, input);
                let plain = plain_lines(input);
                let Preview::Lines { lines, .. } = r.preview(input) else {
                    panic!("lines");
                };
                windows +=
                    assert_superset("display_safe", input, &plain, &main, &r.display_safe(input));
                windows += assert_superset("preview", input, &plain, &main, &lines.join("\n"));
                let one_line = r.one_line_safe(input);
                let clean = main_compat::sanitize_one_line(input);
                let main_label = main_display_safe(&r, &clean);
                windows += assert_superset("label_safe", input, &clean, &main_label, &one_line);
                let visible = main_compat::visible_one_line(input);
                let main_bg = r.redact_for_display(&visible);
                windows += assert_superset("display_label", input, &visible, &main_bg, &one_line);
                let spaced = main_compat::separator_forms(input).spaced;
                let main_sep = main_redact_separated(&r, input);
                let sep = r.redact_separated(input);
                windows += assert_superset("redact_separated", input, &spaced, &main_sep, &sep);
                let main_raw = r.redact_for_display(input);
                let json = r.redact_for_display_json(input);
                windows += assert_superset("json", input, input, &main_raw, &json);
            }
        }
        assert!(
            inputs > 1000 && windows > 10_000,
            "{inputs} inputs, {windows} windows"
        );
    }

    /// PR #1353 r11: across the differential corpus, [`aligned_at`] maps every output char of
    /// main's helpers onto a char of the input it equals or folds from (never past the end).
    #[test]
    fn aligned_at_maps_every_main_helper_char_onto_its_source() {
        let mut checked = 0;
        for input in differential_corpus() {
            let forms = main_compat::separator_forms(&input);
            for shown in [
                main_compat::sanitize_one_line(&input),
                main_compat::visible_one_line(&input),
                forms.spaced,
            ] {
                let at = aligned_at(&input, &shown);
                for (i, c) in shown.char_indices() {
                    let source = input[at[i]..].chars().next();
                    let folds =
                        matches!(source, Some('\n' | '\t' | '\r' | '\u{2028}' | '\u{2029}'));
                    assert!(source == Some(c) || (c == ' ' && folds), "{input:?} {i}");
                    checked += 1;
                }
            }
        }
        assert!(checked > 300_000, "{checked}");
    }

    /// chela#1357: a helper output that does not align must mask the unmatched remainder
    /// (fail closed), not drop the span. The seam is [`spans_from_aligned`].
    #[test]
    fn alignment_mismatch_masks_the_remainder() {
        let text = "keep SECRETVALUE tail";
        let shown = "keep ???";
        let _allow = AllowAlignMismatch::enter();
        let out = replace_spans(text, spans_from_aligned(text, shown, Vec::new()));
        assert!(!out.contains("SECRETVALUE"), "{out}");
        assert!(out.starts_with("keep "), "{out}");
        assert!(out.contains("[REDACTED:"), "{out}");
    }

    /// chela#1371 r2 S1: `char_end_at` (the seam `main_display_spans`'s aligned-failure path
    /// uses) must not panic when the line's last byte is inside a multibyte char; the end is
    /// the boundary after that char.
    #[test]
    fn char_end_at_stays_on_a_char_boundary() {
        for c in ['é', '€', '😀'] {
            let text = format!("keep the {c}");
            // The last byte of `text` is a continuation byte for every multibyte `c`.
            for last in text.len() - c.len_utf8()..text.len() {
                assert!(!text.is_char_boundary(last) || last == text.len() - c.len_utf8());
                let end = char_end_at(&text, last);
                assert_eq!(end, text.len(), "{c:?} last {last}");
                assert!(text.is_char_boundary(end));
            }
            // A boundary index is returned unchanged in the middle of the text.
            assert_eq!(char_end_at(&text, 0), 'k'.len_utf8());
            // Past the end clamps, never panics.
            assert_eq!(char_end_at(&text, text.len()), text.len());
        }
    }

    /// Suppresses the alignment `debug_assert` so a test can observe the fail-closed span.
    struct AllowAlignMismatch;
    impl AllowAlignMismatch {
        fn enter() -> Self {
            ALIGN_MISMATCH_OK.with(|flag| flag.set(true));
            Self
        }
    }
    impl Drop for AllowAlignMismatch {
        fn drop(&mut self) {
            ALIGN_MISMATCH_OK.with(|flag| flag.set(false));
        }
    }

    /// PR #1353 r10 (I1): a PEM or PuTTY key whose header a NUL (a UTF-16LE file) or a ZWSP
    /// splits shows as exactly one marker on `display_safe` and the preview, with no body
    /// line and no END line, as on main.
    #[test]
    fn split_header_keys_show_one_marker_and_no_body() {
        let r = SecretRedactor::new(&HashMap::new());
        for (key, body) in keys() {
            let end = key.lines().last().unwrap_or_default().to_string();
            let cases = [
                utf16le(&key, ""),
                utf16le(&key, "\u{FFFD}\u{FFFD}"),
                split_key(&key, "\u{200B}", true, false),
                split_key(&key, "\u{200B}", true, true),
                split_key(&key, "\0", true, false),
            ];
            for input in cases {
                let Preview::Lines { lines, more } = r.preview(&input) else {
                    panic!("lines");
                };
                let safe = r.display_safe(&input);
                // A lossy UTF-16 BOM stays in front of the marker.
                let lead = if input.starts_with('\u{FFFD}') {
                    "\u{FFFD}\u{FFFD}"
                } else {
                    ""
                };
                let want = format!("{lead}[REDACTED:private-key]");
                assert_eq!(lines, [want], "{input:?} -> {safe:?}");
                assert_eq!(more, 0, "{input:?}");
                assert_eq!(safe.matches(REDACTION_MARKER_PREFIX).count(), 1, "{safe:?}");
                for out in [&safe, &lines.join("\n")] {
                    for fragment in body.iter().chain([&end.as_str()]) {
                        assert_no_fragment(out, fragment, 8);
                    }
                }
            }
        }
    }

    /// chela#386: a known value cut by a line break (or a separator) is found as a held tail.
    #[test]
    fn folded_overlap_start_finds_a_value_cut_by_a_line_break() {
        let r = SecretRedactor::new(&secrets(&[("K", "Zq9-known-secret-value-4417")]));
        assert_eq!(r.folded_overlap_start("a\nZq9-kn"), Some(2));
        assert_eq!(
            r.folded_overlap_start("a\nZq9-known-secret-value-4417"),
            None
        );
        assert_eq!(r.folded_overlap_start("nothing here\n"), None);
    }

    // ---- chela#404: the guard also cuts a cut credential opener -----------------------------

    #[test]
    fn guard_cuts_a_partial_credential_opener_with_a_known_secret_loaded() {
        let r = SecretRedactor::new(&HashMap::from([(
            "DEPLOY".to_string(),
            "zz-deploy-secret-value-0123".to_string(),
        )]));
        let partial = "built ok\nusing ghp_abcdefghij";
        let cut = r.redact_with_incomplete_guard(partial, true);
        assert_eq!(cut, format!("built ok\nusing \n{INCOMPLETE_GUARD_NOTICE}"));
        // Complete capture: nothing is cut.
        assert_eq!(r.redact_with_incomplete_guard(partial, false), partial);
        // The earlier of the two tails wins.
        let both = "ghp_abcdefghij zz-deploy-se";
        let cut = r.redact_with_incomplete_guard(both, true);
        assert_eq!(cut, format!("ghp_abcdefghij \n{INCOMPLETE_GUARD_NOTICE}"));
    }

    #[test]
    fn credential_guard_without_a_secret_cuts_only_an_opener_tail() {
        let cut = SecretRedactor::incomplete_credential_guard("ok\nkey sk-ant-ab");
        assert_eq!(cut, format!("ok\nkey \n{INCOMPLETE_GUARD_NOTICE}"));
        let plain = "no credential here, ends mid word wor";
        assert_eq!(SecretRedactor::incomplete_credential_guard(plain), plain);
    }

    // ---- chela#436 (#52 ANSI/TAB splits): the terminal-folded form ---------------------------

    const J18: &str = "JJJJJJJJJJJJJJJJJJ";
    const K20: &str = "KKKKKKKKKKKKKKKKKKKK";

    /// Every display sink's output for `text`.
    fn all_sinks(r: &SecretRedactor, text: &str) -> [(&'static str, String); 5] {
        [
            ("redact_for_display", r.redact_for_display(text)),
            ("redact_for_display_json", r.redact_for_display_json(text)),
            ("display_safe", r.display_safe(text)),
            ("one_line_safe", r.one_line_safe(text)),
            ("redact_separated", r.redact_separated(text)),
        ]
    }

    /// `out` with every `[REDACTED:…]` marker and every terminal sequence or invisible char
    /// removed: what a reader can still piece together.
    fn shown_bare(out: &str) -> String {
        let mut bare = String::new();
        let mut rest = out;
        while let Some(i) = rest.find("[REDACTED:") {
            bare.push_str(&rest[..i]);
            rest = rest[i..].find(']').map_or("", |j| &rest[i + j + 1..]);
        }
        bare.push_str(rest);
        let f = folded_form(&bare, true, false, false);
        f.text
    }

    /// No run of 6 consecutive chars of `body` is shown by any sink for `text`.
    fn assert_hidden_everywhere(r: &SecretRedactor, text: &str, body: &str) {
        let chars: Vec<char> = body.chars().collect();
        for (name, out) in all_sinks(r, text) {
            let seen = shown_bare(&out);
            for w in chars.windows(6) {
                let frag: String = w.iter().collect();
                assert!(
                    !seen.contains(&frag),
                    "{name} {text:?}: {frag:?} in {out:?}"
                );
            }
        }
    }

    fn split_token(sep: &str) -> String {
        format!("ghp_{J18}{sep}{K20}")
    }

    /// B1, B2: a CSI sequence (colour, cursor, erase) inside a token is masked in every sink,
    /// and the mask covers the sequence.
    #[test]
    fn esc_csi_split_masked_in_every_sink() {
        let r = SecretRedactor::new(&HashMap::new());
        for sep in [
            "\u{1b}[0m",
            "\u{1b}[31m",
            "\u{1b}[1;31m",
            "\u{1b}[38;5;196m",
            "\u{1b}[38;2;1;2;3m",
            "\u{1b}[K",
            "\u{1b}[2C",
            "\u{1b}[2J",
        ] {
            let text = format!("see {} ok", split_token(sep));
            assert_hidden_everywhere(&r, &text, &format!("{J18}{K20}"));
            assert_eq!(
                r.redact_for_display(&text),
                "see [REDACTED:github-token] ok"
            );
        }
    }

    /// B3, B4: OSC-8 (BEL or ST end) and DCS / APC / PM / SOS strings inside a token.
    #[test]
    fn esc_osc_dcs_apc_split_masked() {
        let r = SecretRedactor::new(&HashMap::new());
        for sep in [
            "\u{1b}]8;;https://x.test/a\u{7}",
            "\u{1b}]8;;https://x.test/a\u{1b}\\",
            "\u{1b}]0;title\u{9c}",
            "\u{1b}Pq#0;2;0;0;0\u{1b}\\",
            "\u{1b}_apc body\u{1b}\\",
            "\u{1b}^pm body\u{1b}\\",
            "\u{1b}Xsos body\u{1b}\\",
        ] {
            let text = split_token(sep);
            assert_hidden_everywhere(&r, &text, &format!("{J18}{K20}"));
            assert_eq!(r.redact_for_display(&text), "[REDACTED:github-token]");
        }
    }

    /// B5: C1 introducers whose parameters hold `;`.
    #[test]
    fn esc_c1_params_split_masked() {
        let r = SecretRedactor::new(&HashMap::new());
        for sep in [
            "\u{9b}38;5;196m",
            "\u{9b}1;31m",
            "\u{9d}8;;https://x.test\u{7}",
            "\u{90}q;1\u{9c}",
        ] {
            assert_hidden_everywhere(&r, &split_token(sep), &format!("{J18}{K20}"));
        }
    }

    /// B6: the JSON-escaped spellings of ESC and a line break, on the JSON sinks.
    #[test]
    fn json_escaped_esc_and_lf_split_masked() {
        let r = SecretRedactor::new(&HashMap::new());
        for sep in [
            "\\u001b[0m",
            "\\u001B[38;5;196m",
            "\\n",
            "\\r\\n",
            "\\u001b]8;;h\\u0007",
        ] {
            let text = format!("{{\"out\":\"{}\"}}", split_token(sep));
            for (name, out) in [
                ("json", r.redact_for_display_json(&text)),
                ("display_safe", r.display_safe(&text)),
                ("one_line_safe", r.one_line_safe(&text)),
                ("redact_separated", r.redact_separated(&text)),
            ] {
                assert!(
                    !out.contains("JJJJJJ") && !out.contains("KKKKKK"),
                    "{name} {out:?}"
                );
            }
        }
    }

    /// B7, B10: several sequences in a row, a sequence with BEL and ZWSP, and a sequence, a
    /// line break and a sequence.
    #[test]
    fn esc_mixed_sequences_and_invisibles_masked() {
        let r = SecretRedactor::new(&HashMap::new());
        for sep in [
            "\u{1b}[0m\u{1b}[31m\u{1b}[1m",
            "\u{1b}[0m\u{7}\u{200b}",
            "\u{200b}\u{1b}]8;;h\u{7}\u{7}",
            "\u{1b}[0m\n\u{1b}[0m",
            "\u{1b}[0m\r\n\u{1b}[32m",
            "\u{7}",
            "\u{200b}",
        ] {
            assert_hidden_everywhere(&r, &split_token(sep), &format!("{J18}{K20}"));
        }
    }

    /// B8: unterminated sequences, a lone ESC and an ESC inside a marker: no panic, no
    /// over-mask, and linear time on 1e5 introducers.
    #[test]
    fn esc_unterminated_and_lone_are_linear_and_safe() {
        let r = SecretRedactor::new(&HashMap::new());
        for text in [
            "plain \u{1b}[",
            "plain \u{1b}]8;;never ends",
            "plain \u{1b}Pq never ends",
            "plain \u{1b}",
            "\u{1b}",
            "\u{9b}",
            "[REDACTED:github-\u{1b}[0mtoken]",
            "ok \u{1b}[31mred",
        ] {
            for (name, out) in all_sinks(&r, text) {
                let main = only_rules(Only::Main, || match name {
                    "redact_for_display" => r.redact_for_display(text),
                    "redact_for_display_json" => r.redact_for_display_json(text),
                    "display_safe" => r.display_safe(text),
                    "one_line_safe" => r.one_line_safe(text),
                    _ => r.redact_separated(text),
                });
                assert_eq!(out, main, "{name} {text:?}");
            }
        }
        // An unterminated OSC keeps the text after its introducer: a token there is found.
        let open = format!("\u{1b}]8;;ghp_{J18}{K20}");
        assert!(!r.redact_for_display(&open).contains(K20));
        // chela#164: judged by the one shared `scales_linearly`: 10x the input must cost
        // under 40x the time (quadratic is ~100x).
        for intro in ["\u{1b}]a", "\u{1b}Pa", "\u{9d}a"] {
            let once = |n: usize| {
                let text = intro.repeat(n) + "x";
                let start = std::time::Instant::now();
                let _ = r.redact_for_display(&text);
                start.elapsed()
            };
            let result = crate::scale_budget::scales_linearly(once, 10_000, 100_000, 40);
            assert!(result.is_ok(), "{intro:?}: {result:?}");
        }
    }

    /// B9: LF, CRLF, CR, TAB between two parts of an incomplete token, every sink.
    #[test]
    fn line_break_split_credential_masked() {
        let r = SecretRedactor::new(&HashMap::new());
        for sep in ["\n", "\r\n", "\r", "\t", "\n\n", "\u{2028}"] {
            assert_hidden_everywhere(&r, &split_token(sep), &format!("{J18}{K20}"));
            let glued = format!("id=Xghp_{J18}{sep}{K20}");
            assert!(
                !r.redact_for_display(&glued).contains("KKKKKK"),
                "{glued:?}"
            );
        }
        let gl = format!("glpat-{}\n{}", "a".repeat(10), "b".repeat(12));
        assert_eq!(r.redact_for_display(&gl), "[REDACTED:gitlab-token]");
    }

    /// B11 (S1c): a complete token, a line break and an unrelated word: the break and the
    /// word stay. The pinned residual (D2-A): a complete left part does not join its tail.
    #[test]
    fn complete_credential_then_line_break_keeps_next_line() {
        let r = SecretRedactor::new(&HashMap::new());
        let tok = format!("ghp_{}", "M".repeat(36));
        for sep in ["\n", "\r\n", "\t", "\0", "\u{200b}"] {
            let text = format!("{tok}{sep}hello");
            let out = r.redact_for_display(&text);
            assert_eq!(out, format!("[REDACTED:github-token]{sep}hello"), "{sep:?}");
        }
        let residual = format!("{tok}\nTAILPART");
        assert!(r.display_safe(&residual).ends_with("\nTAILPART"));
        // A colour sequence is not a gap on screen: the word glued after it goes too.
        let glued = format!("{tok}\u{1b}[0mhello");
        assert_eq!(r.redact_for_display(&glued), "[REDACTED:github-token]");
    }

    /// B12 (S1a): an ordinary coloured log line is byte-identical to main's in every sink.
    #[test]
    fn colourful_log_line_unchanged() {
        let r = SecretRedactor::new(&HashMap::new());
        for text in [
            "\u{1b}[31mERROR\u{1b}[0m build failed",
            "\u{1b}[1;32m✓\u{1b}[0m 12 passed\n\u{1b}[33mwarn\u{1b}[0m: gh\nsk\n",
            "\u{1b}]8;;https://docs.test\u{7}docs\u{1b}]8;;\u{7} here",
        ] {
            for (name, out) in all_sinks(&r, text) {
                let main = only_rules(Only::Main, || match name {
                    "redact_for_display" => r.redact_for_display(text),
                    "redact_for_display_json" => r.redact_for_display_json(text),
                    "display_safe" => r.display_safe(text),
                    "one_line_safe" => r.one_line_safe(text),
                    _ => r.redact_separated(text),
                });
                assert_eq!(out, main, "{name} {text:?}");
            }
        }
        assert_eq!(
            r.redact_for_display("\u{1b}[31mERROR\u{1b}[0m build failed"),
            "\u{1b}[31mERROR\u{1b}[0m build failed"
        );
    }

    /// B13: a visible separator inside a token is a visible gap and is not joined.
    #[test]
    fn visible_separator_is_not_joined() {
        let r = SecretRedactor::new(&HashMap::new());
        for sep in [" ", "\u{a0}", "\u{3000}", "\u{2003}"] {
            let text = split_token(sep);
            assert_eq!(r.redact_for_display(&text), text, "{sep:?}");
        }
    }

    /// B14, B15: wide text around a token survives byte for byte; wide chars between the
    /// halves are visible text, so the halves are not one token.
    #[test]
    fn wide_text_around_credential_survives() {
        let r = SecretRedactor::new(&HashMap::new());
        let text = format!("日本語👨\u{200d}💻{}ไทย", split_token("\u{1b}[0m"));
        for (name, out) in all_sinks(&r, &text) {
            assert!(out.starts_with("日本語👨"), "{name} {out:?}");
            assert!(out.ends_with("ไทย"), "{name} {out:?}");
            assert!(
                !out.contains("JJJJJJ") && !out.contains("KKKKKK"),
                "{name} {out:?}"
            );
        }
        let apart = split_token("日本語");
        assert_eq!(r.redact_for_display(&apart), apart);
    }

    /// B16: a registered value split by CSI, LF or TAB.
    #[test]
    fn known_value_split_by_csi_lf_tab_masked() {
        let r = SecretRedactor::new(&secrets(&[("DB", "q7Zx9Wv2Lm4Pt8")]));
        for sep in [
            "\u{1b}[0m",
            "\u{1b}[38;5;1m",
            "\n",
            "\t",
            "\u{1b}]8;;h\u{7}",
        ] {
            let text = format!("pw q7Zx9W{sep}v2Lm4Pt8 end");
            for (name, out) in all_sinks(&r, &text) {
                assert!(out.contains("[REDACTED:"), "{name} {sep:?} {out:?}");
                assert!(
                    !out.contains("q7Zx9W") && !out.contains("v2Lm4P"),
                    "{name} {out:?}"
                );
            }
            assert_eq!(r.redact_for_display(&text), "pw [REDACTED:DB] end");
        }
    }

    /// B18, B19: a streamed line that ends in a credential opener is held until the next line.
    #[test]
    fn streaming_holds_credential_opener_line() {
        let mut sr = StreamingRedactor::new(SecretRedactor::new(&HashMap::new()));
        assert_eq!(sr.push(&format!("ghp_{J18}\n")), None);
        let out =
            sr.push(&format!("{K20}\n")).unwrap_or_default() + &sr.finish().unwrap_or_default();
        assert_eq!(out, "[REDACTED:github-token]\n");
        let mut sr = StreamingRedactor::new(SecretRedactor::new(&HashMap::new()));
        let first = sr.push(&format!("normal line\nkey ghp_{J18}\u{1b}[0m\n"));
        assert_eq!(first.as_deref(), Some("normal line\n"));
        let rest = sr.push(&format!("{K20} done\n")).unwrap_or_default();
        assert_eq!(rest, "key [REDACTED:github-token] done\n");
        assert!(!sr.latched());
        // A token joined over three lines, the last of which ends in an opener prefix.
        let mut sr = StreamingRedactor::new(SecretRedactor::new(&HashMap::new()));
        let mut out = String::new();
        for piece in [
            "github_pat_VAF9fXT\n",
            "H9e9KjVa2D\u{1b}[0m\n",
            "uE84rq git\n",
            "end\n",
        ] {
            out.extend(sr.push(piece));
        }
        assert!(!sr.latched(), "{out:?}");
        out.extend(sr.finish());
        assert_eq!(out, "[REDACTED:github-token] git\nend\n");
    }

    fn fold_corpus() -> Vec<String> {
        let mut out = Vec::new();
        for sep in [
            "\u{1b}[0m",
            "\u{1b}]8;;h\u{7}",
            "\u{9b}1;31m",
            "\n",
            "\r\n",
            "\t",
            "\u{7}",
        ] {
            out.push(split_token(sep));
            out.push(format!("a {} b\nnext", split_token(sep)));
            out.push(format!(
                "{{\"o\":\"x {}\"}}",
                split_token(&sep.replace('\n', "\\n"))
            ));
        }
        out
    }

    /// B22: every sink is a fixed point on the fold corpus.
    #[test]
    fn sinks_are_idempotent_on_the_new_corpus() {
        let r = SecretRedactor::new(&secrets(&[("DB", "q7Zx9Wv2Lm4Pt8")]));
        for text in fold_corpus() {
            for (name, once) in all_sinks(&r, &text) {
                let twice = all_sinks(&r, &once)
                    .into_iter()
                    .find(|(n, _)| *n == name)
                    .map(|(_, o)| o);
                assert_eq!(twice.as_deref(), Some(once.as_str()), "{name} {text:?}");
                // The raw sink shows a JSON escape as the text it is (a visible `\n`).
                if name != "redact_for_display" || !text.contains('\\') {
                    assert!(
                        !once.contains("JJJJJJ") && !once.contains("KKKKKK"),
                        "{name} {once:?}"
                    );
                }
            }
        }
    }

    /// #436 superset check, seeded: tokens of several shapes split at a random point by
    /// random terminal sequences, invisibles and breaks, in random coloured text. No sink
    /// shows 6 chars of a token body, and each still hides all main's rules hide. Benign
    /// coloured text from the same parts comes out exactly as main's rules leave it.
    #[test]
    fn fold_hides_split_tokens_on_seeded_random_text() {
        let r = SecretRedactor::new(&secrets(&[("DB", "q7Zx9Wv2Lm4Pt8")]));
        let seps = [
            "\u{1b}[0m",
            "\u{1b}[1;31m",
            "\u{1b}[38;5;196m",
            "\u{1b}[K",
            "\u{1b}]8;;h\u{7}",
            "\u{1b}]8;;h\u{1b}\\",
            "\u{1b}_x\u{1b}\\",
            "\u{9b}38;5;1m",
            "\u{7}",
            "\u{200b}",
            "\u{feff}",
            "\n",
            "\r\n",
            "\r",
            "\t",
            "\u{1b}[0m\n\u{1b}[0m",
        ];
        let words = [
            "build",
            "ok",
            "\u{1b}[31mERROR\u{1b}[0m",
            "\u{1b}[1m",
            "\u{1b}[0m",
            " ",
            "\n",
            "日本",
            "x=1",
            ":",
            "gh",
            "sk",
            "\t",
            "\u{1b}]8;;u\u{7}link\u{1b}]8;;\u{7}",
            "ไทย",
            "done.",
        ];
        let openers = ["ghp_", "github_pat_", "glpat-", "sk-", "xoxb-", "AKIA"];
        for seed in 1..=12u64 {
            let mut x = 0x9e37_79b9_7f4a_7c15u64 ^ seed.wrapping_mul(0x2545_f491_4f6c_dd1d);
            let mut next = move |n: usize| {
                x ^= x << 13;
                x ^= x >> 7;
                x ^= x << 17;
                (x % n as u64) as usize
            };
            for _ in 0..60 {
                let opener = openers[next(openers.len())];
                let alphabet: Vec<char> = if opener == "AKIA" {
                    "ABCDEFGHJKLMNPQRSTUVWXYZ2345679".chars().collect()
                } else {
                    "abcdefghjkmnpqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ2345679"
                        .chars()
                        .collect()
                };
                let len = if opener == "AKIA" { 16 } else { 24 + next(12) };
                let body: String = (0..len).map(|_| alphabet[next(alphabet.len())]).collect();
                let cut = 1 + next(len - 1);
                let mut text = String::new();
                for _ in 0..next(4) {
                    text.push_str(words[next(words.len())]);
                }
                if next(2) == 0 {
                    text.push(' ');
                }
                let sep = seps[next(seps.len())];
                text.push_str(&format!("{opener}{}{sep}{}", &body[..cut], &body[cut..]));
                if next(2) == 0 {
                    text.push(' ');
                }
                for _ in 0..next(4) {
                    text.push_str(words[next(words.len())]);
                }
                // A left part that already matches whole keeps its tail apart across a break
                // or an invisible char (the pinned D2-A residual): only that tail may show.
                // AWS key ids are exactly 16 after the opener.
                let gap = sep.contains(['\n', '\r']) || !sep.starts_with(['\u{1b}', '\u{9b}']);
                let complete =
                    pattern_scrub(&format!("{opener}{}", &body[..cut])).contains("[REDACTED");
                let hidden = match () {
                    _ if opener == "AKIA" => "",
                    _ if gap && complete => &body[..cut],
                    _ => body.as_str(),
                };
                assert_hidden_everywhere(&r, &text, hidden);
                let benign: String = (0..1 + next(8)).map(|_| words[next(words.len())]).collect();
                for (name, out) in all_sinks(&r, &benign) {
                    let main = only_rules(Only::Main, || match name {
                        "redact_for_display" => r.redact_for_display(&benign),
                        "redact_for_display_json" => r.redact_for_display_json(&benign),
                        "display_safe" => r.display_safe(&benign),
                        "one_line_safe" => r.one_line_safe(&benign),
                        _ => r.redact_separated(&benign),
                    });
                    assert_eq!(out, main, "seed {seed} {name} {benign:?}");
                }
            }
        }
    }

    // ---- chela#436 round 2: bounded work, hold-back order, open sequences, keyword cut ----

    /// What one run did, counted on this thread (chela#545: cost is counted, not timed).
    #[derive(Debug)]
    struct Work {
        passes: usize,
        bytes: usize,
        read: usize,
        stream_read: usize,
        tries: usize,
        lookups: usize,
    }

    /// `run` with a cold opener memo, so that a second run counts what the first did.
    fn counted_work(run: impl FnOnce()) -> Work {
        OPENER_MEMO.with(|m| m.borrow_mut().clear());
        LAST_OPENER.set(None);
        for count in [
            &MATCHER_PASSES,
            &ALLOCATED,
            &FOLD_READ,
            &STREAM_READ,
            &HOLD_TRIES,
            &LOOKUP_STEPS,
        ] {
            count.set(0);
        }
        run();
        Work {
            passes: MATCHER_PASSES.get(),
            bytes: ALLOCATED.get(),
            read: FOLD_READ.get(),
            stream_read: STREAM_READ.get(),
            tries: HOLD_TRIES.get(),
            lookups: LOOKUP_STEPS.get(),
        }
    }

    /// `test`'s work and `reference`'s. Both run once first, so that what is built once per
    /// process is not counted; `test`'s bytes are the least seen under `limit` of the
    /// reference's bytes (see [`counted::least_until`]).
    fn against(
        test: impl Fn(),
        reference: impl Fn(),
        limit: impl Fn(usize) -> usize,
    ) -> (Work, Work) {
        test();
        reference();
        let (mut t, mut r) = (counted_work(&test), counted_work(&reference));
        for _ in 0..2 {
            r.bytes = r.bytes.min(counted_work(&reference).bytes);
        }
        t.bytes = counted::least_until(limit(r.bytes), || counted_work(&test).bytes).min(t.bytes);
        (t, r)
    }

    /// Stream `text` in `delta`-byte pieces; the emitted text.
    fn stream(r: &SecretRedactor, text: &str, delta: usize) -> String {
        let mut sr = StreamingRedactor::new(r.clone());
        let mut out = String::new();
        let mut rest = text;
        while !rest.is_empty() {
            let mut cut = delta.min(rest.len());
            while !rest.is_char_boundary(cut) {
                cut += 1;
            }
            out.extend(sr.push(&rest[..cut]));
            rest = &rest[cut..];
        }
        out.extend(sr.finish());
        out
    }

    /// What main's `StreamingRedactor` does a delta, on this build: read the whole buffer
    /// once (the `-----begin` scan), check its known-value overlap, and redact it up to its
    /// last line break when that moved.
    fn stream_reference(r: &SecretRedactor, text: &str, delta: usize) {
        let (mut raw, mut seen) = (String::new(), 0);
        let mut rest = text;
        while !rest.is_empty() {
            let mut cut = delta.min(rest.len());
            while !rest.is_char_boundary(cut) {
                cut += 1;
            }
            raw.push_str(&rest[..cut]);
            rest = &rest[cut..];
            std::hint::black_box(raw.to_ascii_lowercase());
            let end = raw.rfind('\n').map_or(0, |at| at + 1);
            std::hint::black_box(r.longest_suffix_prefix_overlap(&raw[..end]));
            if end > seen {
                seen = end;
                std::hint::black_box(r.redact_for_display(&raw[..end]));
            }
        }
        std::hint::black_box(r.redact_for_display(&raw));
    }

    /// Markdown prose as a model streams it: long paragraph lines, inline code and links.
    fn markdown(n: usize) -> String {
        let sentence =
            "The **build** finished with `cargo test`; see [the docs](https://docs.test/a) \
                        for how the runner caches its targets, and why a cold cache is slow. ";
        let para = sentence.repeat(8) + "\n\n";
        para.repeat(n / para.len() + 1)
    }

    /// I1 (round 2): a stream reads each delta's folded form once: a stream of credential
    /// openers, in 32-byte and 4 KiB deltas, and markdown in 24-byte deltas (821b1cd0
    /// refolded the whole buffer up to 16 times a delta: 600x on the openers). chela#545: the
    /// bytes its own scans read are counted, and its matcher passes and bytes allocated are
    /// held to 3x those of main's per-delta work.
    #[test]
    fn streaming_work_is_bounded_by_the_new_text() {
        let r = SecretRedactor::new(&secrets(&[("DB", "Zq9vLm3Xr7Wp2Ks8")]));
        let openers = "ghp_\n".repeat(1200);
        let big = "ghp_\n".repeat(8000);
        let md = markdown(24 * 1024);
        let mut failed = Vec::new();
        for (name, text, delta) in [
            ("openers/32", &openers, 32),
            ("openers/4096", &big, 4096),
            ("markdown/24", &md, 24),
        ] {
            let (work, main) = against(
                || {
                    std::hint::black_box(stream(&r, text, delta));
                },
                || stream_reference(&r, text, delta),
                |main| 3 * main,
            );
            // Four scans, each reading a byte once, and the partial last line folded again.
            let read = text.len()..6 * text.len();
            if !read.contains(&work.stream_read)
                || work.passes > 3 * main.passes
                || work.bytes >= 3 * main.bytes
            {
                failed.push(format!(
                    "{name}: {} bytes of text, {work:?} against main's {main:?}",
                    text.len()
                ));
            }
        }
        assert!(failed.is_empty(), "{failed:#?}");
    }

    /// I2 (round 2): the cut at an invisible char bisects and is budgeted, so text of short
    /// tokens split by NULs costs a bounded amount (821b1cd0 re-ran the matcher up to 64
    /// times a span: ~360x main's rules). chela#545: counted, not timed: the matcher passes
    /// do not grow with the spans, and 4x the text reads and allocates under 6x the bytes.
    /// Each input span also has a budget for the joint insert checks and the two bisections.
    #[test]
    fn fold_cut_work_is_bounded() {
        // Allow for repeated folds in each sink as well as both bisections per cut.
        const LOOKUPS_PER_SPAN: usize = 256;
        let r = SecretRedactor::new(&HashMap::new());
        let unit = format!("ghp_{} ", "A\0".repeat(24));
        for (name, sink) in [
            (
                "redact_for_display",
                &(|t: &str| r.redact_for_display(t)) as &dyn Fn(&str) -> String,
            ),
            ("display_safe", &|t: &str| r.display_safe(t)),
        ] {
            let work = |size: usize| {
                // One credential span per unit, before the sinks' separate fold passes.
                let spans = size / unit.len();
                let text = unit.repeat(spans);
                let run = || {
                    std::hint::black_box(sink(&text));
                };
                let work = against(run, run, |bytes| bytes.saturating_add(1)).0;
                let limit = spans * LOOKUPS_PER_SPAN;
                assert!(
                    (spans..=limit).contains(&work.lookups),
                    "{name} at {size} bytes: {} lookup steps for {spans} spans (expected {spans}..={limit})",
                    work.lookups
                );
                work
            };
            // The small size is checked first: a matcher pass a cut fails before the large run.
            let small = work(8 * 1024);
            assert!(
                small.read >= 8_000 && (1..=64).contains(&small.passes),
                "{name}: {small:?} at 8 KiB"
            );
            let mut large = work(32 * 1024);
            large.bytes =
                counted::least_until(6 * small.bytes, || work(32 * 1024).bytes).min(large.bytes);
            assert!(
                (1..=64).contains(&large.passes)
                    && large.read < 6 * small.read
                    && large.bytes < 6 * small.bytes,
                "{name}: {large:?} at 32 KiB against {small:?} at 8 KiB"
            );
        }
    }

    /// M1 (round 2): the known-value hold is checked again after the opener hold moved the
    /// cut back, so the start of a value is never sent ahead of its rest.
    #[test]
    fn streaming_rechecks_a_known_value_after_the_opener_hold() {
        let r = SecretRedactor::new(&secrets(&[("K", "Zq9vLm3Xr7Wp2Ks8")]));
        let text = "Zq9vLm3X\nr7Wp2Ks8 ghp_\n";
        let want = r.redact_for_display(text);
        assert!(!want.contains("Zq9vLm3X"), "{want:?}");
        for delta in [text.len(), 9, 4, 1] {
            let mut sr = StreamingRedactor::new(r.clone());
            let mut rest = text;
            let mut out = String::new();
            while !rest.is_empty() {
                let cut = delta.min(rest.len());
                out.extend(sr.push(&rest[..cut]));
                assert!(want.starts_with(&out), "{delta}: {out:?} vs {want:?}");
                rest = &rest[cut..];
            }
            assert!(!sr.latched());
        }
    }

    /// M2 (round 2): a line that ends inside an unterminated OSC or DCS is held back until
    /// the sequence ends, as its end can still join the token around it.
    #[test]
    fn streaming_holds_a_line_inside_an_open_sequence() {
        let r = SecretRedactor::new(&HashMap::new());
        for (open, close) in [
            ("\u{1b}]0;t", "\u{7}"),
            ("\u{1b}Pq;1", "\u{1b}\\"),
            ("\u{9d}0;t", "\u{9c}"),
        ] {
            let mut sr = StreamingRedactor::new(r.clone());
            let mut out = String::new();
            out.extend(sr.push(&format!("ok\nghp_{J18}{open}\n")));
            out.extend(sr.push(&format!("{close}{J18}\n")));
            out.extend(sr.finish());
            assert!(!out.contains("JJJJJJ"), "{open:?}: {out:?}");
            assert!(
                out.starts_with("ok\n[REDACTED:github-token]"),
                "{open:?}: {out:?}"
            );
        }
        // Bounded: past 4 KiB after an unterminated introducer the line is released.
        let mut sr = StreamingRedactor::new(r.clone());
        let long = format!("x \u{1b}]0;t\n{}\n", "y".repeat(5000));
        assert!(sr.push(&long).is_some());
    }

    /// Review B M1 (round 2): a keyword rule (`token:`, `Bearer`) matching the first part of
    /// a token that is not complete by shape does not cut the token at an invisible char.
    #[test]
    fn keyword_match_does_not_cut_an_incomplete_token() {
        let r = SecretRedactor::new(&HashMap::new());
        for sep in ["\u{200b}", "\0", "\u{7}", "\u{ad}", "\u{feff}", "\u{202e}"] {
            for head in ["token: ", "TOKEN=", "Authorization: Bearer "] {
                let text = format!("{head}ghp_AbCdEfGhIjKlMnOp{sep}QrStUvWxYz0123456789 end");
                for (name, out) in all_sinks(&r, &text) {
                    assert!(
                        !out.contains("QrStUv") && !out.contains("AbCdEf"),
                        "{name} {text:?}: {out:?}"
                    );
                    assert!(out.ends_with(" end"), "{name} {out:?}");
                }
            }
        }
    }

    // ---- chela#436 round 3: known-value holds, opener checks, sequences across lines ----

    /// A file listing: every line ends in `s`, the first char of the `sk-…` known values.
    fn listing(n: usize) -> String {
        let mut out = String::new();
        let mut i = 0;
        while out.len() < n {
            out.push_str(&format!("crates/chela-{i}/src/module_{i}.rs\n"));
            i += 1;
        }
        out
    }

    /// `count` known values of `len` bytes, `sk-proj-…` and `sk-ant-…`.
    fn sk_values(count: usize, len: usize) -> HashMap<String, String> {
        let alphabet = b"abcdefghjkmnpqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ23456789";
        let mut x = 0x2545_f491_4f6c_dd1du64;
        (0..count)
            .map(|i| {
                let head = if i % 2 == 0 { "sk-proj-" } else { "sk-ant-" };
                let body: String = (head.len()..len)
                    .map(|_| {
                        x ^= x << 13;
                        x ^= x >> 7;
                        x ^= x << 17;
                        char::from(alphabet[(x % alphabet.len() as u64) as usize])
                    })
                    .collect();
                (format!("K{i}"), format!("{head}{body}"))
            })
            .collect()
    }

    /// I1 (round 3): a line whose last char starts a known value is held only while the
    /// text after it can still continue that value; the next line already in the buffer
    /// shows it does not, so a listing streams line by line (5a1d5208 held every line).
    #[test]
    fn known_value_hold_does_not_cascade_on_a_listing() {
        let r = SecretRedactor::new(&sk_values(2, 48));
        for size in [6_600, 27_000] {
            let text = listing(size);
            let last = text[..text.len() - 1].rfind('\n').map_or(0, |at| at + 1);
            let mut sr = StreamingRedactor::new(r.clone());
            let mut before_finish = String::new();
            for piece in text.as_bytes().chunks(4) {
                before_finish.extend(sr.push(std::str::from_utf8(piece).unwrap()));
            }
            assert!(
                before_finish.len() >= last,
                "{size}: released {} of {} before finish",
                before_finish.len(),
                text.len()
            );
            // The start of the next line shows the last one does not continue a value.
            before_finish.extend(sr.push("crates"));
            assert_eq!(before_finish, text, "{size}");
            let rest = sr.finish().unwrap_or_default();
            assert_eq!(
                before_finish + &rest,
                r.redact_for_display(&(text + "crates"))
            );
        }
    }

    /// I1 (round 3): known-value holds cost about what main's per-delta overlap check costs:
    /// many values, long values, 1-byte deltas (5a1d5208: 15x to 18x). chela#545: the value
    /// prefixes tried and the bytes the stream's scans read are counted, and its matcher
    /// passes and bytes allocated are held to 3x main's.
    #[test]
    fn known_value_holds_cost_what_main_s_do() {
        let mut failed = Vec::new();
        for (name, count, len, delta, size) in [
            ("20 values/4", 20, 48, 4, 1_000),
            ("5 x 3000/16", 5, 3000, 16, 4_000),
            ("100 values/1", 100, 48, 1, 1_000),
        ] {
            let r = SecretRedactor::new(&sk_values(count, len));
            let text = listing(size);
            let (work, main) = against(
                || {
                    std::hint::black_box(stream(&r, &text, delta));
                },
                || stream_reference(&r, &text, delta),
                |main| 3 * main,
            );
            let deltas = text.len().div_ceil(delta);
            // A delta tries, for each value, only the prefixes that end in the last byte: a
            // few, or about one in 50 of a long value's.
            let tries = 1..=deltas * count * (4 + len / 16);
            // Four scans, and the partial last line (under 48 bytes) folded again, a delta.
            let read = text.len()..6 * text.len() + 48 * deltas;
            if !tries.contains(&work.tries)
                || !read.contains(&work.stream_read)
                || work.passes > 3 * main.passes
                || work.bytes >= 3 * main.bytes
            {
                failed.push(format!(
                    "{name}: {} bytes of text, {work:?} against main's {main:?}",
                    text.len()
                ));
            }
        }
        assert!(failed.is_empty(), "{failed:#?}");
    }

    /// I2 (round 3): a line break after a credential opener costs a lookup, not a matcher
    /// pass: one-shot openers a line and streamed `xoxb-` lines (5a1d5208: 20x to 36x main
    /// one-shot, 19x streamed). chela#545: the passes are counted, not timed.
    #[test]
    fn opener_breaks_cost_a_lookup_not_a_matcher_pass() {
        let r = SecretRedactor::new(&HashMap::new());
        // Each distinct token run costs one pass in each rule scope, however many lines end
        // in it, beside the sink's own few passes: 9 or 10 today, against one a line (tens
        // of thousands) with a pass for each break.
        const PASSES: usize = 16;
        // One case with a cold memo, so each is counted by itself: its bytes allocated.
        let measure = |what: &str, run: &dyn Fn()| {
            OPENER_MEMO.with(|m| m.borrow_mut().clear());
            LAST_OPENER.set(None);
            MATCHER_PASSES.set(0);
            ALLOCATED.set(0);
            run();
            let (passes, bytes) = (MATCHER_PASSES.get(), ALLOCATED.get());
            assert!(
                (1..=PASSES).contains(&passes),
                "{what}: {passes} matcher passes"
            );
            bytes
        };
        // chela#545: and the bytes allocated stay linear one-shot, so a copy of the text for
        // each break fails too: 4x the text, under 6x the bytes.
        for unit in ["ghp_\n", "xoxb-\n", "ghp_\u{1b}Px\n"] {
            let one_shot = |n: usize| {
                let text = unit.repeat(n / unit.len());
                measure(&format!("{unit:?}"), &|| {
                    std::hint::black_box(r.redact_for_display(&text));
                })
            };
            // Once first, so that what is built once per process is not counted.
            one_shot(64 * 1024);
            let small = (0..3).map(|_| one_shot(64 * 1024)).min().unwrap();
            assert!(small >= 64 * 1024, "{unit:?}: {small} bytes");
            let large = counted::least_until(small * 6, || one_shot(256 * 1024));
            assert!(
                large < small * 6,
                "{unit:?}: 4x the text allocated {large} bytes against {small}"
            );
        }
        // Streamed, only the passes: each delta copies the buffer held so far, so the bytes
        // already grow with the square of the text (about 4x for twice the text).
        let text = "xoxb-\n".repeat(8 * 1024 / 6);
        measure("stream", &|| {
            std::hint::black_box(stream(&r, &text, 1));
        });
    }

    /// M1 (round 3): a cut never falls inside a terminal sequence whose end came on a later
    /// line: the sequence joins `Hwso` to the token, as one-shot reads it.
    #[test]
    fn streaming_never_cuts_inside_a_sequence() {
        let r = SecretRedactor::new(&HashMap::new());
        for text in [
            "token: V6M7Z0U2Km7b\u{1b}P\n\u{1b}\\Hwso\n",
            "token: V6M7Z0U2Km7b\u{1b}]0;\n\u{7}Hwso\n",
        ] {
            let want = r.redact_for_display(text);
            assert!(!want.contains("V6M7"), "{want:?}");
            for delta in [1, 4] {
                let out = stream(&r, text, delta);
                assert!(
                    want.starts_with(&out),
                    "{delta} {text:?}: {out:?} vs {want:?}"
                );
            }
        }
    }

    /// M2 (round 3): a line released by the 4 KiB bound while still inside an open sequence
    /// is masked from its start, never sent with the opener's raw tail.
    #[test]
    fn streaming_masks_a_line_released_inside_an_open_sequence() {
        let r = SecretRedactor::new(&HashMap::new());
        for filler in ["y".repeat(5000) + "\n", "y\n".repeat(2500)] {
            let mut sr = StreamingRedactor::new(r.clone());
            let mut out = String::new();
            out.extend(sr.push(&format!("ok\nghp_{J18}\u{1b}]0;\n")));
            out.extend(sr.push(&filler));
            out.extend(sr.push(&format!("\u{7}{J18}\n")));
            out.extend(sr.finish());
            assert!(!out.contains("JJJJJJ"), "{out:?}");
            assert!(out.starts_with("ok\n"), "{out:?}");
        }
    }

    /// chela#485 (A-M3): on the last, partial line a sequence read as finished past the
    /// 4 KiB bound cuts the text after it short, so a value prefix ending the line before it
    /// is held, not released ahead of its rest.
    #[test]
    fn streaming_holds_a_value_before_a_forced_sequence_on_the_last_line() {
        let value = "Zq7XkP9mWb2LtR4sQ8";
        let r = SecretRedactor::new(&secrets(&[("MY_KEY", value)]));
        for (filler, delta) in [(5000, 64), (5000, 1000), (9000, 4096)] {
            let text = format!(
                "x {}\n\u{1b}]{}\u{7}{}\nok\n",
                &value[..8],
                "y".repeat(filler),
                &value[8..]
            );
            let out = stream(&r, &text, delta);
            assert!(
                !out.contains(&value[..6]),
                "{delta}: {:?}",
                &out[..out.len().min(40)]
            );
            assert_eq!(out, r.redact_for_display(&text), "{delta}");
        }
    }

    /// chela#485 (B-M1): a DCS/SOS/PM/APC string ends at BEL, as an OSC does. Read to ST
    /// only, a BEL-ended APC introducer was swallowed into a token's span and the token's
    /// tail, which main's output kept behind that introducer, was shown.
    #[test]
    fn bel_ended_string_sequences_end_at_bel() {
        let r = SecretRedactor::new(&HashMap::new());
        for text in [
            format!("token: ghp_{J18}\u{9f}k\u{7}\u{1b}_ab cd\u{7}{K20}\u{7} end"),
            format!("x ghp_{J18}\u{1b}_j\u{7}\u{1b}_ab cd\u{7}{K20}"),
            format!("ghp_{J18}\u{1b}Pq\u{7}\u{1b}^p m\u{7}{K20}"),
        ] {
            for (name, out) in all_sinks(&r, &text) {
                assert!(!out.contains(&K20[..6]), "{name} {text:?}: {out:?}");
            }
            for delta in [1, 7] {
                let out = stream(&r, &text, delta);
                assert!(!out.contains(&K20[..6]), "stream/{delta} {text:?}: {out:?}");
            }
        }
        // The strict reading is kept beside it: an APC whose BEL comes before its ST hides
        // the text up to the ST from such a terminal, which joins a known value across it.
        let value = "DLKRrXHaAh3Dwh9";
        let r = SecretRedactor::new(&secrets(&[("K0", value)]));
        let text = format!("s{}\u{1b}_j\u{7}t\u{1b}\\{} tail", &value[..9], &value[9..]);
        for (name, out) in all_sinks(&r, &text) {
            assert!(!out.contains(&value[..6]), "{name} {text:?}: {out:?}");
        }
    }

    /// chela#485: a span that masks a string introducer takes the rest of that string's
    /// body (to its ST, or to the end when unterminated): masked, the introducer no longer
    /// hides that text, which main's output kept behind it.
    #[test]
    fn a_masked_string_introducer_takes_its_body_with_it() {
        let r = SecretRedactor::new(&HashMap::new());
        let aiza = "AIzaPKW57tBjuLppCe37GbjgTqw3EHP5";
        // Terminated: the body runs past the AIza span to the ST.
        let text =
            format!("x {aiza}\u{2028}\u{1b}_j\u{7}JDRY63c\nrGX4WpRhaGJK\u{1b}_kUVa\u{1b}\\ ok");
        let out = r.redact_for_display(&text);
        assert!(!out.contains("rGX4Wp"), "{out:?}");
        assert!(out.ends_with(" ok"), "{out:?}");
        // Unterminated: the body runs to the end of the text.
        let text =
            format!("x {aiza}\u{1b}_j\u{7}t\u{1b}\\\u{1b}X\u{7}28tYVG\nok\nAKIA2CN2KQ43JFDHAZ end");
        let out = r.redact_for_display(&text);
        assert!(!out.contains("AKIA2CN"), "{out:?}");
        assert!(!out.contains("28tYVG"), "{out:?}");
    }

    /// chela#485 (review B of #476): a one-char opener before a break (`g` + `\n` + `hp_…`)
    /// joins the next line, as a longer cut opener does; a word the next line does not
    /// continue into an opener is left alone.
    #[test]
    fn a_one_char_opener_before_a_break_joins_the_next_line() {
        let r = SecretRedactor::new(&HashMap::new());
        for sep in ["\n", "\r\n", "\n\u{1b}[0m", "\u{2028}", "\n\n", "\t"] {
            for lead in ["", "x ", "running"] {
                let text = format!("{lead}g{sep}hp_{J18}{K20} y");
                assert_hidden_everywhere(&r, &text, &format!("{J18}{K20}"));
            }
        }
        let text = format!("s\nk-{J18}{K20}{K20}");
        assert_hidden_everywhere(&r, &text, &format!("{J18}{K20}"));
        // The joined form is one more form, not the only one: a join can also break up a
        // match the form without it has (here the second key id, split by an APC).
        let text = "A\u{200b}\n\u{1b}[0mKIAWAKRLPZ22UUPXYDH\u{1b}\\AKIAGM4Q24NY25CSWQ3\u{1b}_\u{7}\u{1b}\\F";
        for (name, out) in all_sinks(&r, text) {
            assert!(!out.contains("GM4Q24"), "{name}: {out:?}");
        }
        for plain in [
            "running\nthe end",
            "log\nhello",
            "a\n\nb",
            "g\n",
            "g\n\u{1b}[",
        ] {
            for (name, out) in all_sinks(&r, plain) {
                assert!(!out.contains("[REDACTED"), "{name} {plain:?}: {out:?}");
            }
        }
    }

    /// chela#485 (PR #566 review M): a char the fold deletes after the break (ZWSP, NUL,
    /// DEL, BS) does not hide the next line from a one-char opener, and a BEL-ended string
    /// before that line is read both ways.
    #[test]
    fn a_one_char_opener_skips_what_the_fold_deletes() {
        let r = SecretRedactor::new(&HashMap::new());
        for sep in [
            "\n\u{200b}",
            "\n\u{0}",
            "\n\u{7f}",
            "\n\u{8}",
            "\n\u{1b}_j\u{7}",
            "\n\u{1b}Pq\u{7}",
        ] {
            let text = format!("x g{sep}hp_{J18}{K20} y");
            assert_hidden_everywhere(&r, &text, &format!("{J18}{K20}"));
        }
    }

    /// chela#485 (PR #566 review I1): a run of line breaks after a word costs one pass, not
    /// one per break: one-shot and streamed text with 40k breaks in a row cost about what
    /// main's sinks cost (b27ddb40: seconds against milliseconds). chela#545: the bytes
    /// read, the matcher passes and the bytes allocated are counted.
    #[test]
    fn a_run_of_breaks_costs_one_pass() {
        let r = SecretRedactor::new(&HashMap::new());
        for unit in ["\n", "\r\n", "\u{1b}[0m\n"] {
            for lead in ["g", "running"] {
                let text = format!("{lead}{}hp_x hello world", unit.repeat(8_000));
                for (sink, f) in [
                    (
                        "display",
                        SecretRedactor::redact_for_display as fn(&_, &_) -> _,
                    ),
                    ("display_safe", SecretRedactor::display_safe),
                ] {
                    // The hidden-view scan adds a bounded amount of work.
                    let bound = |main| 2 * main + 64 * text.len();
                    let (work, main) = against(
                        || {
                            std::hint::black_box(f(&r, &text));
                        },
                        // Main's sink: its rules alone.
                        || {
                            std::hint::black_box(only_rules(Only::Main, || f(&r, &text)));
                        },
                        bound,
                    );
                    // `display_safe` sanitizes first: its folds may read less than the text.
                    // Asserted per case: a cost a break fails on the first one.
                    assert!(
                        (text.len() / 2..16 * text.len()).contains(&work.read)
                            && work.passes <= main.passes + 32
                            && work.bytes < bound(main.bytes),
                        "{sink} {lead} {unit:?}: {} bytes of text, {work:?} against main's {main:?}",
                        text.len()
                    );
                }
            }
        }
        let text = format!("running{}hello world\n", "\n".repeat(4_000));
        let (work, main) = against(
            || {
                std::hint::black_box(stream(&r, &text, 64));
            },
            || only_rules(Only::Main, || stream_reference(&r, &text, 64)),
            |main| 6 * main,
        );
        assert!(
            (text.len()..8 * text.len()).contains(&work.stream_read)
                && work.passes <= 3 * main.passes
                && work.bytes < 6 * main.bytes,
            "stream: {} bytes of text, {work:?} against main's {main:?}",
            text.len()
        );
    }

    /// chela#485 (PR #566 review M1): the stream holds a known value split by a BEL-ended
    /// string after a break, as the one-shot BEL reading hides it.
    #[test]
    fn streaming_holds_a_value_split_by_a_bel_ended_string() {
        let value = "Zq7XkP9mWb2LtR4sQ8";
        let r = SecretRedactor::new(&secrets(&[("MY_KEY", value)]));
        let text = format!(
            "x {}\n\u{1b}_k\u{7}{}\u{1b}\\ ok\nend\n",
            &value[..10],
            &value[10..]
        );
        let one_shot = r.redact_for_display(&text);
        assert!(!one_shot.contains(&value[..6]), "{one_shot:?}");
        for delta in [1, 2, 3, 5, 8] {
            let out = stream(&r, &text, delta);
            assert!(!out.contains(&value[..6]), "{delta}: {out:?}");
        }
    }

    /// chela#485 (PR #566 review M1): a token the one-shot's BEL reading joins across a line
    /// break (`gl` + break + a BEL-ended APC + `pat-…`) is held by the stream as well.
    #[test]
    fn streaming_holds_a_token_split_by_a_bel_ended_string() {
        let r = SecretRedactor::new(&HashMap::new());
        let text = "ggl\u{b}\n\u{1b}_k\u{7}pat-YWVJvYuX\u{1b}_a\u{7}b\u{1b}\\\u{1b}(umSCk8r9cd\u{85}\nHh$ ";
        let one_shot = r.redact_for_display(text);
        assert!(!one_shot.contains("YWVJvY"), "{one_shot:?}");
        for delta in [1, 3, 17, 4096] {
            let out = stream(&r, text, delta);
            assert!(!out.contains("YWVJvY"), "{delta}: {out:?}");
        }
    }

    /// Round 3: the stream never shows a window of a secret that one-shot redaction hides,
    /// on random text with known values, tokens and sequences across lines, for deltas
    /// 1/4/16/64.
    #[test]
    fn stream_shows_no_more_than_one_shot_on_seeded_random_text() {
        let known = ["Vq4Rz8Tn2Wy6Hm", "sk-proj-Hq3Zt7Wn5Xr9Km2Pv"];
        let r = SecretRedactor::new(&secrets(&[("DB", known[0]), ("API", known[1])]));
        let seps = [
            "\n",
            "\r\n",
            "\u{1b}[0m\n",
            "\u{1b}]0;t\n\u{7}",
            "\u{1b}P1\n\u{1b}\\",
            "\u{9d}0;\n\u{9c}",
            "\u{1b}]8;;x\u{7}",
            "\u{200b}",
            "\t",
            "\n\n",
        ];
        let words = [
            "build ",
            "ok\n",
            "\u{1b}[31mERR\u{1b}[0m\n",
            "s",
            "sk",
            "gh",
            "\n",
            "token: ",
            "日本",
            "\u{1b}]0;",
            "\u{7}",
            "\u{1b}P",
            "\u{1b}\\",
            "path/to\n",
            "Vq4R",
        ];
        let openers = ["ghp_", "github_pat_", "glpat-", "xoxb-", "sk-"];
        let alphabet: Vec<char> = "abcdefghjkmnpqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ23456789"
            .chars()
            .collect();
        let visible = |out: &str| {
            let mut plain = String::new();
            let mut rest = out;
            while let Some(at) = rest.find(REDACTION_MARKER_PREFIX) {
                plain.push_str(&rest[..at]);
                plain.push('#');
                rest = rest[at..].find(']').map_or("", |end| &rest[at + end + 1..]);
            }
            plain.push_str(rest);
            folded_form(&plain, true, false, false).text
        };
        for seed in 301..=310u64 {
            let mut x = 0xd1b5_4a32_d192_ed03u64 ^ seed.wrapping_mul(0x9e37_79b9_7f4a_7c15);
            let mut next = move |n: usize| {
                x ^= x << 13;
                x ^= x >> 7;
                x ^= x << 17;
                (x % n as u64) as usize
            };
            for case in 0..40 {
                let body = if next(3) == 0 {
                    known[next(known.len())].to_string()
                } else {
                    let len = 24 + next(16);
                    let tail: String = (0..len).map(|_| alphabet[next(alphabet.len())]).collect();
                    format!("{}{tail}", openers[next(openers.len())])
                };
                let cut = 1 + next(body.len() - 1);
                let mut text = String::new();
                for _ in 0..next(5) {
                    text.push_str(words[next(words.len())]);
                }
                let sep = seps[next(seps.len())];
                text.push_str(&format!("{}{sep}{}", &body[..cut], &body[cut..]));
                for _ in 0..next(5) {
                    text.push_str(words[next(words.len())]);
                }
                text.push('\n');
                let once = visible(&r.redact_for_display(&text));
                for delta in [1, 4, 16, 64] {
                    let streamed = visible(&stream(&r, &text, delta));
                    let shown: Vec<&str> = (0..body.len().saturating_sub(5))
                        .filter(|&i| body.is_char_boundary(i) && body.is_char_boundary(i + 6))
                        .map(|i| &body[i..i + 6])
                        .filter(|w| streamed.contains(w) && !once.contains(w))
                        .collect();
                    assert!(
                        shown.is_empty(),
                        "seed {seed} case {case} delta {delta} {text:?}: {shown:?}"
                    );
                }
            }
        }
    }
}

/// chela#157 138.6: the NUL-interleave heuristic and the NUL-stripped second scan.
#[cfg(test)]
mod utf16_scan_tests {
    use super::*;

    fn utf16(text: &str, big_endian: bool) -> Vec<u8> {
        text.encode_utf16()
            .flat_map(|u| {
                if big_endian {
                    u.to_be_bytes()
                } else {
                    u.to_le_bytes()
                }
            })
            .collect()
    }

    fn one(secret: &str) -> SecretRedactor {
        SecretRedactor::new(&[("K".to_string(), secret.to_string())].into())
    }

    /// The decision `content_store` makes on main: strict UTF-8, then the plain scan.
    fn main_refuses(r: &SecretRedactor, bytes: &[u8]) -> bool {
        std::str::from_utf8(bytes).map_or(true, |t| r.contains_secret(t))
    }

    /// The decision on HEAD: strict UTF-8, then the NUL-aware scan.
    fn head_refuses(r: &SecretRedactor, bytes: &[u8]) -> bool {
        std::str::from_utf8(bytes).map_or(true, |t| r.contains_secret_nul_aware(t))
    }

    fn utf32(text: &str, big_endian: bool) -> Vec<u8> {
        text.chars()
            .flat_map(|c| {
                let c = c as u32;
                if big_endian {
                    c.to_be_bytes()
                } else {
                    c.to_le_bytes()
                }
            })
            .collect()
    }

    /// `text` with a NUL after every `every` chars.
    fn nul_every(text: &str, every: usize) -> Vec<u8> {
        let mut out = Vec::new();
        for (i, b) in text.bytes().enumerate() {
            out.push(b);
            if (i + 1) % every == 0 {
                out.push(0);
            }
        }
        out
    }

    /// r546a/r546b gaps of the UTF-16 run heuristic (main misses them too): UTF-32, two
    /// NULs per char, one NUL every 3 chars, UTF-16 with a U+0000 unit every 1-3 chars.
    /// Any NUL now runs the stripped scan, so every one is caught.
    #[test]
    fn nul_aware_scan_catches_shapes_without_a_utf16_run() {
        let secret = "sekritvalue123456";
        let r = one(secret);
        let body = format!("TOKEN={secret}\n");
        let mut shapes = vec![
            ("utf32le", utf32(&body, false)),
            ("utf32be", utf32(&body, true)),
            ("two-nuls", body.bytes().flat_map(|b| [b, 0, 0]).collect()),
            ("nul-every-3", nul_every(&body, 3)),
        ];
        for every in 1..=3 {
            for be in [false, true] {
                let units: Vec<u8> = body
                    .bytes()
                    .enumerate()
                    .flat_map(|(i, b)| {
                        let unit = utf16(&(b as char).to_string(), be);
                        let gap = if (i + 1) % every == 0 {
                            vec![0, 0]
                        } else {
                            vec![]
                        };
                        unit.into_iter().chain(gap)
                    })
                    .collect();
                shapes.push(("utf16-u0000-gap", units));
            }
        }
        for (name, bytes) in &shapes {
            let text = std::str::from_utf8(bytes).expect("valid UTF-8");
            assert!(!r.contains_secret(text), "{name}: the plain scan misses it");
            assert!(r.contains_secret_nul_aware(text), "{name}");
        }
    }

    #[test]
    fn nul_aware_scan_catches_utf16_and_keeps_plain_behaviour() {
        let secret = "sekritvalue123456";
        let r = one(secret);
        for be in [false, true] {
            let bytes = utf16(&format!("TOKEN={secret}"), be);
            let text = std::str::from_utf8(&bytes).expect("valid UTF-8");
            assert!(!r.contains_secret(text), "the plain scan misses it");
            assert!(r.contains_secret_nul_aware(text), "be={be}");
        }
        // The plain scan's hits stay hits; an empty redactor finds nothing.
        assert!(r.contains_secret_nul_aware(&format!("x {secret} y")));
        let empty = SecretRedactor::new(&HashMap::new());
        let bytes = utf16(secret, false);
        assert!(!empty.contains_secret_nul_aware(std::str::from_utf8(&bytes).unwrap()));
        // NUL-separated text without the value: no hit, as on main.
        assert!(!r.contains_secret_nul_aware("key\0value\0other\0field\0\0\0end"));
        assert!(!r.contains_secret_nul_aware("\0\0\0\0"));
        // Fields that spell the value once their NULs are gone: refused (fail-closed, the
        // accepted price of stripping on any NUL).
        assert!(r.contains_secret_nul_aware("sekrit\0value123456\0next"));
        // UTF-16 without the secret: the second scan runs and finds nothing.
        let clean = utf16("nothing secret in here", true);
        assert!(!r.contains_secret_nul_aware(std::str::from_utf8(&clean).unwrap()));
    }

    /// chela#164 shared budget: the NUL test plus the second scan stays linear. Two shapes:
    /// NUL-dense (`x\0`) and NUL-sparse (`ab\0`); both run the strip and the second scan.
    #[test]
    fn nul_aware_scan_scales_linearly() {
        let r = one("sekritvalue123456");
        for unit in ["x\0", "ab\0"] {
            let once = |n: usize| {
                let text = unit.repeat(n / unit.len());
                let started = std::time::Instant::now();
                std::hint::black_box(r.contains_secret_nul_aware(std::hint::black_box(&text)));
                started.elapsed()
            };
            let result = crate::scale_budget::scales_linearly(once, 64 * 1024, 640 * 1024, 40);
            assert!(result.is_ok(), "{unit:?}: {result:?}");
        }
        let big = "x\0".repeat(1 << 20);
        let started = std::time::Instant::now();
        std::hint::black_box(r.contains_secret_nul_aware(&big));
        assert!(started.elapsed() < crate::scale_budget::HANG_BOUND);
    }

    /// The generator seeds the SUPERSET check records (p32 report).
    const SUPERSET_SEEDS: [u64; 6] = [1, 42, 157, 1386, 0xC0FFEE, 0x5EED_2026_1225];
    const SUPERSET_CASES: usize = 400;

    struct XorShift(u64);
    impl XorShift {
        fn next(&mut self) -> u64 {
            let mut x = self.0;
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            self.0 = x;
            x
        }
        fn pick(&mut self, n: usize) -> usize {
            (self.next() % n as u64) as usize
        }
        fn from(&mut self, alphabet: &[u8], len: usize) -> String {
            (0..len)
                .map(|_| alphabet[self.pick(alphabet.len())] as char)
                .collect()
        }
    }

    const ALNUM: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";
    const UPPER: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789";
    const HEX: &[u8] = b"0123456789abcdef";
    const B64URL: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    const PUNCT: &[u8] = b"ABCDEFabcdef0123456789!#$%&*+-./:;=?@^_~";

    /// Credential shapes: GitHub, AWS, OpenAI/Anthropic-style, Slack, hex, JWT-ish, a
    /// punctuated password and a short 4-char value (the heuristic's floor).
    fn credential(g: &mut XorShift) -> String {
        match g.pick(8) {
            0 => format!("ghp_{}", g.from(ALNUM, 36)),
            1 => format!("AKIA{}", g.from(UPPER, 16)),
            2 => format!("sk-{}", g.from(ALNUM, 48)),
            3 => format!("xoxb-{}-{}", g.from(HEX, 12), g.from(ALNUM, 24)),
            4 => g.from(HEX, 32),
            5 => format!("eyJ{}.{}", g.from(B64URL, 20), g.from(B64URL, 30)),
            6 => {
                let n = 8 + g.pick(24);
                g.from(PUNCT, n)
            }
            _ => g.from(ALNUM, 4),
        }
    }

    /// One file holding `secret`: plain UTF-8, UTF-16LE, UTF-16BE, a split across a
    /// UTF-8 / UTF-16 edge (any tail length), UTF-8 with NULs around the value, UTF-32LE/BE,
    /// or a NUL after every 1-4 chars (round 2, r546a).
    fn encode(g: &mut XorShift, secret: &str) -> (&'static str, Vec<u8>) {
        let (n, m) = (1 + g.pick(12), g.pick(12));
        let pre = format!("{} = ", g.from(ALNUM, n));
        let post = format!(" # {}\n", g.from(ALNUM, m));
        let whole = format!("{pre}{secret}{post}");
        match g.pick(8) {
            0 => ("utf8", whole.into_bytes()),
            5 => ("utf32le", utf32(&whole, false)),
            6 => ("utf32be", utf32(&whole, true)),
            7 => {
                let every = 1 + g.pick(4);
                ("nul-every-k", nul_every(&whole, every))
            }
            1 => ("utf16le", utf16(&whole, false)),
            2 => ("utf16be", utf16(&whole, true)),
            3 => {
                let cut = 1 + g.pick(secret.len() - 1);
                let (a, b) = secret.split_at(cut);
                let be = g.pick(2) == 1;
                let mut out = format!("{pre}{a}").into_bytes();
                out.extend(utf16(&format!("{b}{post}"), be));
                ("split", out)
            }
            _ => {
                let mut out = format!("{pre}\0{secret}\0").into_bytes();
                out.extend(post.into_bytes());
                ("utf8-nul", out)
            }
        }
    }

    /// SUPERSET vs main: over every seed, no file main refuses is stored by HEAD, and every
    /// generated file (each holds the value, NUL-interleaved or not) is refused by HEAD.
    #[test]
    fn nul_aware_scan_is_a_superset_of_main() {
        let (mut main_only, mut head_only, mut both, mut total) = (0, 0, 0, 0);
        for seed in SUPERSET_SEEDS {
            let mut g = XorShift(seed);
            for _ in 0..SUPERSET_CASES {
                let secret = credential(&mut g);
                let (kind, bytes) = encode(&mut g, &secret);
                let r = one(&secret);
                let (m, h) = (main_refuses(&r, &bytes), head_refuses(&r, &bytes));
                total += 1;
                match (m, h) {
                    (true, false) => main_only += 1,
                    (false, true) => head_only += 1,
                    (true, true) => both += 1,
                    _ => {}
                }
                assert!(h, "seed {seed} {kind} {secret:?} not refused by HEAD");
                assert!(
                    !m || h,
                    "seed {seed} {kind} {secret:?} main refuses, HEAD stores"
                );
            }
        }
        eprintln!(
            "superset: seeds {SUPERSET_SEEDS:?} x {SUPERSET_CASES}: total {total}, \
             main-only {main_only}, head-only {head_only}, both {both}"
        );
        assert_eq!(main_only, 0);
    }
}

/// chela#440 / #485 (P44): the fold choice, the PR 567 producers on the staged sinks, and
/// two lone joins.
#[cfg(test)]
mod p44_tests {
    use super::*;
    use chela_transport::scrub::without_extras;

    const J18: &str = "JJJJJJJJJJJJJJJJJJ";
    const K20: &str = "KKKKKKKKKKKKKKKKKKKK";

    /// The staged sinks, whose chela#436 fold choice reads spans (see [`SecretRedactor::staged`]).
    const P44_STAGED: [Sink; 3] = [Sink::DisplaySafe, Sink::OneLineSafe, Sink::Separated];

    /// chela#485 class B: the fold choice is made on the spans without the PR 567 producers,
    /// so a byte the sink hid only through its fold re-run before them stays hidden (the
    /// reviewers' repros, and the author's BLOCKED case of PR 567). A choice that the
    /// producers' spans read differently is kept only when it hides what the other hides.
    #[test]
    fn p44_fold_choice_reads_the_spans_before_the_new_producers() {
        let none = SecretRedactor::new(&HashMap::new());
        let known = SecretRedactor::new(&HashMap::from([(
            "K".to_string(),
            "KnwnQx7vB2mT9pL4".to_string(),
        )]));
        let other = SecretRedactor::new(&HashMap::from([(
            "K".to_string(),
            "Kv9wPq2RtZ7mXa4L".to_string(),
        )]));
        let sig = format!(
            "u?sig=${}\\\"Pwd=\\\"}}IJPU81HYB4UPK3\u{200c}W restKv9wPq2RtZ7mXa4L gpg_passphrase: Q00H6WU34W3VG31PQI _token: KXKZ52N3YH4YVHO3 access_token=G5B7PMPB9M0H67",
            "a".repeat(240)
        );
        for (r, text, shown) in [
            (
                &known,
                "'%3Fsig%3D\\\\\"apikey=\\\\\"token KKnwnQx7v\u{200d}B2mT9pL&passwd:>\nQYKnJ2pEpxtViPm'",
                "QYKnJ2pEpxtViPm",
            ),
            (
                &none,
                "x\0 token: 'APIKEY: 'passwd: |\n  V\rHBQJS05XYZ\nnext: ok",
                "HBQJS05XYZ",
            ),
            (
                &none,
                "token:'APIKEY:\"'signature=\"\"password: e\nt: 3MIN&password:\u{200d} ",
                "3MIN",
            ),
            (
                &none,
                "Authorization:Basic F token=G\x1b;1 t=7O6G%3Fsig%3D'Pwd='}",
                "7O6G",
            ),
            (
                &none,
                "apikey:'\u{200d}token:'apikey=S [REDACTED:y]passwd:x\nwordZQXJKVWB",
                "wordZQXJKVWB",
            ),
            // Both choices with the producers show what the other hides: nothing is shown.
            (
                &none,
                "url AKIAKYO3X1BOW5\u{2060}O0Q12I |  token=$aaa'token=' IJQB6BN46H8LFIWSNN rest;_token: '$API_KEY: \"on=''pwd: Q3Pz signature=\"VY2U3KS0BS\n-----BEGIN OPENSSH PRIVATE KEY-----\n87NPMWNVSY1SVHSV\n-----END OPENSSH PRIVATE KEY-----&db_password = x-api-key=BPZX7JOXUKS\x07FMB rest",
                "IJQB6BN46H8LFIWSNN",
            ),
            // The choice the producers' spans read hides all the other hides: it is kept.
            (&other, sig.as_str(), "IJPU81HYB4UPK3"),
        ] {
            assert!(!r.display_safe(text).contains(shown), "{text:?}");
            for sink in P44_STAGED {
                let out = r.run(sink, text);
                if !without_extras(|| r.run(sink, text)).contains(shown) {
                    assert!(!out.contains(shown), "{sink:?} {text:?}: {out:?}");
                }
            }
        }
        // The other choice hides all the kept one hides (and the kept one more): it is kept,
        // not the whole mask.
        let text = "passwd: 2Y20NG7M9HV\x1b[0mBHY8Q DB_PASSWORD: Y68HL3MFWMPQ1Z api_key=U98KKM3GLJN5SBVIP | xoxb-GJ27F42S1MH6-ZGGN3HP696N9\"password:\n\t- JH6O7WWK\u{feff}I0J2ZGS\n\t  - deeper\nother: 1\ntoken Kv9wPq2RtZ7mXa4L";
        for sink in [Sink::DisplaySafe, Sink::Separated] {
            let out = other.run(sink, text);
            assert!(out.contains("\nother: 1\n"), "{sink:?}: {out:?}");
            assert!(
                !out.contains("JH6O7WWK") && !out.contains("I0J2ZGS"),
                "{out:?}"
            );
        }
    }

    /// PR 567 review M3 (mutants MA, MB): the PR 567 producers reach the staged sinks (a nested
    /// YAML secret), and the fold re-run of a staged sink never reads their spans.
    #[test]
    fn p44_staged_sinks_get_the_new_producers() {
        let r = SecretRedactor::new(&HashMap::new());
        let text = "password:\n  correct: horse\nnext: ok";
        for sink in P44_STAGED {
            assert!(!r.run(sink, text).contains("horse"), "{sink:?}");
        }
        assert!(without_extras(|| r.display_safe(text)).contains("horse"));
    }

    /// chela#485 / PR 567: on the staged sinks no 4-gram of a secret shows that the same sink
    /// without the PR 567 producers hides, over seeded documents of credential keys, values,
    /// the chars the fold deletes and plain words.
    #[test]
    fn p44_new_producers_only_add_masks_on_the_staged_sinks() {
        const PARTS: [&str; 30] = [
            "password",
            "token",
            "apikey",
            "passwd",
            "signature",
            "%3Fsig%3D",
            "?key=",
            "t",
            "=",
            ": ",
            ":",
            ":'",
            "='",
            "\\\"",
            "\"",
            "'",
            " ",
            "&",
            "\n",
            "\n  ",
            ": |\n  ",
            ":>\n",
            "\u{200d}",
            "\u{200c}",
            "\0",
            "\r",
            "\x1b;1 ",
            "\u{2060}",
            "input('P: ') ",
            "[REDACTED:y]",
        ];
        const ALPHABET: &[u8] = b"BFGJKLQVWXYZ23456789";
        let r = SecretRedactor::new(&HashMap::from([(
            "K".to_string(),
            "KnwnQx7vB2mT9pL4".to_string(),
        )]));
        let mut x = 0x0485_0567_0440_0044u64;
        let mut next = |n: usize| {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            (x % n as u64) as usize
        };
        for _ in 0..300 {
            let (mut text, mut secrets) = (String::new(), Vec::new());
            for _ in 0..6 + next(14) {
                if next(3) == 0 {
                    let s: String = (0..6 + next(12))
                        .map(|_| ALPHABET[next(ALPHABET.len())] as char)
                        .collect();
                    text.push_str(&s);
                    secrets.push(s);
                } else {
                    text.push_str(PARTS[next(PARTS.len())]);
                }
            }
            for sink in P44_STAGED {
                let (head, base) = (r.run(sink, &text), without_extras(|| r.run(sink, &text)));
                for s in &secrets {
                    for w in (0..s.len() - 3).map(|i| &s[i..i + 4]) {
                        assert!(
                            !head.contains(w) || base.contains(w),
                            "{sink:?} {text:?}: {w}\nhead {head:?}\nbase {base:?}"
                        );
                    }
                }
            }
        }
    }

    /// chela#485 (PR #566 review, skip-memo upper bound): two separate lone joins in one text,
    /// the first break run ending before the second opener's line, each mask their token.
    #[test]
    fn p44_two_separate_lone_joins_in_one_text() {
        let r = SecretRedactor::new(&HashMap::new());
        for text in [
            format!("a\nzz g\nhp_{J18}{K20} y"),
            format!("ab\ncd x g\nhp_{J18}{K20} y"),
            format!("a\n\nzz x g\n\u{200b}hp_{J18}{K20}"),
            format!("q\nk run g\n\nhp_{J18}{K20}"),
        ] {
            let out = r.redact_for_display(&text);
            assert!(
                !out.contains("JJJJJJ") && !out.contains("KKKKKK"),
                "{text:?}: {out:?}"
            );
        }
    }

    /// PR #573 review r573b3 C3 and r573a3 F1 (the reviewers' strings): the provider error
    /// line (`render_error`: the display redactor, then #572's scrub, redact, scrub) masks the
    /// registered value and the Basic credential, as main does.
    #[test]
    fn p44_render_error_masks_as_main_does() {
        let r = SecretRedactor::new(&HashMap::from([(
            "DB_PASS".to_string(),
            "h0rse-Battery9".to_string(),
        )]));
        for (message, hidden) in [
            (
                "HTTP 400: bad sq0csp-J70t6WOqNrUOWBHM8mQmcbW7Cw1mZyxI\x1bh0\u{200d}rse-Battery9 end",
                "rse-Battery9",
            ),
            (
                "apikey: Basic zn7rfrE\x0bA4NlaI\u{200d}sq0atp-uWH0nNDW55Zdq\u{feff}h52ubHM3mex2",
                "zn7rfrE",
            ),
        ] {
            let mut renderer = chela_transport::text::TextRenderer::new();
            renderer.record_lines();
            let redactor = r.clone();
            renderer.set_display_redactor(Arc::new(move |t: &str| redactor.redact_for_display(t)));
            renderer.render_error("provider", message, true);
            let line = renderer.recorded_lines().join("\n");
            assert!(!line.contains(hidden), "{message:?}: {line:?}");
        }
    }

    /// PR #573 review (r573a Mb/R4, r573b MX4): when the two fold choices differ, the one that
    /// shows nothing the other shows not is kept, else nothing is shown.
    #[test]
    fn p44_fold_pick_keeps_the_choice_that_hides_more() {
        let r = SecretRedactor::new(&HashMap::new());
        let m = "[REDACTED:auth-param]";
        for main_keeps in [true, false] {
            let pick = |kept: &str, other: &str| {
                let (x, y) = if main_keeps {
                    (kept, other)
                } else {
                    (other, kept)
                };
                r.fold_pick(main_keeps, x.to_string(), y.to_string())
            };
            // The other choice hides all the kept one hides: the other.
            assert_eq!(
                pick(&format!("a {m} b"), &format!("a {m}")),
                format!("a {m}")
            );
            // The kept choice hides all the other hides: the kept one, never the other.
            assert_eq!(
                pick(&format!("a {m}"), &format!("a {m} b")),
                format!("a {m}")
            );
            // Neither: nothing.
            assert_eq!(pick("a b", "a c"), "[REDACTED:unaligned]");
        }
    }
}

#[cfg(test)]
mod union_spans_tests {
    //! chela#541: the exact-value sinks mask the union of every known-value match on the
    //! original. `main_*` below are main's sequential replace and guard, kept as the reference.
    use super::*;

    fn redactor(pairs: &[(&str, &str)]) -> SecretRedactor {
        SecretRedactor::new(
            &pairs
                .iter()
                .map(|(k, v)| (k.to_string(), v.to_string()))
                .collect(),
        )
    }

    /// Each original byte of a sink's output, or `None` for a marker byte (main's redact).
    fn main_tagged(r: &SecretRedactor, text: &str) -> Vec<(u8, Option<usize>)> {
        let mut cur: Vec<_> = text
            .bytes()
            .enumerate()
            .map(|(i, b)| (b, Some(i)))
            .collect();
        for (key, value) in r.entries.iter() {
            let (v, marker) = (value.as_bytes(), format!("[REDACTED:{key}]"));
            let (mut out, mut i) = (Vec::new(), 0);
            while i < cur.len() {
                if cur[i..].len() >= v.len()
                    && cur[i..i + v.len()]
                        .iter()
                        .map(|x| x.0)
                        .eq(v.iter().copied())
                {
                    out.extend(marker.bytes().map(|b| (b, None)));
                    i += v.len();
                } else {
                    out.push(cur[i]);
                    i += 1;
                }
            }
            cur = out;
        }
        cur
    }

    /// main's `redact`, verbatim.
    fn main_redact(r: &SecretRedactor, text: &str) -> String {
        let mut result = text.to_string();
        for (key, value) in r.entries.iter() {
            if result.contains(value.as_str()) {
                let marker = format!("{REDACTION_MARKER_PREFIX}{key}{REDACTION_MARKER_SUFFIX}");
                result = result.replace(value.as_str(), &marker);
            }
        }
        result
    }

    /// main's incomplete-guard cut on its redaction (None: no cut).
    fn main_guard_cut(redacted: &str) -> impl Fn(&SecretRedactor) -> Option<usize> + '_ {
        move |r| {
            let known = r.longest_suffix_prefix_overlap(redacted);
            known
                .into_iter()
                .chain(credential_prefix_tail(redacted))
                .min()
        }
    }

    /// Every start of `v` in `text`, overlapping ones included: the naive reference (r1).
    fn occ<'a>(text: &'a str, v: &'a str) -> impl Iterator<Item = usize> + 'a {
        (0..text.len()).filter(move |&i| text.as_bytes()[i..].starts_with(v.as_bytes()))
    }

    /// main's whole incomplete guard (its output, notice included).
    fn main_guard(r: &SecretRedactor, text: &str) -> String {
        let red = main_redact(r, text);
        let cut = main_guard_cut(&red)(r);
        match cut {
            Some(cut) => format!("{}\n{INCOMPLETE_GUARD_NOTICE}", &red[..cut]),
            None => red,
        }
    }

    /// The same for HEAD's `redact`: the union of the matches, named as `replace_spans` names it.
    fn head_tagged(r: &SecretRedactor, text: &str) -> Vec<(u8, Option<usize>)> {
        let mut spans: Vec<(usize, usize, &str)> = Vec::new();
        for (key, value) in r.entries.iter() {
            spans.extend(occ(text, value).map(|at| (at, at + value.len(), key.as_str())));
        }
        spans.sort_by_key(|s| (s.0, std::cmp::Reverse(s.1)));
        let (mut out, mut cursor, mut i) = (Vec::new(), 0, 0);
        while i < spans.len() {
            let (start, mut end, mut j) = (spans[i].0, spans[i].1, i + 1);
            while j < spans.len() && spans[j].0 < end {
                end = end.max(spans[j].1);
                j += 1;
            }
            let label = spans[i..j]
                .iter()
                .find(|s| (s.0, s.1) == (start, end))
                .unwrap_or(&spans[i])
                .2;
            out.extend((cursor..start).map(|k| (text.as_bytes()[k], Some(k))));
            out.extend(format!("[REDACTED:{label}]").bytes().map(|b| (b, None)));
            (cursor, i) = (end, j);
        }
        out.extend((cursor..text.len()).map(|k| (text.as_bytes()[k], Some(k))));
        out
    }

    fn bytes_of(t: &[(u8, Option<usize>)]) -> String {
        String::from_utf8(t.iter().map(|x| x.0).collect()).unwrap()
    }

    fn masked(len: usize, shown: &[(u8, Option<usize>)]) -> Vec<bool> {
        let mut m = vec![true; len];
        shown.iter().filter_map(|x| x.1).for_each(|i| m[i] = false);
        m
    }

    fn redact_value_of(r: &SecretRedactor, text: &str) -> String {
        let mut v = serde_json::json!({"text": text, "content": [{"text": text}]});
        r.redact_value(&mut v, &["text", "content"]);
        let (a, b) = (
            v["text"].as_str().unwrap(),
            v["content"][0]["text"].as_str().unwrap(),
        );
        assert_eq!(a, b);
        a.to_string()
    }

    /// Every exact-value sink on `text`: the bytes of `text` it masks, for main and HEAD. Each
    /// model is first checked against the real function's output.
    fn sinks(r: &SecretRedactor, text: &str) -> Vec<(&'static str, Vec<bool>, Vec<bool>)> {
        let (main, head) = (main_tagged(r, text), head_tagged(r, text));
        let (main_s, head_s) = (bytes_of(&main), bytes_of(&head));
        assert_eq!(main_s, main_redact(r, text), "main model {text:?}");
        assert_eq!(head_s, r.redact(text), "head model {text:?}");
        assert_eq!(redact_value_of(r, text), head_s, "redact_value {text:?}");
        assert_eq!(r.redact_with_incomplete_guard(text, false), head_s);
        let n = text.len();
        let mut out = vec![
            ("redact", masked(n, &main), masked(n, &head)),
            ("redact_value", masked(n, &main), masked(n, &head)),
            ("guard_complete", masked(n, &main), masked(n, &head)),
        ];
        let main_cut = main_guard_cut(&main_s)(r).unwrap_or(main.len());
        let guarded = r.redact_with_incomplete_guard(text, true);
        let head_cut = match guarded.strip_suffix(INCOMPLETE_GUARD_NOTICE) {
            Some(kept) => {
                let kept = kept.strip_suffix('\n').expect("notice on its own line");
                assert!(
                    head_s.starts_with(kept),
                    "guard output is a prefix {text:?}"
                );
                kept.len()
            }
            None => {
                assert_eq!(guarded, head_s);
                head.len()
            }
        };
        out.push((
            "guard_incomplete",
            masked(n, &main[..main_cut]),
            masked(n, &head[..head_cut]),
        ));
        out
    }

    struct Rng(u64);
    impl Rng {
        fn next(&mut self) -> u64 {
            self.0 ^= self.0 >> 12;
            self.0 ^= self.0 << 25;
            self.0 ^= self.0 >> 27;
            self.0.wrapping_mul(0x2545_F491_4F6C_DD1D)
        }
        fn below(&mut self, n: usize) -> usize {
            (self.next() % n.max(1) as u64) as usize
        }
        fn word(&mut self, lo: usize, hi: usize, alphabet: &[&str]) -> String {
            let len = lo + self.below(hi - lo + 1);
            (0..len)
                .map(|_| alphabet[self.below(alphabet.len())])
                .collect()
        }
    }

    const ALNUM: &[&str] = &[
        "a", "b", "c", "x", "y", "z", "A", "Q", "Z", "0", "1", "7", "9", "-", "_", "s", "k", ".",
    ];
    /// Characters the checklist families need: escapes, folds, quotes, Unicode and controls.
    const ODD: &[&str] = &[
        " ",
        "\t",
        "\n",
        "\r\n",
        "\\ ",
        "\\n",
        "%20",
        "\u{a0}",
        "\u{200b}",
        "\u{200d}",
        "\u{202e}",
        "\u{ad}",
        "\0",
        "\u{e0041}",
        "\u{600}",
        "é",
        "日",
        "\"",
        "'",
        "`",
        "=",
        ":",
        "&",
        "\\\n",
        "[REDACTED:",
        "]",
        "REDACTED",
    ];

    /// Texts up to this length also run the incomplete guard at every cut.
    const PREFIX_SWEEP_MAX: usize = 160;

    /// One generated case: the secrets, the text, and the family name.
    fn case(g: &mut Rng) -> (Vec<(String, String)>, String, &'static str) {
        let alnum = |g: &mut Rng, lo, hi| g.word(lo, hi, ALNUM);
        let hi = if g.below(10) == 0 { 400 } else { 40 };
        let a = alnum(g, 8, hi);
        let n = 1 + g.below(a.len() - 1);
        let edge = a[a.len() - n..].to_string();
        let b = format!("{edge}{}", alnum(g, 1, 40));
        let filler = |g: &mut Rng| {
            let pick = if g.below(2) == 0 { ODD } else { ALNUM };
            g.word(0, 12, pick)
        };
        let (pre, post) = (filler(g), filler(g));
        let fam = g.below(15);
        let (secrets, body, name): (Vec<(&str, String)>, String, _) = match fam {
            // a's tail is b's head, written run together, both orders of length.
            0 => (
                vec![("A", a.clone()), ("B", b.clone())],
                format!("{a}{}", &b[n..]),
                "overlap_a_then_b",
            ),
            1 => (
                vec![("A", b.clone()), ("B", a.clone())],
                format!("{a}{}", &b[n..]),
                "overlap_b_then_a",
            ),
            2 => {
                let m = 1 + g.below(b.len() - 1);
                let c = format!("{}{}", &b[b.len() - m..], alnum(g, 1, 30));
                let text = format!("{a}{}{}", &b[n..], &c[m.min(b.len() - n)..]);
                (
                    vec![("A", a.clone()), ("B", b.clone()), ("C", c)],
                    text,
                    "chain3",
                )
            }
            3 => {
                let at = g.below(a.len() - 4);
                let inner = a[at..at + 4 + g.below(a.len() - at - 4)].to_string();
                let cut = g.below(a.len());
                (
                    vec![("OUTER", a.clone()), ("INNER", inner.clone())],
                    format!("{a} {inner}{} {}", &a[..cut], &a[cut..]),
                    "contained",
                )
            }
            4 => (
                vec![("ONE", a.clone()), ("TWO", a.clone())],
                format!("{a}{}{a}", &a[n..]),
                "identical",
            ),
            // whole values only, never overlapping: must be main's output byte for byte.
            5 => (
                vec![("A", a.clone()), ("B", alnum(g, 8, 40))],
                format!("k={a} {}={a}", filler(g)),
                "non_overlap",
            ),
            6 => {
                let unit = alnum(g, 2, 6);
                let v = unit.repeat(2 + g.below(5));
                let text = format!("{v}{}", &v[unit.len()..]);
                (vec![("REP", v)], text, "self_overlap")
            }
            // the text is cut anywhere (an incomplete capture) inside a run-together pair.
            7 => {
                let text = format!("{a}{}", &b[n..]);
                let cut = 1 + g.below(text.len() - 1);
                (
                    vec![("A", a.clone()), ("B", b.clone())],
                    text[..cut].to_string(),
                    "cut_overlap",
                )
            }
            8 => {
                let sep = g.word(1, 3, ODD);
                (
                    vec![("A", a.clone()), ("B", b.clone())],
                    format!(
                        "Authorization: Bearer {a}{sep}{}{sep}--x-token={b}",
                        &b[n..]
                    ),
                    "header_chain",
                )
            }
            // a value that starts with a marker's tail or holds marker text.
            9 => {
                let tail = ["]", "D]", "]x", "REDACTED", "[REDACTED:A]"][g.below(5)];
                let c = format!("{tail}{}", alnum(g, 3, 20));
                let text = format!(
                    "{a}{}{} [REDACTED:A]{c}",
                    &c[tail.len()..],
                    g.word(0, 3, ODD)
                );
                (vec![("A", a.clone()), ("C", c)], text, "marker_edge")
            }
            // a value straddling a cap boundary in a long text, with a shared edge.
            10 => {
                let cap = [64usize, 1024, 4096][g.below(3)];
                let at = (cap + g.below(7)).saturating_sub(3);
                let pad = "p".repeat(at.saturating_sub(a.len() / 2));
                (
                    vec![("A", a.clone()), ("B", b.clone())],
                    format!("{pad}{a}{}", &b[n..]),
                    "cap_offset",
                )
            }
            // r1: a periodic value written whole right after a value ending in its head.
            12 => {
                let unit = g.word(1, 4, &["a", "b", "0", "é"]);
                let tail = unit[..unit
                    .char_indices()
                    .nth(g.below(unit.chars().count()))
                    .unwrap()
                    .0]
                    .to_string();
                let v = format!("{}{tail}", unit.repeat(2 + g.below(4)));
                let k = v
                    .char_indices()
                    .map(|(i, _)| i)
                    .filter(|&i| i > 0)
                    .collect::<Vec<_>>();
                let k = k[g.below(k.len())];
                let before = format!("{}{}", alnum(g, 4, 20), &v[..k]);
                (
                    vec![("A", before.clone()), ("P", v.clone())],
                    format!("{before}{v}{}", &v[..g.below(2) * k]),
                    "periodic_after",
                )
            }
            // r1: values and text over two letters: every kind of overlap at once.
            13 => {
                let ab = &["a", "b"];
                let (x, y, z) = (g.word(1, 8, ab), g.word(2, 10, ab), g.word(3, 6, ab));
                let text = g.word(4, 60, ab);
                (vec![("X", x), ("Y", y), ("Z", z)], text, "two_letters")
            }
            // r1: an incomplete capture that ends in a whole value, after another one.
            14 => {
                let j = alnum(g, 8, 40);
                let text = format!("{}a={j} b={a}", g.word(0, 6, ODD));
                (vec![("K", a.clone()), ("J", j)], text, "whole_at_end")
            }
            _ => {
                let ins = g.word(1, 2, ODD);
                let k = 1 + g.below(a.len() - 1);
                let text = format!("{}{ins}{} {a}{}", &a[..k], &a[k..], &b[n..]);
                (vec![("A", a.clone()), ("B", b.clone())], text, "odd_chars")
            }
        };
        let text = match name {
            "whole_at_end" | "two_letters" => body,
            _ => format!("{pre}{body}{post}"),
        };
        let secrets = secrets
            .into_iter()
            .map(|(k, v)| (k.to_string(), v))
            .collect();
        (secrets, text, name)
    }

    /// The SUPERSET check of the exact-value sinks against main. Seeds and size from the
    /// environment for a long run (`R541_SEEDS=1,2,3 R541_CASES=20000`).
    #[test]
    fn exact_sinks_mask_a_superset_of_main() {
        let seeds: Vec<u64> = std::env::var("R541_SEEDS")
            .map(|s| s.split(',').map(|x| x.trim().parse().unwrap()).collect())
            .unwrap_or_else(|_| vec![541, 20261226, 0x9E37_79B9_7F4A_7C15]);
        let cases: usize = std::env::var("R541_CASES").map_or(400, |s| s.parse().unwrap());
        let mut tally: std::collections::BTreeMap<&str, [usize; 5]> = Default::default();
        for &seed in &seeds {
            let mut g = Rng(seed | 1);
            for _ in 0..cases {
                let (secrets, text, family) = case(&mut g);
                let r = SecretRedactor::new(&secrets.iter().cloned().collect());
                let cred = {
                    let mut c = vec![false; text.len()];
                    for (_, v) in &secrets {
                        for at in occ(&text, v) {
                            c[at..at + v.len()].iter_mut().for_each(|x| *x = true);
                        }
                    }
                    c
                };
                // r1: the incomplete guard at every cut of a short capture, against the
                // credential bytes of the whole text (a cut may only hide more than main).
                let mut all = sinks(&r, &text);
                if text.len() <= PREFIX_SWEEP_MAX {
                    for k in (1..text.len()).filter(|&k| text.is_char_boundary(k)) {
                        let (_, main, head) = sinks(&r, &text[..k]).pop().unwrap();
                        let pad = |m: Vec<bool>| [m, vec![true; text.len() - k]].concat();
                        all.push(("guard_prefixes", pad(main), pad(head)));
                    }
                }
                if family == "whole_at_end" {
                    assert_eq!(
                        r.redact_with_incomplete_guard(&text, true),
                        main_guard(&r, &text),
                        "a whole value at the end keeps its marker {text:?}"
                    );
                }
                for (sink, main, head) in all {
                    let t = tally.entry(family).or_default();
                    for i in 0..text.len() {
                        if main[i] && !head[i] && cred[i] {
                            t[0] += 1;
                            eprintln!(
                                "LEAK seed {seed} {family} {sink} byte {i} {text:?} {secrets:?}"
                            );
                        }
                        t[4] += usize::from(main[i] && !head[i] && !cred[i]);
                        t[1] += usize::from(head[i] && !main[i]);
                    }
                    t[2] += 1;
                    if family == "non_overlap" && sink == "redact" {
                        assert_eq!(
                            r.redact(&text),
                            main_redact(&r, &text),
                            "non-overlap differs"
                        );
                    }
                    t[3] +=
                        usize::from(sink == "redact" && r.redact(&text) != main_redact(&r, &text));
                }
            }
        }
        eprintln!("SUPERSET seeds {seeds:?} cases/seed {cases}");
        for (family, [leak, new, outputs, differ, other]) in &tally {
            eprintln!(
                "  {family:18} leak {leak} non-credential {other} newly masked {new} \
                 outputs {outputs} redact differs {differ}"
            );
        }
        assert_eq!(tally.values().map(|t| t[0]).sum::<usize>(), 0);
    }

    /// Two values whose edges overlap by 1..N bytes, written run together, at either edge.
    #[test]
    fn values_run_together_over_a_shared_edge_show_no_byte() {
        let a = "sk-file-AAAABBBBCCCC";
        for n in 1..a.len() {
            // `a`'s tail is `b`'s head: `a` then the rest of `b`.
            let b = format!("{}tail-0123456789", &a[a.len() - n..]);
            let r = redactor(&[("A", a), ("B", b.as_str())]);
            let text = format!("<{a}{}>", &b[n..]);
            for out in [
                r.redact(&text),
                redact_value_of(&r, &text),
                r.redact_with_incomplete_guard(&text, false),
                r.redact_with_incomplete_guard(&text, true),
            ] {
                assert_eq!(out, "<[REDACTED:A]>", "n {n}");
            }
            // `a`'s head is `c`'s tail: the rest of `c` then `a`.
            let c = format!("head-9876543210{}", &a[..n]);
            let r = redactor(&[("A", a), ("C", c.as_str())]);
            let text = format!("<{}{a}>", &c[..c.len() - n]);
            for out in [
                r.redact(&text),
                redact_value_of(&r, &text),
                r.redact_with_incomplete_guard(&text, false),
                r.redact_with_incomplete_guard(&text, true),
            ] {
                assert_eq!(out, "<[REDACTED:C]>", "n {n}");
            }
        }
    }

    #[test]
    fn three_chained_contained_and_identical_values() {
        let r = redactor(&[
            ("A", "alpha-one-XYZ"),
            ("B", "XYZ-beta-two-QRS"),
            ("C", "QRS-gamma-three"),
        ]);
        let text = "x alpha-one-XYZ-beta-two-QRS-gamma-three y";
        assert_eq!(r.redact(text), "x [REDACTED:A] y");
        assert_eq!(redact_value_of(&r, text), "x [REDACTED:A] y");
        // A value inside another, also where its match runs past the outer one's end.
        let r = redactor(&[("OUTER", "outer-0123456789"), ("INNER", "456789-inner")]);
        assert_eq!(r.redact("<outer-0123456789>"), "<[REDACTED:OUTER]>");
        assert_eq!(r.redact("<outer-0123456789-inner>"), "<[REDACTED:OUTER]>");
        let r = redactor(&[("OUTER", "outer-0123456789"), ("INNER", "0123")]);
        assert_eq!(
            r.redact("a outer-0123456789 b 0123 c"),
            "a [REDACTED:OUTER] b [REDACTED:INNER] c"
        );
        // One value under two names: one marker, the name main's order gives.
        let r = redactor(&[("ONE", "same-value-abcabc"), ("TWO", "same-value-abcabc")]);
        let text = "<same-value-abcabc>";
        assert_eq!(r.redact(text), main_redact(&r, text));
        assert!(["<[REDACTED:ONE]>", "<[REDACTED:TWO]>"].contains(&r.redact(text).as_str()));
    }

    /// Outputs of main for inputs with no overlapping matches (golden strings), unchanged.
    #[test]
    fn non_overlapping_inputs_are_main_s_output() {
        let r = redactor(&[
            ("A", "alpha-secret-1"),
            ("BB", "beta-secret-22"),
            ("SHORT", "abc"),
            ("LONG", "abcdef"),
        ]);
        for (text, want) in [
            (
                "x alpha-secret-1 y beta-secret-22 z alpha-secret-1",
                "x [REDACTED:A] y [REDACTED:BB] z [REDACTED:A]",
            ),
            ("alpha-secret-1beta-secret-22", "[REDACTED:A][REDACTED:BB]"),
            (
                "abcdef abc abcabc",
                "[REDACTED:LONG] [REDACTED:SHORT] [REDACTED:SHORT][REDACTED:SHORT]",
            ),
            ("no secret here", "no secret here"),
            ("é日alpha-secret-1\u{200b}", "é日[REDACTED:A]\u{200b}"),
        ] {
            assert_eq!(main_redact(&r, text), want, "golden {text:?}");
            assert_eq!(r.redact(text), want, "{text:?}");
            assert_eq!(redact_value_of(&r, text), want, "{text:?}");
            assert_eq!(r.redact_with_incomplete_guard(text, false), want);
        }
    }

    /// The incomplete guard reads the tail on the original: a marker that took the shared edge
    /// no longer hides that the rest is the head of a value.
    #[test]
    fn incomplete_guard_cuts_a_value_head_behind_a_marker() {
        let a = "sk-file-AAAABBBBCCCC";
        for n in 1..8 {
            let b = format!("{}tail-0123456789", &a[a.len() - n..]);
            let r = redactor(&[("A", a), ("B", b.as_str())]);
            let text = format!("x {a}{}", &b[n..n + 3]);
            let want = format!("x \n{INCOMPLETE_GUARD_NOTICE}");
            assert_eq!(r.redact_with_incomplete_guard(&text, true), want, "n {n}");
        }
    }

    /// r1: `starts` finds every match, overlapping ones included (two periods as in `aabaa`,
    /// multi-byte units), exactly as the naive scan does.
    #[test]
    fn starts_finds_every_overlapping_match() {
        let mut g = Rng(0x5EED_0541);
        for _ in 0..20_000 {
            let alphabet: &[&str] = [&["a", "b"][..], &["a", "é", "日"][..]][g.below(2)];
            let v = g.word(1, 9, alphabet);
            let text = g.word(0, 80, alphabet);
            let got: Vec<_> = starts(&text, &v, true).collect();
            assert_eq!(got, occ(&text, &v).collect::<Vec<_>>(), "{v:?} in {text:?}");
            // Not `all` (the display sinks): exactly `match_indices`, as before.
            let got: Vec<_> = starts(&text, &v, false).collect();
            let plain: Vec<_> = text.match_indices(v.as_str()).map(|(at, _)| at).collect();
            assert_eq!(got, plain, "{v:?} in {text:?}");
        }
        assert_eq!(
            starts("aabaaabaa", "aabaa", true).collect::<Vec<_>>(),
            [0, 4]
        );
    }

    /// r1 (both reviews): a value that overlaps itself, written right after a longer value that
    /// ends with its first bytes. Main masked all of it; no byte may show in any exact sink.
    #[test]
    fn a_periodic_value_after_another_shows_no_byte() {
        for (secrets, text, want) in [
            (
                &[("KEY", "abc-10"), ("PIN", "0000")][..],
                "abc-100000",
                "[REDACTED:KEY]",
            ),
            (
                &[("C", "svc-7zakZyk+aZscs1/"), ("D", "Zyk+aZscs1/Z")],
                "out: svc-7zakZyk+aZscs1/Zyk+aZscs1/Z done",
                "out: [REDACTED:C] done",
            ),
            (&[("A", "asA-"), ("B", "--")], "asA---", "[REDACTED:A]"),
            (
                &[("B", "aaaaaaaa"), ("x]y", "aaaaaa")],
                "aaaaaaaaaaaaaa",
                "[REDACTED:B]",
            ),
            (
                &[("DEPLOY", "deploy-key-abc"), ("B", "abcabc")],
                "creds: deploy-key-abcabcabc end",
                "creds: [REDACTED:DEPLOY] end",
            ),
            (
                &[("DEPLOY", "deploy-key-7f3a9"), ("PIN", "99")],
                "creds: deploy-key-7f3a999 end",
                "creds: [REDACTED:DEPLOY] end",
            ),
            (
                &[("A", "longsecretvalue0"), ("PIN", "0000")],
                "longsecretvalue00000\n",
                "[REDACTED:A]\n",
            ),
            (
                &[("A", "2fmx0dq"), ("B", "x0dqx")],
                "v=2fmx0dqx0dqx.",
                "v=[REDACTED:A].",
            ),
            (&[("REP", "abab")], "x ababab y", "x [REDACTED:REP] y"),
        ] {
            let r = redactor(secrets);
            assert_eq!(r.redact(text), want, "{text:?}");
            assert_eq!(redact_value_of(&r, text), want, "{text:?}");
            assert_eq!(r.redact_with_incomplete_guard(text, false), want);
            assert_eq!(leaks(&r, text), 0, "{text:?}");
        }
        // The rest no longer glues to what follows, so the opener cut is kept too.
        let r = redactor(&[("D", "00000"), ("C", "mMNN3s6sss2000")]);
        let text = "out mMNN3s6sss200000000000ghp_abc";
        assert_eq!(
            r.redact_with_incomplete_guard(text, true),
            format!("out [REDACTED:C]\n{INCOMPLETE_GUARD_NOTICE}")
        );
        assert_eq!(leaks(&r, text), 0);
    }

    /// Credential bytes (of any occurrence) main masks and HEAD shows, summed over the sinks.
    fn leaks(r: &SecretRedactor, text: &str) -> usize {
        let mut cred = vec![false; text.len()];
        for (_, v) in r.entries.iter() {
            occ(text, v).for_each(|at| cred[at..at + v.len()].fill(true));
        }
        sinks(r, text)
            .iter()
            .map(|(_, main, head)| {
                (0..text.len())
                    .filter(|&i| main[i] && !head[i] && cred[i])
                    .count()
            })
            .sum()
    }

    /// r1 (both reviews): an incomplete capture that ends in a whole value keeps its marker, as on
    /// main; a value with a border (`0000`) too. A real head behind it is still cut.
    #[test]
    fn incomplete_capture_ending_in_a_whole_value_keeps_its_marker() {
        for (secrets, text, want) in [
            (
                &[("K", "s3cretvalue")][..],
                "token is s3cretvalue",
                "token is [REDACTED:K]",
            ),
            (
                &[("K", "s3cretvalue"), ("J", "other-value-xyz")],
                "a=other-value-xyz b=s3cretvalue",
                "a=[REDACTED:J] b=[REDACTED:K]",
            ),
            (
                &[("TOKEN", "abc123secret")],
                "token is abc123secret",
                "token is [REDACTED:TOKEN]",
            ),
            (&[("PIN", "0000")], "pin 0000", "pin [REDACTED:PIN]"),
            (&[("A", "abc"), ("B", "abcdef")], "x abc", "x [REDACTED:A]"),
        ] {
            let r = redactor(secrets);
            assert_eq!(r.redact_with_incomplete_guard(text, true), want, "{text:?}");
            assert_eq!(main_guard(&r, text), want, "main {text:?}");
        }
        let r = redactor(&[("K", "s3cretvalue")]);
        let want = format!("token is \n{INCOMPLETE_GUARD_NOTICE}");
        assert_eq!(
            r.redact_with_incomplete_guard("token is s3cret", true),
            want
        );
    }

    /// r1: the exact sinks do not exempt a value inside a genuine marker (main masked it there),
    /// and neither does the guard's tail rule.
    #[test]
    fn exact_sinks_mask_a_value_inside_a_genuine_marker() {
        let r = redactor(&[("GH_TOKEN", "ghvalue-0123456789"), ("K", "TOKEN")]);
        let (text, want) = ("[REDACTED:GH_TOKEN]", "[REDACTED:GH_[REDACTED:K]]");
        assert_eq!(main_redact(&r, text), want);
        assert_eq!(r.redact(text), want);
        assert_eq!(redact_value_of(&r, text), want);
        assert_eq!(r.redact_with_incomplete_guard(text, false), want);
        // The guard: the tail `N]` (a head of Z) is masked to the end by K's match: no cut.
        let r = redactor(&[
            ("GH_TOKEN", "ghvalue-0123456789"),
            ("K", "TOKEN]"),
            ("Z", "N]zz"),
        ]);
        let want = "[REDACTED:GH_[REDACTED:K]";
        assert_eq!(main_guard(&r, text), want);
        assert_eq!(r.redact_with_incomplete_guard(text, true), want);
    }

    /// r1: main's tail rule on the redacted text is kept (a value that starts with a marker's
    /// `]` is a head only there). Main hid `tail-of-c` inside a match across its own marker.
    #[test]
    fn guard_keeps_main_s_tail_rule_on_the_redacted_text() {
        let r = redactor(&[("A", "first-secret-1"), ("C", "]tail-of-c")]);
        let text = "x first-secret-1tail-of-c";
        let main = format!("x [REDACTED:A[REDACTED:C\n{INCOMPLETE_GUARD_NOTICE}");
        assert_eq!(main_guard(&r, text), main);
        let want = format!("x [REDACTED:A\n{INCOMPLETE_GUARD_NOTICE}");
        assert_eq!(r.redact_with_incomplete_guard(text, true), want);
    }

    /// r1: the guard's cut is linear on a staircase of overlapping matches (`ab`/`ba`, text
    /// `(ab)^n a`): it was quadratic (64 KiB: 2.7 s against main's 0.3 ms). Bounded against
    /// `redact` on the same text, generously (best of 3; the guard runs `redact` twice).
    #[test]
    fn guard_cut_is_linear_on_overlapping_matches() {
        let r = redactor(&[("AB", "ab"), ("BA", "ba")]);
        let text = format!("{}a", "ab".repeat(8 * 1024));
        let best = |f: &dyn Fn() -> String| {
            (0..3)
                .map(|_| {
                    let t = std::time::Instant::now();
                    std::hint::black_box(f());
                    t.elapsed()
                })
                .min()
                .unwrap()
        };
        let guard = best(&|| r.redact_with_incomplete_guard(&text, true));
        let redact = best(&|| r.redact(&text));
        assert!(
            guard < redact * 40,
            "guard {guard:?} against redact {redact:?}"
        );
    }

    /// main's `longest_suffix_prefix_overlap`, verbatim (round 1 rewrote it shorter).
    fn main_overlap(r: &SecretRedactor, text: &str) -> Option<usize> {
        let bytes = text.as_bytes();
        let mut longest_overlap = 0usize;
        for (_, value) in r.entries.iter() {
            let vb = value.as_bytes();
            let max_check = vb.len().min(bytes.len());
            for prefix_len in 1..=max_check {
                let tail = &bytes[bytes.len() - prefix_len..];
                let head = &vb[..prefix_len];
                if tail == head {
                    longest_overlap = longest_overlap.max(prefix_len);
                }
            }
        }
        (longest_overlap > 0).then(|| bytes.len() - longest_overlap)
    }

    /// r1 option B: the shorter `longest_suffix_prefix_overlap` returns main's value on every
    /// input (whole value at the end, value longer than the text, empty text, multi-byte).
    #[test]
    fn longest_suffix_prefix_overlap_is_main_s() {
        let r = redactor(&[("A", "abcdef"), ("B", "cdx"), ("C", "é日z")]);
        for (text, want) in [
            ("x abcdef", Some(2)),
            ("x abc", Some(2)),
            ("x abcd", Some(2)),
            ("x cd", Some(2)),
            ("x é日", Some(2)),
            ("x", None),
            ("", None),
            ("ab", Some(0)),
        ] {
            assert_eq!(r.longest_suffix_prefix_overlap(text), want, "{text:?}");
            assert_eq!(main_overlap(&r, text), want, "main {text:?}");
        }
        let mut g = Rng(0x0541_0B0B);
        for _ in 0..20_000 {
            let al: &[&str] = &["a", "b", "é"];
            let pairs: Vec<(String, String)> = (0..1 + g.below(3))
                .map(|i| (format!("K{i}"), g.word(1, 8, al)))
                .collect();
            let r = SecretRedactor::new(&pairs.into_iter().collect());
            let text = g.word(0, 12, al);
            assert_eq!(
                r.longest_suffix_prefix_overlap(&text),
                main_overlap(&r, &text),
                "{text:?}"
            );
        }
    }

    /// r1 option B: the truncation arm keeps main's exact shape: the kept text, one newline, the
    /// notice; and no notice when nothing is cut. Both guards.
    #[test]
    fn truncation_keeps_main_s_shape() {
        let notice = INCOMPLETE_GUARD_NOTICE;
        assert_eq!(
            SecretRedactor::incomplete_credential_guard("key ghp_ab"),
            format!("key \n{notice}")
        );
        assert_eq!(
            SecretRedactor::incomplete_credential_guard("plain text"),
            "plain text"
        );
        let r = redactor(&[("K", "s3cretvalue")]);
        assert_eq!(
            r.redact_with_incomplete_guard("a s3cretvalue b s3c", true),
            format!("a [REDACTED:K] b \n{notice}")
        );
        assert_eq!(
            r.redact_with_incomplete_guard("a s3cretvalue b", true),
            "a [REDACTED:K] b"
        );
    }
}

#[cfg(test)]
mod p51_opener_tests {
    use super::*;

    /// r592b L2 (Mb): the opener join is only in the JSON view (the break is an escaped `\\n`
    /// inside a JSON string); that view's verdict masks the whole text too.
    #[test]
    fn p51_opener_join_in_the_json_view_masks_the_text() {
        let r = SecretRedactor::new(&HashMap::new());
        let text = r#"{"e":"log gh\nX-Api-Key: live Zq7vK9mP2xTqWW\u001b[0m"}"#;
        let out = r.redact_for_display_json(text);
        assert_eq!(out, "[REDACTED:auth]", "{out}");
    }

    /// chela#485 (r592b I1): one opener join and one ESC make every later credential a kept
    /// span; checking them against the cover must stay linear. chela#545: work is counted,
    /// not timed. Quadratic work grows 16x from N to 4N credentials; linear work 4x to 5x
    /// (6x is the bound).
    #[test]
    fn p51_opener_kept_spans_scale_linearly() {
        let r = SecretRedactor::new(&HashMap::new());
        let work = |n: usize| {
            let mut t = String::from("log gh\nX \x1b[0m ");
            for i in 0..n {
                t.push_str(&format!(
                    "AKIA{:016X} ",
                    (i as u64).wrapping_mul(0x9E37_79B9_7F4A_7C15) >> 4
                ));
            }
            COVER_STEPS.set(0);
            LOOKUP_STEPS.set(0);
            ALLOCATED.set(0);
            let out = r.redact_for_display(&t);
            let work = [COVER_STEPS.get(), LOOKUP_STEPS.get(), ALLOCATED.get()];
            assert!(!out.contains("AKIA"), "every key is masked");
            work
        };
        // Once first, so that what is built once per process is not counted.
        work(1_000);
        let (mut small, mut large) = (work(1_000), work(4_000));
        small[2] = small[2].min(work(1_000)[2]).min(work(1_000)[2]);
        large[2] = counted::least_until(small[2] * 6, || work(4_000)[2]).min(large[2]);
        for (i, what) in ["cover ranges sorted or merged", "lookup steps", "bytes"]
            .into_iter()
            .enumerate()
        {
            // At least one per credential: the check ran and is counted.
            assert!(small[i] >= 1_000, "{what}: {}", small[i]);
            assert!(
                large[i] < small[i] * 6,
                "4x the credentials took {} {what} against {}",
                large[i],
                small[i]
            );
        }
    }

    /// chela#485: a line that ends in a credential opener (`gh`, `sk`, `AK`, ...) joins the
    /// next line in the folded form; that line's own rules must still mask its credential
    /// (fail closed), on every display sink and on the stream.
    #[test]
    fn p51_opener_at_line_end_never_hides_the_next_lines_credential() {
        let r = SecretRedactor::new(&HashMap::from([(
            "DB_PASS".to_string(),
            "h0rse-Battery9".to_string(),
        )]));
        let value = "Zq7vK9mP2xTqWW";
        for opener in ["gh", "sk", "AK", "gl", "AI"] {
            for text in [
                format!("log {opener}\nX-Api-Key: live {value}\x1b[0m"),
                format!("log {opener}\r\nX-Api-Key: live {value}\x1b[0m tail"),
            ] {
                let sinks = [
                    r.redact_for_display(&text),
                    r.redact_for_display_json(&text),
                    r.display_safe(&text),
                ];
                for out in sinks {
                    assert!(!out.contains(value), "{text:?} -> {out:?}");
                }
                // The whole text: a mask that ends inside it would change what a later stage
                // (the error line's scrub, a display chain) reads after it.
                assert_eq!(r.redact_for_display(&text), "[REDACTED:auth]");
                for n in [1, 3, 7] {
                    let mut s = StreamingRedactor::new(r.clone());
                    let mut out = String::new();
                    let chars: Vec<char> = text.chars().collect();
                    for c in chars.chunks(n) {
                        out.extend(s.push(&c.iter().collect::<String>()));
                    }
                    out.extend(s.finish());
                    assert!(!out.contains(value), "{text:?} by {n} -> {out:?}");
                }
            }
        }
    }
}

/// Rule A: the JSON reading is a superset of the display reading on raw bodies; ordinary
/// text is unchanged and nothing masked before becomes readable.
#[cfg(test)]
mod json_reading_rule_tests {
    use super::SecretRedactor;
    use std::collections::HashMap;

    const SECRET_VALUES: &[(&str, &str)] = &[
        ("P_KEY_A", "Qa7SyNtHeTiCbLuEcEdAr9817"),
        ("P_KEY_B", "XyZ9InVeNtEdMaRkErVaLuEAbCdEfGh"),
        ("P_KEY_C", "ZzInVeNtEdMiXeDcAsEaBcDeFgHiJkLm"),
    ];

    struct Rng(u64);
    impl Rng {
        fn next(&mut self) -> u64 {
            self.0 ^= self.0 << 13;
            self.0 ^= self.0 >> 7;
            self.0 ^= self.0 << 17;
            self.0.wrapping_mul(0x2545_F491_4F6C_DD1D)
        }
        fn below(&mut self, n: usize) -> usize {
            (self.next() % n as u64) as usize
        }
        fn chars(&mut self, alphabet: &[u8], len: usize) -> String {
            (0..len)
                .map(|_| alphabet[self.below(alphabet.len())] as char)
                .collect()
        }
        fn piece(&mut self, alphabet: &[u8], max: usize) -> String {
            let len = self.below(max.max(1));
            self.chars(alphabet, len)
        }
    }

    fn redactor() -> SecretRedactor {
        let map: HashMap<String, String> = SECRET_VALUES
            .iter()
            .map(|(k, v)| ((*k).to_string(), (*v).to_string()))
            .collect();
        SecretRedactor::new(&map)
    }

    fn escaped_all(s: &str) -> String {
        s.encode_utf16().map(|u| format!("\\u{u:04x}")).collect()
    }

    fn escaped_some(rng: &mut Rng, s: &str) -> String {
        let mut out = String::new();
        for (i, c) in s.chars().enumerate() {
            if rng.below(3) == 0 || (i == 0 && rng.below(2) == 0) {
                for u in c.encode_utf16(&mut [0; 2]).iter() {
                    out.push_str(&format!("\\u{u:04x}"));
                }
            } else {
                out.push(c);
            }
        }
        out
    }

    fn shown(out: &str, value: &str) -> bool {
        value.len() >= 5 && (0..value.len() - 4).any(|i| out.contains(&value[i..i + 5]))
    }

    fn shape(rng: &mut Rng) -> String {
        let body = rng.chars(b"ABCDEFGHJKLMNPQRSTUVWXYZ", 32);
        match rng.below(4) {
            0 => format!("ghp_{body}"),
            1 => format!("sk-ant-api03-{body}"),
            2 => format!("xoxb-{body}"),
            _ => format!("AKIA{}", rng.chars(b"ABCDEFGHJKLMNPQRSTUVWXYZ23456789", 16)),
        }
    }

    #[test]
    fn random_old_new_comparison_masks_superset_and_keeps_ordinary_text() {
        let r = redactor();
        let mut rng = Rng(0x0A0A_0601_5EED_2026);
        let (mut ordinary, mut ordinary_same) = (0usize, 0usize);
        let (mut masked, mut old_leaks, mut new_leaks, mut masked_more) =
            (0usize, 0usize, 0usize, 0usize);
        let mut families = std::collections::BTreeMap::<usize, (usize, usize, usize)>::new();
        for n in 0..20_000usize {
            // Families: 0 ordinary; 1 registered literal; 2 registered fully escaped;
            // 3 registered partly escaped; 4 vendor-shaped literal/escaped; 5 registered
            // split by an escaped invisible character; 6 vendor-shaped split by an escaped
            // invisible/control character; 7 text cut through a value before redaction.
            // Family 7 keeps a fragment in both old and new (the outer cut hid it from the
            // redactor); it is not a spelling the new reading opens.
            let family = rng.below(8);
            let mut watch: Vec<String> = Vec::new();
            let mut text = match family {
                0 => rng.chars(b"abcdefghijklmnopqrstuvwxyz 0123456789.,:;[](){}\n\t", 160),
                1 => {
                    let (_, s) = SECRET_VALUES[rng.below(SECRET_VALUES.len())];
                    watch.push(s.to_string());
                    format!(
                        "{}{}{}",
                        rng.piece(b"abcdef 012", 160),
                        s,
                        rng.piece(b"xyz 789", 160)
                    )
                }
                2 => {
                    let (_, s) = SECRET_VALUES[rng.below(SECRET_VALUES.len())];
                    let spelled = escaped_all(s);
                    watch.extend([s.to_string(), spelled.clone()]);
                    format!(
                        "{{\"message\":\"bad {spelled} here\"}} {}",
                        rng.piece(b"abc 123", 60)
                    )
                }
                3 => {
                    let (_, s) = SECRET_VALUES[rng.below(SECRET_VALUES.len())];
                    let spelled = escaped_some(&mut rng, s);
                    watch.extend([s.to_string(), spelled.clone()]);
                    format!("url x={} {}", spelled, rng.piece(b"abc 123", 80))
                }
                4 => {
                    let s = shape(&mut rng);
                    let spelled = match rng.below(3) {
                        0 => s.clone(),
                        1 => escaped_all(&s),
                        _ => escaped_some(&mut rng, &s),
                    };
                    watch.extend([s.clone(), spelled.clone()]);
                    format!("{{\"error\":{{\"message\":\"bad {spelled} here\"}}}}",)
                }
                5 => {
                    let (_, s) = SECRET_VALUES[rng.below(SECRET_VALUES.len())];
                    let at = 4 + rng.below(s.len().saturating_sub(6));
                    let hidden = ["\\u200b", "\\u200d", "\\u2060"][rng.below(3)];
                    let spelled = format!("{}{}{}", &s[..at], hidden, &s[at..]);
                    watch.extend([s.to_string(), spelled.clone()]);
                    format!("bad {spelled} key {spelled}",)
                }
                6 => {
                    let s = shape(&mut rng);
                    let at = 5 + rng.below(s.len().saturating_sub(8));
                    let hidden = ["\\u200b", "\\u200d", "\\u001b"][rng.below(3)];
                    let spelled = format!("{}{}{}", &s[..at], hidden, &s[at..]);
                    watch.extend([s.clone(), spelled.clone()]);
                    format!("bad {spelled} end",)
                }
                _ => {
                    let (_, s) = SECRET_VALUES[rng.below(SECRET_VALUES.len())];
                    let spelled = if rng.below(2) == 0 {
                        s.to_string()
                    } else {
                        escaped_all(s)
                    };
                    watch.extend([s.to_string(), spelled.clone()]);
                    let mut whole = format!(
                        "{}{}{}",
                        rng.piece(b"abcdef 012", 200),
                        spelled,
                        rng.piece(b"xyz 789", 200)
                    );
                    let cut = whole
                        .char_indices()
                        .nth(rng.below(whole.chars().count().max(1)))
                        .map_or(whole.len(), |(i, _)| i);
                    whole.truncate(cut);
                    whole
                }
            };
            text.truncate(text.floor_char_boundary(text.len()));
            let old = r.redact_for_display(&text);
            let new = r.redact_for_display_json(&text);
            if family == 0 {
                ordinary += 1;
                if old == new {
                    ordinary_same += 1;
                } else {
                    panic!("ordinary changed at #{n}: {text:?}\nold {old:?}\nnew {new:?}");
                }
            }
            let mut any_old = false;
            let mut any_new = false;
            let mut grew = false;
            for w in &watch {
                let (a, b) = (shown(&old, w), shown(&new, w));
                any_old |= a;
                any_new |= b;
                assert!(
                    !b || a,
                    "new shows {w:?} old hid it at #{n}: {text:?}\nold {old:?}\nnew {new:?}"
                );
                if a && !b {
                    grew = true;
                }
            }
            if !watch.is_empty() {
                masked += 1;
                old_leaks += usize::from(any_old);
                new_leaks += usize::from(any_new);
                masked_more += usize::from(grew);
                let entry = families.entry(family).or_default();
                entry.0 += 1;
                entry.1 += usize::from(any_old);
                entry.2 += usize::from(any_new);
            }
        }
        eprintln!(
            "A random: 20000 texts, ordinary {ordinary} unchanged {ordinary_same}, masked \
             {masked}, old_leaks {old_leaks}, new_leaks {new_leaks}, masked_more {masked_more}, \
             families {families:?}"
        );
        assert_eq!(ordinary, ordinary_same);
        assert!(masked_more > 0);
    }
}
