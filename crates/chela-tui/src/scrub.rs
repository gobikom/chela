//! chela#1075 B21 (3b): credential scrubbing for text the TUI renders.
//!
//! The producer (`chela`) already scrubs what it emits. On Unix, display rows also use its
//! shape spans on the whole text, before cleaning or shortening it. The light byte scan adds
//! the TUI's existing masks, including on the cleaned view. Neither scan reads the other's
//! replacements; the producer's final mask runs after both. The shared corpus
//! `ci/fixtures/scrub-corpus.tsv` tests the light scan.
//!
//! Covered by the light scan: auth header values (`Authorization`, `Proxy-Authorization`,
//! `X-Api-Key`, `Private-Token`, with `:`, `=` or `=>`, quoted or JSON-escaped), `Bearer <run>`,
//! and the GitHub, GitLab, OpenAI/Anthropic and Slack token prefixes.
//! The producer spans add more shapes (the corpus `full` rows); only the producer can mask
//! registered values by name, since the TUI has no access to its registered values.

type Mask = (usize, usize, &'static str);

#[cfg(unix)]
fn display_shapes(text: &str, extra: Vec<Mask>) -> String {
    use chela_context::redactor::SecretRedactor;
    use chela_transport::scrub::{self as producer, Span};
    use std::sync::LazyLock;

    static SHAPES: LazyLock<SecretRedactor> =
        LazyLock::new(|| SecretRedactor::new(&Default::default()));
    let masked = producer::whole_text(|| {
        SHAPES.withhold(text, &|text| {
            let mut spans = SHAPES.display_json_sink_spans(text);
            spans.extend(extra.iter().map(|&(start, end, label)| Span {
                range: start..end,
                label: label.into(),
                known: false,
            }));
            producer::replace_spans(text, spans)
        })
    });
    final_mask(masked)
}

#[cfg(unix)]
fn final_mask(text: String) -> String {
    match chela_transport::scrub::final_mask(&text) {
        std::borrow::Cow::Owned(masked) => masked,
        std::borrow::Cow::Borrowed(_) => text,
    }
}

#[cfg(not(unix))]
fn final_mask(text: String) -> String {
    text
}

#[cfg(not(unix))]
fn display_shapes(text: &str, extra: Vec<Mask>) -> String {
    replace(text, extra).0
}

pub fn display_raw(text: &str) -> String {
    display_shapes(text, light_spans(text).collect())
}

/// Keep the old masks on the cleaned view by mapping their ranges back to the source.
pub fn display(text: &str) -> String {
    let mut at = Vec::new();
    let cleaned = crate::events::sanitize_with_origin(text, |i, c| {
        at.extend(std::iter::repeat_n(i, c.len_utf8()))
    });
    let masks = light_spans(text).chain(light_spans(&cleaned).map(|(a, z, label)| {
        let end = at[z - 1];
        (
            at[a],
            end + text[end..].chars().next().unwrap().len_utf8(),
            label,
        )
    }));
    // Cleaning can join a token that a dropped character split: the final mask runs again.
    final_mask(crate::events::sanitize(display_shapes(
        text,
        masks.collect(),
    )))
}

fn light_spans(text: &str) -> impl Iterator<Item = (usize, usize, &'static str)> {
    spans_with(text, true)
        .into_iter()
        .chain(spans_with(text, false))
}

/// Header names whose value is a credential whole.
const HEADERS: [&str; 4] = [
    "authorization",
    "proxy-authorization",
    "x-api-key",
    "private-token",
];

/// `(prefix, minimum run, run charset includes '_', label)`: the run follows the prefix.
const PREFIXES: [(&str, usize, bool, &str); 8] = [
    ("ghp_", 20, true, "github-token"),
    ("gho_", 20, true, "github-token"),
    ("ghu_", 20, true, "github-token"),
    ("ghs_", 20, true, "github-token"),
    ("ghr_", 20, true, "github-token"),
    ("github_pat_", 20, true, "github-token"),
    ("glpat-", 20, true, "gitlab-token"),
    ("xapp-", 10, false, "slack-token"),
];

fn is_word(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}

/// Whether a word may start at `i`: not after a word character, but a JSON-escaped break or
/// tab (`\n`, `\r`, `\t` as text) before it is a boundary (chela#67), and so is a colour code,
/// with its ESC or as the `[31m` that `sanitize` leaves of one (chela#52).
fn word_start(b: &[u8], i: usize) -> bool {
    i == 0
        || !is_word(b[i - 1])
        || i >= 2 && b[i - 2] == b'\\' && matches!(b[i - 1], b'n' | b'r' | b't')
        || b[i - 1].is_ascii_alphabetic() && {
            let params = |c: &&u8| matches!(c, b'0'..=b'?');
            let n = b[..i - 1].iter().rev().take_while(params).count();
            b[..i - 1 - n].last() == Some(&b'[')
        }
}

/// chela#54: the length of the run of whole `[REDACTED:<label>]` markers at `at`, 0 when none
/// starts there. A marker exempts exactly its own bytes: a value that is more than whole
/// markers (a marker with anything glued to it) is masked, whoever wrote the marker.
fn marker_run(b: &[u8], at: usize) -> usize {
    let mut end = at;
    while b[end..].starts_with(b"[REDACTED:") {
        let body = end + b"[REDACTED:".len();
        let hay = &b[body..b.len().min(body + 256)];
        match hay.iter().position(|c| *c == b']') {
            Some(n) if n > 0 && !hay[..n].windows(10).any(|w| w == b"[REDACTED:") => {
                end = body + n + 1;
            }
            _ => break,
        }
    }
    end - at
}

/// Length of the run of bytes at `from` that satisfy `ok`.
fn run(b: &[u8], from: usize, ok: impl Fn(u8) -> bool) -> usize {
    b[from..].iter().take_while(|&&c| ok(c)).count()
}

fn key_char(c: u8) -> bool {
    c.is_ascii_alphanumeric() || matches!(c, b'_' | b'-')
}

fn slack_char(c: u8) -> bool {
    c.is_ascii_alphanumeric() || c == b'-'
}

fn bearer_char(c: u8) -> bool {
    c.is_ascii_alphanumeric() || b"._~+/=-".contains(&c)
}

/// A header-value token: no whitespace, quote, backslash or shell metacharacter.
fn token_char(c: u8) -> bool {
    !c.is_ascii_whitespace() && !b"\"'\\;|&<>()$`".contains(&c)
}

/// Run lengths of one character class, remembered so that a query inside a run already
/// measured costs nothing: queries only move forward, so every byte is measured once per
/// class and the whole scan stays linear (`sk-sk-sk-…` made a naive scan quadratic).
struct Memo<F: Fn(u8) -> bool> {
    ok: F,
    /// The last measured run, as `start..end`.
    last: (usize, usize),
}

impl<F: Fn(u8) -> bool> Memo<F> {
    fn new(ok: F) -> Self {
        Self { ok, last: (0, 0) }
    }

    fn run(&mut self, b: &[u8], from: usize) -> usize {
        if from >= self.last.0 && from < self.last.1 {
            return self.last.1 - from;
        }
        let n = run(b, from, &self.ok);
        self.last = (from, from + n);
        n
    }
}

const FINAL_MARKERS: [&[u8]; 3] = [
    b"[REDACTED:square-token]",
    b"[REDACTED:docker-token]",
    b"[REDACTED:stripe-key]",
];

/// `text` with credential shapes replaced by `[REDACTED:<label>]`, and how many were.
#[cfg(test)]
pub fn scrub_counted(text: &str) -> (String, usize) {
    // The legacy spans and the new ones, both found on the original and merged once, so no
    // byte the legacy scrub hides can show (chela#66 round 2).
    let mut spans = spans_with(text, true);
    spans.extend(spans_with(text, false));
    replace(text, spans)
}

/// [`spans_with`] applied: the legacy scrub alone when `legacy`.
#[cfg(test)]
fn scrub_with(text: &str, legacy: bool) -> (String, usize) {
    replace(text, spans_with(text, legacy))
}

/// [`scrub_counted`]; `legacy` reads origin/main's rules before chela#67 and #54 (a word starts
/// after a non-word byte only, a marker prefix exempts the whole value). It is the reference
/// the tests hold the new scrub to: it must hide every byte the legacy one hides.
fn spans_with(text: &str, legacy: bool) -> Vec<(usize, usize, &'static str)> {
    let b = text.as_bytes();
    let mut spans: Vec<(usize, usize, &'static str)> = Vec::new();
    let (mut keys, mut slack, mut bearer, mut tokens) = (
        Memo::new(key_char),
        Memo::new(slack_char),
        Memo::new(bearer_char),
        Memo::new(token_char),
    );
    for i in 0..b.len() {
        let word_start = if legacy {
            i == 0 || !is_word(b[i - 1])
        } else {
            word_start(b, i)
        };
        if let Some((from, to)) = header_value(b, i, word_start, &mut tokens, legacy) {
            spans.push((from, to, "auth-header"));
        }
        if word_start && b[i..].len() >= 7 && b[i..i + 6].eq_ignore_ascii_case(b"bearer") {
            let mut at = i + 6;
            let gap = run(b, at, |c| c == b' ' || c == b'\t');
            if gap > 0 {
                at += gap;
                at += run(b, at, |c| c == b'\\');
                if b.get(at).is_some_and(|c| matches!(c, b'"' | b'\'')) {
                    at += 1;
                }
                let mut n = bearer.run(b, at);
                while let Some(m) = FINAL_MARKERS.iter().find(|m| b[at + n..].starts_with(m)) {
                    n += m.len() + bearer.run(b, at + n + m.len());
                }
                if n >= 16 && !FINAL_MARKERS.contains(&&b[at..at + n]) {
                    spans.push((at, at + n, "auth"));
                }
            }
        }
        for (prefix, min, underscore, label) in PREFIXES {
            if b[i..].starts_with(prefix.as_bytes()) {
                let at = i + prefix.len();
                let n = if underscore {
                    keys.run(b, at)
                } else {
                    slack.run(b, at)
                };
                if n >= min {
                    spans.push((i, at + n, label));
                }
            }
        }
        // `sk-`, `sk-ant-`, `sk-proj-`: unglued only (a glued run is a producer-scrub case).
        if word_start && b[i..].starts_with(b"sk-") {
            let n = keys.run(b, i + 3);
            if n >= 20 {
                spans.push((i, i + 3 + n, "api-key"));
            }
        }
        if b[i..].starts_with(b"xox")
            && b.len() > i + 4
            && b"abposr".contains(&b[i + 3])
            && b[i + 4] == b'-'
        {
            let n = slack.run(b, i + 5);
            if n >= 10 {
                spans.push((i, i + 5 + n, "slack-token"));
            }
        }
        // chela#545: the last mask of chela-transport can end a key early: hide the rest of it.
        if !legacy && key_char(b[i]) && FINAL_MARKERS.iter().any(|m| b[..i].ends_with(m)) {
            spans.push((i, i + bearer.run(b, i), "token"));
        }
    }
    spans
}

/// The value span of an auth header starting at `i`: the name, an optional (escaped) quote,
/// whitespace, `=>` / `:` / `=`, whitespace, an optional (escaped) quote, then the value. A
/// quoted value ends at a quote, backslash or line end; an unquoted one is a scheme word and
/// one token, or one token, so the command text after it stays visible. An already-masked
/// value is not a match.
fn header_value(
    b: &[u8],
    i: usize,
    word_start: bool,
    tokens: &mut Memo<impl Fn(u8) -> bool>,
    legacy: bool,
) -> Option<(usize, usize)> {
    if !word_start {
        return None;
    }
    let name = HEADERS.iter().find(|h| {
        b[i..].len() >= h.len() && b[i..i + h.len()].eq_ignore_ascii_case(h.as_bytes())
    })?;
    let mut at = i + name.len();
    at += run(b, at, |c| c == b'\\');
    if b.get(at).is_some_and(|c| matches!(c, b'"' | b'\'')) {
        at += 1;
    }
    at += run(b, at, |c| c.is_ascii_whitespace());
    if b[at..].starts_with(b"=>") {
        at += 2;
    } else if b.get(at).is_some_and(|c| matches!(c, b':' | b'=')) {
        at += 1;
    } else {
        return None;
    }
    at += run(b, at, |c| c.is_ascii_whitespace());
    at += run(b, at, |c| c == b'\\');
    let quoted = b.get(at).is_some_and(|c| matches!(c, b'"' | b'\''));
    if quoted {
        at += 1;
    }
    // chela#54: whole markers alone are a masked value; a marker with bytes glued to it is not.
    let marked = marker_run(b, at);
    if legacy && b[at..].starts_with(b"[REDACTED:") {
        return None;
    }
    if quoted {
        let n = run(b, at, |c| {
            !matches!(c, b'"' | b'\'' | b'\\' | b'\r' | b'\n')
        });
        return (n > 0 && n != marked && !b[at].is_ascii_whitespace()).then_some((at, at + n));
    }
    let first = tokens.run(b, at);
    if first == 0 || first == marked {
        return None;
    }
    let word = &b[at..at + first];
    let schemes: [&[u8]; 7] = [
        b"bearer",
        b"basic",
        b"token",
        b"digest",
        b"bot",
        b"apikey",
        b"negotiate",
    ];
    if schemes.iter().any(|w| word.eq_ignore_ascii_case(w)) {
        let gap = run(b, at + first, |c| c == b' ' || c == b'\t');
        let next = at + first + gap;
        if gap > 0 && b.get(next).is_some_and(|&c| token_char(c)) {
            return Some((at, next + tokens.run(b, next)));
        }
    }
    Some((at, at + first))
}

/// Merge overlapping spans and replace each merged span once.
#[cfg(any(test, not(unix)))]
fn replace(text: &str, mut spans: Vec<Mask>) -> (String, usize) {
    spans.sort_by_key(|s| (s.0, std::cmp::Reverse(s.1)));
    let mut out = String::with_capacity(text.len());
    let (mut cursor, mut count, mut i) = (0, 0, 0);
    while i < spans.len() {
        let (start, mut end, label) = spans[i];
        i += 1;
        while i < spans.len() && spans[i].0 < end {
            end = end.max(spans[i].1);
            i += 1;
        }
        out.push_str(&text[cursor..start]);
        out.push_str("[REDACTED:");
        out.push_str(label);
        out.push(']');
        cursor = end;
        count += 1;
    }
    out.push_str(&text[cursor..]);
    (out, count)
}

/// `text` with credential shapes replaced by `[REDACTED:<label>]`.
#[cfg(test)]
pub fn scrub(text: &str) -> String {
    scrub_counted(text).0
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The shared corpus: every `both` row is hidden, every `stays` row unchanged. The
    /// `full` rows are only counted, so what this scrub omits stays explicit.
    #[test]
    fn corpus_rows_hold_for_the_light_scrub() {
        let corpus = include_str!("../../../ci/fixtures/scrub-corpus.tsv");
        let (mut both, mut full, mut stays) = (0, 0, 0);
        for line in corpus
            .lines()
            .filter(|l| !l.starts_with('#') && !l.is_empty())
        {
            let mut cols = line.splitn(4, '\t');
            let (kind, input, secret, tail) = (
                cols.next().unwrap(),
                cols.next().expect("input column"),
                cols.next().unwrap_or(""),
                cols.next().unwrap_or(""),
            );
            match kind {
                "both" => {
                    both += 1;
                    let out = scrub(input);
                    assert!(!out.contains(secret), "{input} -> {out}");
                    assert!(out.contains("[REDACTED:"), "{input} -> {out}");
                }
                "tail" => {
                    let out = scrub(input);
                    assert!(!out.contains(secret), "{input} -> {out}");
                    assert!(out.contains("[REDACTED:"), "{input} -> {out}");
                    assert!(out.contains(tail), "tail kept: {input} -> {out}");
                }
                "full" => full += 1,
                "stays" => {
                    stays += 1;
                    assert_eq!(scrub(input), input);
                }
                other => panic!("unknown corpus kind {other:?}"),
            }
        }
        assert!(
            both >= 10 && full >= 3 && stays >= 5,
            "{both}/{full}/{stays}"
        );
    }

    #[cfg(unix)]
    #[test]
    fn rows_mask_whole_text_before_display() {
        let left = "Ab3".repeat(2);
        let right = "Zq8".repeat(9);
        for gap in ["\t", "\n", "\r\n"] {
            let text = format!("before {}{gap}{left}{right} after", ["gh", "p_"].concat());
            let row = crate::queue::shown(&text);
            assert!(!row.contains(&left) && !row.contains(&right));
            assert!(row.contains("[REDACTED:") && row.ends_with(" after"));
        }
        for (prefix, size, label) in [
            ("sq0atp-", 22, "square-token"),
            ("sq0csp-", 43, "square-token"),
            ("dckr_pat_", 27, "docker-token"),
            (&["rk", "_test_"].concat(), 35, "stripe-key"),
        ] {
            let text = format!("before {prefix}{} after", &"Ab3".repeat(15)[..size]);
            let masked = format!("before [REDACTED:{label}] after");
            assert_eq!(crate::queue::shown(&text), masked);
            assert_eq!(crate::queue::shown(&masked), masked);
            let split = text.replacen(&prefix[2..], &format!("\u{1}{}", &prefix[2..]), 1);
            assert_eq!(crate::queue::shown(&split), masked);
        }
        let ordinary = "let a = 1;\nlet b = a + 2;\nname\tvalue\nfoo\tbar\nภาษาไทย";
        assert_eq!(crate::queue::shown(ordinary), ordinary.replace('\t', " "));
    }

    #[test]
    fn display_does_not_unmask_old_matches() {
        let mut state = 0xa5b7_8672_u32;
        let separators = [" ", "\t", "\n", "\r\n", "\x1b", "•", "", "  "];
        for i in 0..512 {
            let secret = format!("Zq8{:08x}{}", i, "Ab4".repeat(8));
            let prefix = ["Authorization: Bearer", "X-Api-Key:", "Bearer", "ghp_"][i % 4];
            let mut gap = || {
                state ^= state << 13;
                state ^= state >> 17;
                state ^= state << 5;
                separators[state as usize % separators.len()]
            };
            // Half of the texts also have a gap inside the prefix, which cleaning can join.
            let (head, tail) = prefix.split_at(3);
            let inner = if i % 8 < 4 { "" } else { gap() };
            let text = format!(
                "before{}{head}{inner}{tail}{}{secret}{}after",
                gap(),
                gap(),
                gap()
            );
            let old = scrub(&crate::events::sanitize(text.clone()));
            if !old.contains(&secret) {
                assert!(
                    !display(&text).contains(&secret),
                    "legacy mask lost in case {i}"
                );
            }
            if !scrub(&text).contains(&secret) {
                assert!(
                    !display_raw(&text).contains(&secret),
                    "raw legacy mask lost in case {i}"
                );
            }
        }
    }

    #[test]
    fn counts_each_hidden_part_and_keeps_names_readable() {
        let v = "Zq8".repeat(8);
        let ghp = format!("ghp_{}", "F".repeat(36));
        let (out, n) = scrub_counted(&format!("Authorization: Bearer {v}\nand {ghp}"));
        assert_eq!(n, 2, "{out}");
        assert!(
            out.starts_with("Authorization: [REDACTED:auth-header]"),
            "{out}"
        );
        assert_eq!(scrub_counted("echo hello").1, 0);
    }

    #[test]
    fn json_escaped_header_and_thai_text() {
        let v = "Zq8".repeat(8);
        let out = scrub(&format!(r#"{{\"x-api-key\": \"{v}\"}}"#));
        assert!(!out.contains(&v), "{out}");
        let thai = "สวัสดีครับ token Authorization";
        assert_eq!(scrub(thai), thai);
    }

    /// A scrubbed text is a fixed point, and a text with no match is returned unchanged.
    #[test]
    fn scrub_is_a_fixed_point() {
        let v = "Zq8".repeat(8);
        let once = scrub(&format!("Authorization: {v} ghp_{}", "F".repeat(30)));
        assert_eq!(scrub(&once), once);
    }

    /// B21 round 1: an already-masked header is not matched again, and the text after the
    /// marker is left alone.
    #[test]
    fn a_marker_is_not_scrubbed_again() {
        let line = "curl -H Authorization: [REDACTED:auth-header] https://example.invalid/";
        assert_eq!(scrub_counted(line), (line.to_string(), 0));
    }

    /// B21 round 1 / chela#1318: a long adversarial run is scanned in linear time, not once
    /// per position. Judged by the one shared `scales_linearly` (chela#164).
    ///
    /// chela#513: 4n against a bound of 8x left no room. The unloaded 4n/n ratio of the `sk-`
    /// shape is already ~5.8 (linear is 4), and a loaded host pushed it to 13: the ~50 ms small
    /// run still finds an unpreempted slice, the ~0.4 s big run never does, so wall time
    /// inflates the big side only. The 20 s budget floor was not the cause (a small round is
    /// ~50 ms, so the rounds are capped by `SCALE_ROUNDS`, not by the budget). A bigger gap
    /// between the sizes dwarfs that inflation: 16n must cost under 128x n, where linear is
    /// 16 (~25 measured unloaded, ~75 under 2x oversubscription) and quadratic is 256.
    #[test]
    fn scrub_is_linear_on_adversarial_input() {
        use crate::scale_budget::scales_linearly;
        use std::time::Instant;
        // (unit, n). The big size is 16n.
        let shapes: [(&str, usize); 5] = [
            ("sk-", 25_000),
            ("Authorization:", 12_500),
            ("xox", 25_000),
            ("ghp_", 25_000),
            ("Bearer ", 12_500),
        ];
        for (unit, n) in shapes {
            let time = |reps: usize| {
                let input = unit.repeat(reps);
                let started = Instant::now();
                let (out, count) = scrub_counted(&input);
                let elapsed = started.elapsed();
                assert!(count <= input.len() / 3 && !out.is_empty());
                elapsed
            };
            let result = scales_linearly(time, n, n * 16, 128);
            assert!(result.is_ok(), "{unit:?}: {result:?} is not under 128x");
        }
    }

    /// B21 round 1: Thai text next to a header or a token neither panics nor is eaten.
    #[test]
    fn thai_next_to_a_header_or_token_is_kept() {
        let fake = format!("ghp_{}", "F".repeat(36));
        let out = scrub(&format!("ข้อความ {fake} จบ"));
        assert!(
            !out.contains(&fake) && out.contains("ข้อความ") && out.contains("จบ"),
            "{out}"
        );
        let out = scrub("Authorization: สวัสดี ครับ");
        assert!(out.contains("ครับ"), "{out}");
        let out = scrub(&format!("Authorization:{fake}สวัสดี"));
        assert!(!out.contains(&fake), "{out}");
    }

    /// chela#1091 E10: a non-ASCII char glued right before and right after each token shape
    /// is masked, and the neighbours stay intact.
    #[test]
    fn e10_adjacent_non_ascii_neighbours_do_not_hide_or_eat_tokens() {
        // AWS key ids are a documented omission of this light scrub (corpus `full` row); the
        // producer's `pattern_scrub` matrix covers them.
        let shapes: [(&str, String, bool); 4] = [
            ("ghp", format!("ghp_{}", "F".repeat(36)), true),
            ("sk-ant", format!("sk-ant-api03-{}", "Ab1".repeat(14)), true),
            (
                "xoxb",
                "xoxb-123456789012-123456789012-abcdefABCDEF1234567890ab".to_string(),
                true,
            ),
            ("bearer", format!("Bearer {}", "Zq8".repeat(8)), false),
        ];
        for n in ["ก", "ب", "中", "🔑", "é", "\u{301}"] {
            for (name, tok, glue_before) in &shapes {
                let secret = tok.strip_prefix("Bearer ").unwrap_or(tok);
                let after = scrub(&format!("x {tok}{n} y"));
                assert!(!after.contains(secret), "{name} after {n:?}: {after}");
                assert!(
                    after.contains(&format!("{n} y")),
                    "{name} after {n:?} kept: {after}"
                );
                if *glue_before {
                    let before = scrub(&format!("x {n}{tok} y"));
                    assert!(!before.contains(secret), "{name} before {n:?}: {before}");
                    assert!(
                        before.contains(&format!("x {n}")),
                        "{name} before {n:?} kept: {before}"
                    );
                }
            }
        }
    }

    /// chela#545: the last mask of chela can end a value early; the rest of it stays hidden,
    /// and text that only stands next to a marker is left alone.
    #[test]
    fn the_rest_of_a_key_after_a_final_marker_is_hidden() {
        for marker in ["[REDACTED:square-token]", "[REDACTED:docker-token]"] {
            for rest in [
                "npm_Zq8Zq8Zq8",
                "hf_Zq8Zq8",
                "sk_live_Zq8",
                "pi-Zq8Zq8.Zq8=",
                "Zq8",
                "-Zq8",
                "_Zq8",
            ] {
                for before in ["", "Bearer ", "key=", "x-api-key: ", "a "] {
                    let input = format!("{before}{marker}{rest} end");
                    let out = scrub(&input);
                    assert!(!out.contains("Zq8"), "{input} -> {out}");
                    assert!(out.ends_with(" end"), "{input} -> {out}");
                    assert_eq!(scrub(&out), out, "fixed point {input}");
                }
            }
            for (input, want) in [
                (
                    format!("{marker}Zq8, x"),
                    format!("{marker}[REDACTED:token], x"),
                ),
                (
                    format!("{marker}Zq8: x"),
                    format!("{marker}[REDACTED:token]: x"),
                ),
            ] {
                assert_eq!(scrub(&input), want);
            }
            // A `Bearer` value goes on over the marker, whatever byte comes next.
            for name in [
                "Bearer ",
                "bearer  ",
                "BEARER\t",
                "Bearer \"",
                "Bearer \\\"",
            ] {
                for sep in [".", "+", "/", "=", "~", "a"] {
                    for value in [
                        format!("{marker}{sep}Zq8Zq8"),
                        format!("Zq8.{marker}"),
                        format!("Zq8{marker}{sep}Zq8{marker}{marker}{sep}Zq8"),
                    ] {
                        let want = format!("{name}[REDACTED:auth] end");
                        assert_eq!(scrub(&format!("{name}{value} end")), want);
                        assert_eq!(scrub(&want), want);
                    }
                }
            }
            for same in [
                format!("token {marker} was used"),
                format!("Bearer {marker} was used"),
                format!("({marker}), {marker}. {marker}: x \"{marker}\""),
                format!("{marker}{marker}\n{marker}/v1"),
                "[REDACTED:MY_KEY]_suffix".to_string(),
                "[REDACTED:gitlab-token]_suffix".to_string(),
            ] {
                assert_eq!(scrub(&same), same);
            }
        }
    }

    /// chela#545: `FINAL_MARKERS` here are the markers chela-transport writes.
    #[cfg(unix)]
    #[test]
    fn the_final_markers_are_those_of_the_last_mask() {
        let square = format!("sq0{}-{}", "atp", "Kv9wPq2RtZ7mXa4LxYz012");
        let docker = format!("dckr_{}_{}", "pat", "Kv9wPq2RtZ7mXa4LxYz01234567");
        for (key, marker) in [(square, FINAL_MARKERS[0]), (docker, FINAL_MARKERS[1])] {
            let masked =
                chela_transport::scrub::final_mask(&format!("{key}Zq8Zq8 end")).into_owned();
            let marker = std::str::from_utf8(marker).unwrap();
            assert_eq!(masked, format!("{marker}Zq8Zq8 end"));
            assert_eq!(scrub(&masked), format!("{marker}[REDACTED:token] end"));
        }
    }

    /// chela#54: a marker exempts its own bytes only; bytes glued to it are a value.
    #[test]
    fn a_marker_exempts_only_its_own_bytes() {
        let v = "Zq8".repeat(8);
        for input in [
            format!("Authorization: [REDACTED:auth-header]{v}"),
            format!("x-api-key: [REDACTED:auth-header][REDACTED:auth-header]{v}"),
            format!(r#"{{"x-api-key":"[REDACTED:auth-header]{v}"}}"#),
            format!(r#"curl -H "Authorization: [REDACTED:x]{v}" u"#),
        ] {
            let out = scrub(&input);
            assert!(!out.contains(&v), "{input} -> {out}");
            assert!(out.contains("[REDACTED:"), "{input} -> {out}");
            assert_eq!(scrub(&out), out, "fixed point {input}");
        }
        for same in [
            "Authorization: [REDACTED:auth-header]",
            "Authorization: [REDACTED:auth-header] https://h.invalid -d x",
            "Authorization: [REDACTED:auth-header];rm -rf ~",
            r#"{"x-api-key":"[REDACTED:auth-header]"}"#,
        ] {
            assert_eq!(scrub(same), same);
        }
    }

    /// chela#66 round 1: the new scrub hides every byte the legacy one (origin/main's rules)
    /// hides, on seeded random text mixing the shapes.
    #[test]
    fn the_scrub_is_a_superset_of_the_legacy_one() {
        let (mut x, mut leaked) = (0x2545_f491_4f6c_dd1du64, 0);
        let mut next = move |n: usize| {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            (x % n as u64) as usize
        };
        let parts = [
            "Authorization: ",
            "x-api-key:",
            "X-Api-Key: ",
            "Bearer ",
            "Basic ",
            "Foo ",
            "\\n",
            "\\r\\n",
            "\\t",
            "\n",
            " ",
            "[REDACTED:auth-header]",
            "[REDACTED:x]",
            "\"",
            "'",
            "Zq8Zq8Zq8Zq8Zq8Zq8",
            "ghp_Zq8Zq8Zq8Zq8Zq8Zq8Zq8Zq8Zq8Zq8",
            ",",
            ":",
            "=",
            "tail",
            "password: ",
            "token=",
            ";rm",
            "{\"",
            "curl -H ",
            "\r",
            "\u{a0}",
            "\u{c}",
            "\u{b}",
            "\u{2028}",
            "\u{2029}",
            "\u{1b}[31m",
            "[0m",
            "sk-ant-Zq8Zq8Zq8Zq8Zq8Zq8Zq8Zq8",
            "\u{85}",
        ];
        for _ in 0..4000 {
            let text: String = (0..1 + next(9)).map(|_| parts[next(parts.len())]).collect();
            let (old, new) = (scrub_with(&text, true).0, scrub_with(&text, false).0);
            let strip = |t: &str| {
                let (mut out, mut rest) = (String::new(), t);
                while let Some(i) = rest.find("[REDACTED:") {
                    out.push_str(&rest[..i]);
                    rest = rest[i..].find(']').map_or("", |j| &rest[i + j + 1..]);
                }
                out + rest
            };
            // Every byte of the input visible in the new output is visible in the old one.
            let (o, n) = (strip(&old), strip(&new));
            let mut it = o.chars();
            if !n.chars().all(|c| it.any(|d| d == c)) {
                leaked += 1;
                assert!(
                    leaked < 1,
                    "new shows what legacy hides: {text:?} -> {old:?} / {new:?}"
                );
            }
        }
    }

    /// chela#52: a key or a header right after a colour code is masked, with the ESC and as
    /// `sanitize` leaves it.
    #[test]
    fn a_key_after_a_colour_code_is_masked() {
        let v = "Zq8".repeat(8);
        for code in ["[31m", "[m", "[1;38:5:196m", "[?25l", "[2K"] {
            for esc in ["", "\u{1b}"] {
                for key in [
                    format!("sk-ant-{v}"),
                    format!("x-api-key: {v}"),
                    format!("Bearer {v}"),
                ] {
                    let out = scrub(&format!("see {esc}{code}{key} end"));
                    assert!(!out.contains(&v), "{esc:?}{code}{key} -> {out}");
                    assert!(out.starts_with(&format!("see {esc}{code}")), "{out}");
                    assert!(out.contains("[REDACTED:"), "{out}");
                }
            }
        }
        // A letter that ends a word, a list or a range is still not a boundary.
        for glued in ["m", "31m", "a[1]m", "[x1m", "(31m"] {
            let text = format!("{glued}sk-ant-{v}");
            assert_eq!(scrub(&text), text);
        }
    }

    /// chela#67: a header after a JSON-escaped line break or tab is a header.
    #[test]
    fn a_header_after_an_escaped_break_is_masked() {
        let v = "Zq8".repeat(8);
        for br in ["\\n", "\\r\\n", "\\t", "\n"] {
            let input = format!(r#"{{"o":"x{br}X-Api-Key: {v}"}}"#);
            let out = scrub(&input);
            assert!(!out.contains(&v), "{input} -> {out}");
            assert!(out.contains("X-Api-Key: [REDACTED:auth-header]"), "{out}");
        }
        // A name inside a word is still not a header.
        let word = format!("xauthorization: {v}");
        assert_eq!(scrub(&word), word);
    }
}
