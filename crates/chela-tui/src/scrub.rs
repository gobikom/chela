//! chela#1075 B21 (3b): a light, self-contained credential scrub for text the TUI renders.
//!
//! The producer (`chela`) already scrubs everything it emits; this is the second layer, for a
//! frame from an older or foreign producer. It has no `chela-transport` dependency (the TUI
//! parses raw NDJSON), so it is hand-written over ASCII bytes. The shared corpus
//! `ci/fixtures/scrub-corpus.tsv` is the contract: every `both` row is hidden here and every
//! `stays` row is unchanged.
//!
//! Covered: auth header values (`Authorization`, `Proxy-Authorization`, `X-Api-Key`,
//! `Private-Token`, with `:`, `=` or `=>`, quoted or JSON-escaped), `Bearer <run>`, and the
//! GitHub, GitLab, OpenAI/Anthropic and Slack token prefixes.
//! Intentionally omitted (the corpus `full` rows): PEM and PuTTY key blocks, JWTs, URL
//! userinfo, AWS key ids and secrets, the `token` keyword, name/value array shapes, a glued
//! `sk-` and known-value redaction. They need multi-line state or are false-positive prone.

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

/// `text` with credential shapes replaced by `[REDACTED:<label>]`, and how many were.
pub fn scrub_counted(text: &str) -> (String, usize) {
    let b = text.as_bytes();
    let mut spans: Vec<(usize, usize, &'static str)> = Vec::new();
    let (mut keys, mut slack, mut bearer, mut tokens) = (
        Memo::new(key_char),
        Memo::new(slack_char),
        Memo::new(bearer_char),
        Memo::new(token_char),
    );
    for i in 0..b.len() {
        let word_start = i == 0 || !is_word(b[i - 1]);
        if let Some((from, to)) = header_value(b, i, word_start, &mut tokens) {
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
                let n = bearer.run(b, at);
                if n >= 16 {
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
    }
    replace(text, spans)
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
    if b[at..].starts_with(b"[REDACTED:") {
        return None;
    }
    if quoted {
        let n = run(b, at, |c| {
            !matches!(c, b'"' | b'\'' | b'\\' | b'\r' | b'\n')
        });
        return (n > 0 && !b[at].is_ascii_whitespace()).then_some((at, at + n));
    }
    let first = tokens.run(b, at);
    if first == 0 {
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
fn replace(text: &str, mut spans: Vec<(usize, usize, &'static str)>) -> (String, usize) {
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
    /// per position. Same ratio as chela-transport `adversarial_shapes_scrub_in_linear_time`
    /// (#1311): the best of several runs at n and 4n must stay under 8× (quadratic is ~16×),
    /// plus a generous absolute ceiling so a busy machine cannot fail a linear scan.
    #[test]
    fn scrub_is_linear_on_adversarial_input() {
        use std::time::{Duration, Instant};
        // (unit, n). 4n is the size the old absolute bound timed.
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
            // chela#62: minimums over several rounds, so one stalled sample under load does
            // not fail the ratio; a quadratic (~16x) fails every round. No slack: the bound is
            // the same 8x as before. A runaway or a hang fails at once.
            let (mut small, mut big) = (Duration::MAX, Duration::MAX);
            let mut linear = false;
            let started = std::time::Instant::now();
            for round in 1..=8 {
                small = small.min((0..3).map(|_| time(n)).min().unwrap_or_default());
                assert!(
                    small < Duration::from_secs(5),
                    "{unit:?} t(n)={small:?} is over the small-size ceiling"
                );
                big = big.min((0..2).map(|_| time(n * 4)).min().unwrap_or_default());
                assert!(
                    big < Duration::from_secs(10),
                    "{unit:?} t(4n)={big:?} over the absolute ceiling"
                );
                if big < small.saturating_mul(8) {
                    linear = true;
                    break;
                }
                // A still-failing check stops after 3 rounds once it has run 20 s.
                if round >= 3 && started.elapsed() > Duration::from_secs(20) {
                    break;
                }
            }
            assert!(
                linear,
                "{unit:?} t(n)={small:?} t(4n)={big:?} ratio={:.2} is not under 8×",
                big.as_secs_f64() / small.as_secs_f64().max(1e-9)
            );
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
}
