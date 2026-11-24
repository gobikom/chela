//! chela#1012/#1014: the credential-shape scrub shared by every terminal sink — tool-result
//! display (via `chela-context`'s `SecretRedactor::redact_for_display`) and the provider /
//! subprocess stderr lines ([`scrub_one_line`]). It lives here, in a crate with no chela-*
//! dependency, so the stderr writers in `chela-providers` and `chela-tools` share the exact
//! patterns the display path uses.
//!
//! Every match is found on the ORIGINAL text, overlapping spans are merged, and each merged
//! span is replaced once. A caller's known-value spans join the same merge, so a short known
//! value inside a token can no longer hide the rest of that token from the pattern pass.

use regex::Regex;
use std::ops::Range;
use std::sync::OnceLock;

/// One span to replace with `[REDACTED:<label>]`. `known` marks a caller-supplied
/// known-value span: its label wins when it covers the whole merged span.
#[derive(Debug, Clone)]
pub struct Span {
    pub range: Range<usize>,
    pub label: String,
    pub known: bool,
}

/// Well-known credential shapes, in priority order. A pattern with a named group `s`
/// replaces only that group (the header name, the auth scheme, the URL scheme stay
/// readable); otherwise the whole match goes. Anchored with minimum lengths, so prose such
/// as "invalid token" or "Authorization required" is left alone. The generic `key=value`
/// heuristic is deliberately absent: it matches source code and fixtures far more than
/// secrets. The GitHub/GitLab/Slack/AWS prefixes are distinctive enough to match mid-word,
/// so a token glued to the surrounding text does not escape.
const PATTERNS: [(&str, &str); 13] = [
    // `_` in the run (B11 r2, N3): back-to-back tokens become one span.
    (r"gh[pousr]_[A-Za-z0-9_]{20,}", "github-token"),
    (r"github_pat_[A-Za-z0-9_]{20,}", "github-token"),
    (r"glpat-[A-Za-z0-9_\-]{20,}", "gitlab-token"),
    (r"\bsk-(?:ant-|proj-)?[A-Za-z0-9_\-]{20,}", "api-key"),
    // Glued to a preceding word: the distinctive sub-prefixes, or a bare mixed-case or
    // digit-bearing run (`glued_sk_is_key` drops an all-lowercase `task-…`).
    (
        r"sk-(?:ant-|proj-|svcacct-|admin-)[A-Za-z0-9_\-]{20,}",
        "api-key",
    ),
    (r"sk-[A-Za-z0-9]{20,}", "api-key"),
    (r"xox[abposr]-[A-Za-z0-9\-]{10,}", "slack-token"),
    (r"(?:AKIA|ASIA)[A-Z0-9]{16}", "aws-key-id"),
    // An optional quote closes the name and opens the value (JSON, a Python dict,
    // `name="v"`), and whitespace may precede the separator. A quote may be
    // backslash-escaped (JSON inside a JSON string), so the value also ends at a backslash.
    (
        r#"(?i)\b(?:authorization|proxy-authorization|x-api-key|private-token)\\?["']?\s*[:=]\s*\\?["']?(?P<s>[^\s"'\\][^"'\\\r\n]*)"#,
        "auth-header",
    ),
    (
        r"(?i)\b(?:bearer|basic|token)\s+(?P<s>[A-Za-z0-9._~+/=\-]{16,})",
        "auth",
    ),
    // The whole key — through its END marker, or to the end of the text when there is
    // none (a one-line `\n`-escaped or cut-off key) — PGP blocks included.
    (
        r"-----BEGIN [A-Z ]*PRIVATE KEY(?: BLOCK)?-----(?s:.*?)(?:-----END [A-Z ]*PRIVATE KEY(?: BLOCK)?-----|\z)",
        "private-key",
    ),
    (
        r"\b(?i:[a-z][a-z0-9+.\-]*)://(?P<s>[^/\s:@]+:[^/\s@]+|[A-Za-z0-9_\-]{20,})@",
        "userinfo",
    ),
    (
        r"\beyJ[A-Za-z0-9_\-]{8,}\.eyJ[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]+",
        "jwt",
    ),
];

/// Index of the bare glued `sk-` pattern in [`PATTERNS`].
const GLUED_SK: usize = 5;

fn patterns() -> &'static [(Regex, &'static str)] {
    static COMPILED: OnceLock<Vec<(Regex, &'static str)>> = OnceLock::new();
    COMPILED.get_or_init(|| {
        PATTERNS
            .iter()
            .map(|(re, label)| (Regex::new(re).expect("credential pattern compiles"), *label))
            .collect()
    })
}

/// A bare `sk-` run glued to a word is a key only when it carries an uppercase letter or
/// a digit — `task-abcdefghijklmnopqrstu` is prose, `xsk-AbC…` is not.
fn glued_sk_is_key(m: &str) -> bool {
    m[3..]
        .chars()
        .any(|c| c.is_ascii_uppercase() || c.is_ascii_digit())
}

/// Every credential-shape span in `text`, on the original bytes.
#[must_use]
pub fn pattern_spans(text: &str) -> Vec<Span> {
    let mut spans = Vec::new();
    for (i, (re, label)) in patterns().iter().enumerate() {
        for caps in re.captures_iter(text) {
            let m = caps
                .name("s")
                .unwrap_or_else(|| caps.get(0).expect("group 0"));
            if i == GLUED_SK && !glued_sk_is_key(m.as_str()) {
                continue;
            }
            spans.push(Span {
                range: m.range(),
                label: (*label).to_string(),
                known: false,
            });
        }
    }
    spans
}

/// Merge overlapping `spans` and replace each merged span in `text` once. A merged span
/// takes the label of a known span covering all of it, else the earliest (then longest)
/// pattern span's label, else the earliest span's.
#[must_use]
pub fn replace_spans(text: &str, mut spans: Vec<Span>) -> String {
    if spans.is_empty() {
        return text.to_string();
    }
    spans.sort_by(|a, b| {
        (a.range.start, std::cmp::Reverse(a.range.end))
            .cmp(&(b.range.start, std::cmp::Reverse(b.range.end)))
    });
    let mut out = String::with_capacity(text.len());
    let mut cursor = 0;
    let mut i = 0;
    while i < spans.len() {
        let start = spans[i].range.start;
        let mut end = spans[i].range.end;
        let mut j = i + 1;
        while j < spans.len() && spans[j].range.start < end {
            end = end.max(spans[j].range.end);
            j += 1;
        }
        let group = &spans[i..j];
        let label = group
            .iter()
            .find(|s| s.known && s.range == (start..end))
            .or_else(|| group.iter().find(|s| !s.known))
            .unwrap_or(&group[0])
            .label
            .as_str();
        out.push_str(&text[cursor..start]);
        out.push_str("[REDACTED:");
        out.push_str(label);
        out.push(']');
        cursor = end;
        i = j;
    }
    out.push_str(&text[cursor..]);
    out
}

/// Replace well-known credential shapes (GitHub/GitLab/Slack/API tokens, AWS key ids, auth
/// headers, private keys, URL userinfo, JWTs) with `[REDACTED:<shape>]`.
#[must_use]
pub fn pattern_scrub(text: &str) -> String {
    replace_spans(text, pattern_spans(text))
}

/// chela#1014: a provider or subprocess diagnostic made safe for one stderr line —
/// scrubbed, then [`crate::text::sanitize_one_line`], then scrubbed again. The first pass
/// sees the raw text (a multi-line key, a value holding a control character); the second
/// sees what the terminal will show, so a secret re-joined by a stripped character is
/// caught. The result is a fixed point of the scrub (B11 r2, N1).
#[must_use]
pub fn scrub_one_line(text: &str) -> String {
    pattern_scrub(&crate::text::sanitize_one_line(&pattern_scrub(text)))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn credential_patterns_compile() {
        assert_eq!(patterns().len(), PATTERNS.len());
        assert!(PATTERNS[GLUED_SK].0.starts_with("sk-["));
    }

    /// chela#1012 addendum B: credentials in ordinary syntax — a glued `sk-` key, a glued
    /// AWS key id, an upper-case URL scheme. Fake shapes built at runtime.
    #[test]
    fn scrub_catches_glued_and_upper_case_shapes() {
        let a = "J".repeat(36);
        let cases = [
            (format!("x sk-{a}"), "x [REDACTED:api-key]".to_string()),
            (format!("xsk-{a}"), "x[REDACTED:api-key]".to_string()),
            (
                format!("apikeysk-proj-{}", "a".repeat(30)),
                "apikey[REDACTED:api-key]".to_string(),
            ),
            (
                format!("ASIA{}suffix", "A".repeat(16)),
                "[REDACTED:aws-key-id]suffix".to_string(),
            ),
            (
                format!("xAKIA{}", "B".repeat(16)),
                "x[REDACTED:aws-key-id]".to_string(),
            ),
            (
                format!("HTTPS://user:{a}@example.invalid/p"),
                "HTTPS://[REDACTED:userinfo]@example.invalid/p".to_string(),
            ),
        ];
        for (input, want) in cases {
            assert_eq!(pattern_scrub(&input), want, "{input}");
        }
        // No false positive on prose, ids, hashes or Thai.
        for benign in [
            "skip- task- ghost_",
            "task-abcdefghijklmnopqrstuvwxyz",
            "run the subtask-identifier_for_runner now",
            "31012a2ea460ac6374866f3569d77f26ead87e05",
            "4c124152-25fb-4fac-b342-09705bdfe493",
            "สวัสดีครับ",
            "ASIA PACIFIC",
        ] {
            assert_eq!(pattern_scrub(benign), benign, "{benign}");
        }
    }

    /// chela#1012 addendum A: overlapping spans merge, so a short known value inside a
    /// token cannot uncover the token's remainder; a known span covering the whole match
    /// keeps its name.
    #[test]
    fn replace_spans_merges_overlaps() {
        let tok = format!("ghp_{}", "J".repeat(36));
        let text = format!("a {tok} b");
        let mut spans = pattern_spans(&text);
        spans.push(Span {
            range: 2..8,
            label: "PREFIX".into(),
            known: true,
        });
        assert_eq!(replace_spans(&text, spans), "a [REDACTED:github-token] b");
        let mut spans = pattern_spans(&text);
        spans.push(Span {
            range: 2..2 + tok.len(),
            label: "GH".into(),
            known: true,
        });
        assert_eq!(replace_spans(&text, spans), "a [REDACTED:GH] b");
    }

    /// B11 r2 T1 (N1, B1): a token split by a character the sanitizer strips is not
    /// re-joined into a printed canonical token.
    #[test]
    fn scrub_one_line_rejoined_token_is_redacted() {
        let half = "J".repeat(18);
        for sep in [
            "\u{200B}", "\u{00AD}", "\u{202E}", "\u{1b}", "\u{0}", "\u{7}", "\u{9b}", "\u{FEFF}",
        ] {
            let out = scrub_one_line(&format!("err: ghp_{half}{sep}{half} end"));
            assert!(
                !out.contains(&format!("ghp_{}", "J".repeat(36))),
                "{sep:?} -> {out:?}"
            );
            assert_eq!(out.matches("[REDACTED:github-token]").count(), 1, "{out:?}");
        }
    }

    /// B11 r2 T2 (I1): the printed line is a fixed point of the scrub.
    #[test]
    fn scrub_one_line_is_a_fixed_point() {
        let half = "J".repeat(18);
        let v = "Q".repeat(40);
        let mut corpus = vec![
            format!("-----BEGIN RSA PRIVATE KEY-----\nMHcC{v}\n-----END RSA PRIVATE KEY-----"),
            format!("Authorization: Bearer {v}"),
            format!("https://user:{v}@example.invalid/x"),
            format!("eyJ{0}.eyJ{0}.{0}", "x".repeat(10)),
            "ไทย 👨\u{200D}💻 \u{200C} สวัสดี".to_string(),
            "err\u{2028}x\r\u{1b}[2Jy\u{00AD}z".to_string(),
        ];
        for sep in ["\u{200B}", "\u{0}", "\u{1b}", "\u{FEFF}"] {
            corpus.push(format!("a ghp_{half}{sep}{half} b"));
        }
        for x in corpus {
            let once = scrub_one_line(&x);
            assert_eq!(scrub_one_line(&once), once, "{x:?}");
        }
    }

    /// B11 r2 T7 (B4, B5): a colour sequence between halves is not re-joined, and benign
    /// text (Thai, emoji, ZWJ/ZWNJ) is unchanged.
    #[test]
    fn scrub_one_line_keeps_colour_split_and_benign_text() {
        let half = "J".repeat(18);
        assert_eq!(
            scrub_one_line(&format!("ghp_{half}\u{1b}[31m{half}")),
            format!("ghp_{half}[31m{half}")
        );
        let benign = "ไทย 👨\u{200D}💻 a\u{200C}b — ok";
        assert_eq!(scrub_one_line(benign), benign);
    }

    /// B11 r2 T8 (N3, B9): back-to-back GitHub tokens leave no 20+ run of the body.
    #[test]
    fn scrub_back_to_back_github_tokens() {
        let tok = format!("ghp_{}", "J".repeat(36));
        for n in [2, 3] {
            let out = pattern_scrub(&tok.repeat(n));
            assert!(!out.contains(&"J".repeat(20)), "{out}");
        }
    }

    /// B11 r2 T9 (N4, B10): a header inside a JSON string (backslash-escaped quotes).
    #[test]
    fn scrub_escaped_json_header() {
        let v = "Zq8".repeat(12);
        let out = pattern_scrub(&format!(r#"{{\"x-api-key\": \"{v}\"}}"#));
        assert!(!out.contains("Zq8"), "{out}");
        assert!(out.contains("[REDACTED:auth-header]"), "{out}");
    }

    /// chela#1014 addendum D: a stderr line is scrubbed AND made control-free.
    #[test]
    fn scrub_one_line_redacts_and_sanitizes() {
        let tok = format!("ghp_{}", "K".repeat(36));
        let line = scrub_one_line(&format!("err\u{2028}{tok}\r\u{1b}[2Jx\u{00AD}y"));
        assert_eq!(line, "err [REDACTED:github-token] [2Jxy");
    }
}
