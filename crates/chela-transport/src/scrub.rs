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
const PATTERNS: [(&str, &str); 19] = [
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
    // One optional extra character: a 17th upper-case/digit means the run is a longer word
    // (`ASIAPACIFIC…`), not a key id ([`pattern_spans`] drops that match). Known trade-off
    // (chela#1075, documented not fixed): a real 20-character key id glued to a further
    // upper-case/digit run is read as a longer word and left visible; the id alone is not a
    // secret (it needs the secret key), and masking it would hide ordinary upper-case words.
    (r"(?:AKIA|ASIA)[A-Z0-9]{16}[A-Z0-9]?", "aws-key-id"),
    // An optional quote closes the name and opens the value (JSON, a Python dict,
    // `name="v"`), and whitespace may precede the separator. A quote may be
    // backslash-escaped (JSON inside a JSON string), so the value also ends at a backslash.
    // A QUOTED value (group `q`) ends at its closing quote; an unquoted one is bounded by
    // [`unquoted_header_len`] to a scheme word plus one token, so the mask never hides the
    // command text that follows it (B21 round 1).
    (
        r#"(?i)\b(?:authorization|proxy-authorization|x-api-key|private-token)\\?["']?\s*(?:=>|[:=])\s*\\?(?P<q>["'])?(?P<s>[^\s"'\\][^"'\\\r\n]*)"#,
        "auth-header",
    ),
    // `[ \t]+`, not `\s+`: a value on the next line is not this keyword's value. A quote
    // (possibly backslash-escaped) may open the value. [`pattern_spans`] keeps a `token`
    // match only when its value looks like a key.
    (
        r#"(?i)\b(?P<k>bearer|basic|token)[ \t]+\\?["']?(?P<s>[A-Za-z0-9._~+/=\-]{16,})"#,
        "auth",
    ),
    // The whole key — through its END marker, or to the end of the text when there is
    // none (a one-line `\n`-escaped or cut-off key) — PGP blocks included.
    (
        r"(?i)-----BEGIN [A-Z ]*PRIVATE KEY(?: BLOCK)?-----(?s:.*?)(?:-----END [A-Z ]*PRIVATE KEY(?: BLOCK)?-----|\z)",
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
    (r"xapp-[A-Za-z0-9\-]{10,}", "slack-token"),
    (r"gl(?:ptt|dt|rt)-[A-Za-z0-9_\-]{20,}", "gitlab-token"),
    // Only the value goes; the name stays readable.
    (
        r#"(?i)\baws_secret_access_key\\?["']?\s*[:=]\s*\\?["']?(?P<s>[A-Za-z0-9/+=]{40})"#,
        "aws-secret",
    ),
    // A PuTTY key file: through the `Private-MAC:` line, or to the end of the text.
    (
        r"PuTTY-User-Key-File-\d+:(?s:.*?)(?:Private-MAC:[^\r\n]*|\z)",
        "private-key",
    ),
    // B21 (chela#1075): a header name and its value as two elements of an array or tuple
    // (`["Authorization", "v"]`); only the value goes.
    (
        r#"(?i)[\[(]\s*\\?["'](?:authorization|proxy-authorization|x-api-key|private-token)\\?["']\s*,\s*\\?["'](?P<s>[^"'\\\r\n]+)"#,
        "auth-header",
    ),
    // B21: `token` with an explicit separator (`token=v`, `"token": "v"`) is a strong signal,
    // so an all lower-case value goes too. `\b` keeps `tokenizer` and `max_token` out.
    (
        r#"(?i)\btoken\\?["']?[ \t]*[:=][ \t]*\\?["']?(?P<s>[A-Za-z0-9._~+/=\-]{16,})"#,
        "auth",
    ),
];

/// chela#1075: whether `label` is one of the labels [`pattern_spans`] emits.
#[must_use]
pub fn is_pattern_label(label: &str) -> bool {
    PATTERNS.iter().any(|(_, l)| *l == label)
}

/// Index of the bare glued `sk-` pattern in [`PATTERNS`].
const GLUED_SK: usize = 5;
/// Index of the `(?:AKIA|ASIA)` key-id pattern in [`PATTERNS`].
const AWS_KEY_ID: usize = 7;
/// Index of the auth-header pattern in [`PATTERNS`].
const AUTH_HEADER: usize = 8;
/// Index of the `bearer|basic|token` pattern in [`PATTERNS`].
const AUTH_WORD: usize = 9;

fn patterns() -> &'static [(Regex, &'static str)] {
    static COMPILED: OnceLock<Vec<(Regex, &'static str)>> = OnceLock::new();
    COMPILED.get_or_init(|| {
        PATTERNS
            .iter()
            .map(|(re, label)| (Regex::new(re).expect("credential pattern compiles"), *label))
            .collect()
    })
}

/// A bare `sk-` run glued to a word is a key when (a) the run carries an uppercase letter,
/// (b) the `sk-` follows a percent-escape (`key%3Dsk-…`, a URL-encoded `key=`), or (c) the
/// run carries an ASCII digit and the character before `sk-` is not an ASCII vowel. English
/// words ending in `-sk` (task, subtask, disk, desk, risk, mask, kiosk, dusk) have a vowel
/// there: `subtask-0123…abcdef` and `task-abcdefghijklmnopqrstu` are prose, `xsk-0123…` and
/// `xsk-AbC…` are not.
fn glued_sk_is_key(text: &str, m: &regex::Match<'_>) -> bool {
    let run = &m.as_str()[3..];
    if run.chars().any(|c| c.is_ascii_uppercase()) {
        return true;
    }
    let before = &text.as_bytes()[..m.start()];
    if before.len() >= 3
        && before[before.len() - 3] == b'%'
        && before[before.len() - 2].is_ascii_hexdigit()
        && before[before.len() - 1].is_ascii_hexdigit()
    {
        return true;
    }
    run.chars().any(|c| c.is_ascii_digit())
        && before
            .last()
            .is_some_and(|b| !matches!(b.to_ascii_lowercase(), b'a' | b'e' | b'i' | b'o' | b'u'))
}

/// The bare keyword `token` is followed by a key only when the value has a digit or an
/// upper-case letter (it is not all lower-case); `token authentication-flow` is prose. An
/// all-upper run counts (an existing chela-context test pins `token QQQQ…` as redacted).
fn token_value_is_key(value: &str) -> bool {
    value
        .chars()
        .any(|c| c.is_ascii_digit() || c.is_ascii_uppercase())
}

/// Length of an UNQUOTED auth-header value `s`: an optional scheme word (`Bearer`, `Basic`, …)
/// and whitespace, then one token with no whitespace. Whatever follows is command text.
fn unquoted_header_len(s: &str) -> usize {
    const SCHEMES: [&str; 7] = [
        "bearer",
        "basic",
        "token",
        "digest",
        "bot",
        "apikey",
        "negotiate",
    ];
    // A token ends at whitespace or a shell metacharacter: credential tokens never hold one,
    // and the text after it is command text that must stay visible.
    let end = |s: &str| s.find(is_token_end).unwrap_or(s.len());
    let first = end(s);
    if !SCHEMES.iter().any(|w| s[..first].eq_ignore_ascii_case(w)) {
        return first;
    }
    let rest = &s[first..];
    let token = rest.trim_start_matches([' ', '\t']);
    let skipped = rest.len() - token.len();
    match end(token) {
        0 => first,
        n => first + skipped + n,
    }
}

/// chela#1075: a bare status word after an auth-header name (`Authorization: required`,
/// `x-api-key: missing`) is a diagnostic, not a credential. Only an unquoted value that is
/// exactly one of these words is kept; any scheme or longer value is still masked.
fn is_benign_header_value(value: &str) -> bool {
    const BENIGN: [&str; 9] = [
        "required",
        "missing",
        "invalid",
        "none",
        "null",
        "denied",
        "expired",
        "unauthorized",
        "forbidden",
    ];
    BENIGN.iter().any(|w| value.eq_ignore_ascii_case(w))
}

/// Whitespace or a shell metacharacter: where an unquoted header token stops.
fn is_token_end(c: char) -> bool {
    c.is_whitespace() || ";|&<>()$`".contains(c)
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
            let mut range = m.range();
            if i == AUTH_HEADER {
                // An already-masked value is not a value; an unquoted one is bounded.
                if m.as_str().starts_with("[REDACTED:") {
                    continue;
                }
                if caps.name("q").is_none() {
                    range.end = range.start + unquoted_header_len(m.as_str());
                    if range.end == range.start || is_benign_header_value(&text[range.clone()]) {
                        continue;
                    }
                }
            }
            if i == GLUED_SK && !glued_sk_is_key(text, &m) {
                continue;
            }
            // A 17th key-id character: a longer word, not an AWS key id.
            if i == AWS_KEY_ID && m.as_str().len() > 20 {
                continue;
            }
            if i == AUTH_WORD
                && caps
                    .name("k")
                    .is_some_and(|k| k.as_str().eq_ignore_ascii_case("token"))
                && !token_value_is_key(m.as_str())
            {
                continue;
            }
            spans.push(Span {
                range,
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

    /// B16 T7 (AC7, chela#1050): every S1-S5 vector is a pair — one that must go, one that
    /// must stay. Fake shapes built at runtime.
    fn stays(input: &str) {
        assert_eq!(pattern_scrub(input), input, "{input}");
    }

    fn goes(input: &str, needle: &str) {
        let out = pattern_scrub(input);
        assert!(!out.contains(needle), "{input} -> {out}");
        assert!(out.contains("[REDACTED:"), "{input} -> {out}");
    }

    #[test]
    fn s1_bearer_basic_token_do_not_cross_a_newline_and_token_needs_a_key_shape() {
        // A value on the NEXT line is not this keyword's value.
        stays("the bearer\nabcdefghijklmnopqrstuvwxyz is prose");
        stays("basic\nabcdefghijklmnopqrstuvwxyz");
        goes(
            "bearer \t abcdefghijklmnopqrstuvwxyz",
            "abcdefghijklmnopqrstuvwxyz",
        );
        // `token` alone: prose stays, a key-shaped run goes.
        stays("token authentication-flow");
        goes("token abcDEF0123456789xyz", "abcDEF0123456789xyz");
        goes("token 0123456789abcdefghij", "0123456789abcdefghij");
        // `bearer` / `basic` keep the old rule.
        goes("Bearer authentication-flow-x", "authentication-flow-x");
    }

    #[test]
    fn s2_glued_sk_needs_uppercase_percent_escape_or_digit_after_a_non_vowel() {
        goes(
            "xsk-0123456789abcdef0123456789abcdef",
            "0123456789abcdef0123456789abcdef",
        );
        stays("disk-0123456789abcdef0123456789abcdef");
        stays("desk-0123456789abcdef0123456789abcdef");
        stays("kiosk-0123456789abcdef0123456789abcdef");
        stays("TASK-0123456789abcdef0123456789abcdef");
        stays("subtask-0123456789abcdef0123456789abcdef");
        stays("task-20261124T101500-1234567890");
        stays("subtask-abcdefghijklmnopqrstuvwxyzabcdef");
        goes("xsk-AbCdEf0123456789AbCdEf01", "AbCdEf0123456789AbCdEf01");
        goes(
            "key%3Dsk-abcdefghijklmnopqrstuvwx",
            "abcdefghijklmnopqrstuvwx",
        );
        // A `%` that is not a percent-escape does not count.
        stays("key%zzsk-abcdefghijklmnopqrstuvwx");
        // The unglued and sub-prefixed forms are unchanged.
        goes("x sk-abcdefghijklmnopqrstuvwx", "abcdefghijklmnopqrstuvwx");
        goes(
            "apikeysk-proj-abcdefghijklmnopqrstuvwx",
            "abcdefghijklmnopqrstuvwx",
        );
    }

    #[test]
    fn s3_aws_key_id_must_end_at_a_non_alphanumeric() {
        stays("ASIAPACIFICSOUTHEAST12345");
        goes("AKIAIOSFODNN7EXAMPLE", "IOSFODNN7EXAMPLE");
        goes("xAKIAIOSFODNN7EXAMPLE,", "IOSFODNN7EXAMPLE");
        goes("id=AKIAIOSFODNN7EXAMPLE\n", "IOSFODNN7EXAMPLE");
    }

    #[test]
    fn s4_new_prefixes() {
        let a = "Ab1".repeat(8);
        goes(&format!("t xapp-1-{a}"), &a);
        stays("xapp-short");
        for pre in ["glptt", "gldt", "glrt"] {
            goes(&format!("x {pre}-{a}"), &a);
        }
        stays("glrt-short");
        let v = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY";
        assert_eq!(v.len(), 40);
        for text in [
            format!("aws_secret_access_key = {v}"),
            format!("AWS_SECRET_ACCESS_KEY={v}"),
            format!(r#"{{"aws_secret_access_key": "{v}"}}"#),
        ] {
            let out = pattern_scrub(&text);
            assert!(!out.contains("wJalrXUtnF"), "{out}");
            assert!(out.contains("[REDACTED:aws-secret]"), "{out}");
        }
        let out = pattern_scrub(&format!("aws_secret_access_key={v}"));
        assert!(
            out.starts_with("aws_secret_access_key="),
            "name stays: {out}"
        );
        stays("aws_secret_access_key=tooshort");
        stays(&format!("aws_secret_access_key_x={}", "A".repeat(10)));
    }

    #[test]
    fn s5_header_arrow_quoted_bearer_lowercase_pem_and_putty() {
        let v = "Zq8".repeat(12);
        goes(&format!("Authorization => {v}"), &v);
        goes(&format!("{{\"Authorization\" => \"{v}\"}}"), &v);
        goes(&format!(r#"Bearer "{v}""#), &v);
        goes(&format!(r#"Bearer \"{v}\""#), &v);
        goes(&format!("Basic '{v}'"), &v);
        stays(r#"Bearer "short""#);
        let pem =
            format!("-----begin rsa private key-----\nMHcC{v}\n-----end rsa private key-----");
        let out = pattern_scrub(&format!("a {pem} b"));
        assert_eq!(out, "a [REDACTED:private-key] b");
        stays("-----begin public key-----");
        let putty = format!(
            "PuTTY-User-Key-File-3: ssh-ed25519\nEncryption: none\nPublic-Lines: 1\nAAAA\nPrivate-Lines: 1\n{v}\nPrivate-MAC: 0123abcd\nafter"
        );
        let out = pattern_scrub(&putty);
        assert_eq!(out, "[REDACTED:private-key]\nafter");
        // No MAC line: to the end of the text.
        let out = pattern_scrub(&format!("x PuTTY-User-Key-File-2: ssh-rsa\n{v}"));
        assert_eq!(out, "x [REDACTED:private-key]");
        stays("PuTTY-User-Key-File is a format name");
    }

    /// chela#1075 B21: the shared corpus. Every `both` and `full` row is hidden by the
    /// producer scrub, every `stays` row is unchanged; the light TUI scrub reads the same file.
    #[test]
    fn corpus_rows_hold_for_the_producer_scrub() {
        let corpus = include_str!("../../../ci/fixtures/scrub-corpus.tsv");
        let mut rows = 0;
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
            rows += 1;
            match kind {
                "both" | "full" => {
                    assert!(!secret.is_empty(), "{line}");
                    goes(input, secret);
                }
                "tail" => {
                    let out = pattern_scrub(input);
                    assert!(!out.contains(secret), "{input} -> {out}");
                    assert!(out.contains("[REDACTED:"), "{input} -> {out}");
                    assert!(out.contains(tail), "tail kept: {input} -> {out}");
                }
                "stays" => stays(input),
                other => panic!("unknown corpus kind {other:?}"),
            }
        }
        assert!(rows >= 20, "corpus too small: {rows}");
    }

    /// B21 3c: a header name and its value as two elements of an array or tuple.
    #[test]
    fn s6_header_name_value_pair_shapes() {
        let v = "Zq8".repeat(12);
        goes(&format!(r#"["Authorization", "{v}"]"#), &v);
        goes(&format!(r#"["authorization","Bearer {v}"]"#), &v);
        goes(&format!("('X-Api-Key', '{v}')"), &v);
        goes(&format!(r#"{{\"cmd\": [\"Authorization\", \"{v}\"]}}"#), &v);
        // The `-H` argv form and the plain header form.
        goes(&format!(r#"curl -H "Authorization: Bearer {v}" u"#), &v);
        goes(&format!(r#"["-H", "Authorization: Bearer {v}"]"#), &v);
        // The name stays readable; a non-credential name or prose list is untouched.
        let out = pattern_scrub(&format!(r#"["Authorization", "{v}"]"#));
        assert!(out.starts_with(r#"["Authorization", ""#), "{out}");
        stays(r#"["Content-Type", "application/json-with-a-long-value"]"#);
    }

    /// B21 3c: `token` with an explicit separator is a strong signal, so an all lower-case
    /// value goes; the space form and longer words keep the old rule.
    #[test]
    fn s7_token_with_a_separator() {
        let low = "abcdefghijklmnopqrstuvwxyz";
        goes(&format!("token={low}"), low);
        goes(&format!("token: {low}"), low);
        goes(&format!(r#"{{"token":"{low}"}}"#), low);
        goes(&format!(r#"{{\"token\": \"{low}\"}}"#), low);
        goes(&format!("TOKEN = {low}"), low);
        let out = pattern_scrub(&format!("token={low}"));
        assert!(out.starts_with("token="), "name stays: {out}");
        stays("token authentication-flow");
        stays("invalid token");
        stays("token=short");
        stays("tokenizer=some-long-lowercase-identifier-name");
        stays("max_token: reached-the-limit-of-the-model");
        stays("token_limit=1000000000000000");
        stays("tokens=abcdefghijklmnopqrstuvwxyz");
    }

    /// B30 (chela#1075): benign status words and `token` false positives stay readable.
    #[test]
    fn s9_benign_header_words_stay_and_token_false_positives_stay() {
        // B30 (chela#1075): a status word after an auth-header name is not a credential.
        stays("Authorization: required");
        stays("authorization: Missing");
        stays("x-api-key: none");
        // The same words as part of a real value, or a real value, still go.
        let v = "Zq8".repeat(12);
        goes(&format!("Authorization: {v}"), &v);
        goes(&format!("Authorization: Bearer {v}"), &v);
        goes("Authorization: requiredsecret99", "requiredsecret99");
        // A scheme before a status-looking word is still a credential.
        goes("Authorization: Bearer none", "none");
        goes("Authorization: Bearer required", "required");
        // `token` with a separator: short or status values stay, a long lower-case one goes.
        stays("token: required");
        stays("token=none");
        goes(
            "token=abcdefghijklmnopqrstuvwxyz",
            "abcdefghijklmnopqrstuvwxyz",
        );
        // Header lists and argv shapes (re-checked: covered by the B21 patterns).
        goes(&format!(r#"["-H","Authorization: Bearer {v}"]"#), &v);
        goes(&format!(r#"curl -H "Authorization: Bearer {v}" u"#), &v);
        goes(&format!(r#"["Authorization","Bearer {v}"]"#), &v);
        // Re-check of the #1050 prefixes against the merged patterns.
        let t = "A1b2C3d4E5".repeat(2);
        for pre in ["xapp-1-", "glptt-", "gldt-", "glrt-"] {
            goes(&format!("x {pre}{t}"), &t);
        }
        let k = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY";
        goes(&format!("aws_secret_access_key = \"{k}\""), k);
    }

    /// B21 3c: the upper-case env form of the AWS secret, a glued `xapp-`, and a value one
    /// character short.
    #[test]
    fn s8_prefix_variants() {
        let v = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY";
        goes(&format!("export AWS_SECRET_ACCESS_KEY={v}"), "wJalrXUtnF");
        stays(&format!("aws_secret_access_key={}", &v[..39]));
        goes("tokxapp-1-FAKEFAKEFAKE", "FAKEFAKEFAKE");
        goes("xapp-1-FAKEFAKEFAKE", "FAKEFAKEFAKE");
    }

    /// chela#1091 E10: a non-ASCII char glued right before and right after each token shape
    /// is masked, and the neighbours stay intact.
    #[test]
    fn e10_adjacent_non_ascii_neighbours_do_not_hide_or_eat_tokens() {
        let shapes: [(&str, String, bool); 5] = [
            ("ghp", format!("ghp_{}", "F".repeat(36)), true),
            ("sk-ant", format!("sk-ant-api03-{}", "Ab1".repeat(14)), true),
            (
                "xoxb",
                "xoxb-123456789012-123456789012-abcdefABCDEF1234567890ab".to_string(),
                true,
            ),
            ("akia", "AKIAIOSFODNN7EXAMPLE".to_string(), true),
            ("bearer", format!("Bearer {}", "Zq8".repeat(8)), false),
        ];
        for n in ["ก", "ب", "中", "🔑", "é", "\u{301}"] {
            for (name, tok, glue_before) in &shapes {
                let secret = tok.strip_prefix("Bearer ").unwrap_or(tok);
                let after = pattern_scrub(&format!("x {tok}{n} y"));
                assert!(!after.contains(secret), "{name} after {n:?}: {after}");
                assert!(
                    after.contains(&format!("{n} y")),
                    "{name} after {n:?} kept: {after}"
                );
                if *glue_before {
                    let before = pattern_scrub(&format!("x {n}{tok} y"));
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
