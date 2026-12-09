pub use chela_transport::scrub::pattern_scrub;
use chela_transport::scrub::{is_pattern_label, pattern_spans, replace_spans, Span};
use std::collections::HashMap;
use std::sync::Arc;

const REDACTION_MARKER_PREFIX: &str = "[REDACTED:";
const REDACTION_MARKER_SUFFIX: &str = "]";
const INCOMPLETE_GUARD_NOTICE: &str = "[output truncated — potential secret boundary]";

/// Pure matching engine for exact-value secret redaction.
///
/// Holds loaded secret values sorted longest-first so a secret that is a
/// substring of another is replaced by the more specific match. Thread-safe
/// via `Arc` — the entries never change after construction.
#[derive(Clone)]
pub struct SecretRedactor {
    entries: Arc<Vec<(String, String)>>,
}

/// Byte ranges of the `[REDACTED:<label>]` markers in `text` whose label `is_label` accepts
/// (a label this redactor emits). Anything else — a forged prefix, a label holding a known
/// value, a prefix with no `]` — is not a marker, so it can never shield a value from the
/// known-value pass (chela#1075 C1).
fn marker_ranges(text: &str, is_label: impl Fn(&str) -> bool) -> Vec<std::ops::Range<usize>> {
    let mut out = Vec::new();
    let mut from = 0;
    while let Some(at) = text[from..].find(REDACTION_MARKER_PREFIX) {
        let start = from + at;
        let body = start + REDACTION_MARKER_PREFIX.len();
        from = body;
        let Some(len) = text[body..].find(REDACTION_MARKER_SUFFIX) else {
            break;
        };
        if is_label(&text[body..body + len]) {
            let end = body + len + REDACTION_MARKER_SUFFIX.len();
            out.push(start..end);
            from = end;
        }
    }
    out
}

impl SecretRedactor {
    pub fn new(secrets: &HashMap<String, String>) -> Self {
        let mut entries: Vec<(String, String)> = secrets
            .iter()
            .filter(|(_, v)| !v.is_empty())
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect();
        entries.sort_by_key(|a| std::cmp::Reverse(a.1.len()));
        Self {
            entries: Arc::new(entries),
        }
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Replace every known secret value in `text` with `[REDACTED:<key>]`.
    pub fn redact(&self, text: &str) -> String {
        if self.entries.is_empty() {
            return text.to_string();
        }
        let mut result = text.to_string();
        for (key, value) in self.entries.iter() {
            if result.contains(value.as_str()) {
                let marker = format!("{REDACTION_MARKER_PREFIX}{key}{REDACTION_MARKER_SUFFIX}");
                result = result.replace(value.as_str(), &marker);
            }
        }
        result
    }

    /// Spans [`redact_for_display`] replaces: pattern shapes plus known values, on `text`.
    #[must_use]
    pub fn display_spans(&self, text: &str) -> Vec<Span> {
        let mut spans = pattern_spans(text);
        let markers = marker_ranges(text, |label| {
            is_pattern_label(label) || self.entries.iter().any(|(k, _)| k == label)
        });
        for (key, value) in self.entries.iter() {
            spans.extend(
                text.match_indices(value.as_str())
                    .map(|(at, _)| at..at + value.len())
                    // chela#1075: a known value lying ENTIRELY inside a genuine marker (a
                    // value containing "REDACTED") must not nest a second marker in it.
                    // Partial overlap is not enough: that would let a forged marker hide it.
                    .filter(|r| !markers.iter().any(|m| m.start <= r.start && r.end <= m.end))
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
    /// well-known credential shapes ([`pattern_scrub`]), both found on the ORIGINAL text,
    /// overlapping spans merged and replaced once. A known value's name wins when it covers
    /// the whole merged span; a short known value inside a token can no longer hide the
    /// token's remainder from the pattern pass. The pattern pass runs even when no secret
    /// is loaded. Callers redact the whole text BEFORE any truncation, so no prefix of a
    /// secret survives a cut.
    #[must_use]
    pub fn redact_for_display(&self, text: &str) -> String {
        replace_spans(text, self.display_spans(text))
    }

    /// Redact, then — if the capture is incomplete — conservatively truncate
    /// any trailing text that could be the prefix of a known secret value.
    pub fn redact_with_incomplete_guard(&self, text: &str, is_incomplete: bool) -> String {
        let redacted = self.redact(text);
        if !is_incomplete || self.entries.is_empty() {
            return redacted;
        }
        match self.longest_suffix_prefix_overlap(&redacted) {
            Some(safe_end) => {
                let mut truncated = redacted[..safe_end].to_string();
                truncated.push('\n');
                truncated.push_str(INCOMPLETE_GUARD_NOTICE);
                truncated
            }
            None => redacted,
        }
    }

    /// Check if `text` contains any known secret value.
    pub fn contains_secret(&self, text: &str) -> bool {
        self.entries
            .iter()
            .any(|(_, value)| text.contains(value.as_str()))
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

    /// Find the longest tail of `text` that is a prefix of any secret value.
    /// Returns `Some(safe_end)` — the byte index to truncate at — if found.
    pub(crate) fn longest_suffix_prefix_overlap(&self, text: &str) -> Option<usize> {
        let bytes = text.as_bytes();
        let mut longest_overlap = 0usize;

        for (_, value) in self.entries.iter() {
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

        if longest_overlap > 0 {
            Some(bytes.len() - longest_overlap)
        } else {
            None
        }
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
}

impl StreamingRedactor {
    #[must_use]
    pub fn new(redactor: SecretRedactor) -> Self {
        Self {
            redactor,
            raw: String::new(),
            emitted: String::new(),
            safe_seen: 0,
            latched: false,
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
    }

    /// Add a raw delta; returns the newly safe redacted text, if any.
    pub fn push(&mut self, raw: &str) -> Option<String> {
        self.raw.push_str(raw);
        if self.latched {
            return None;
        }
        let end = self.safe_end();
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

    fn safe_end(&self) -> usize {
        let mut end = self.raw.rfind('\n').map_or(0, |at| at + 1);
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
        // Release whole lines only: a credential pattern can match once the rest of its line
        // arrives, starting inside text a mid-line cut already sent.
        end = self.raw[..end].rfind('\n').map_or(0, |at| at + 1);
        while !self.raw.is_char_boundary(end) {
            end -= 1;
        }
        end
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
}
