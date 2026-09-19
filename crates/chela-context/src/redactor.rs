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
    fn longest_suffix_prefix_overlap(&self, text: &str) -> Option<usize> {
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
}
